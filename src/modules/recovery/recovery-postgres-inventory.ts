import { appleDeletionTerminalEvents } from './deletion-provider-evidence';
import {
  linkRecoveryEvents,
  type RecoverySnapshotRow,
} from './recovery-event-links';
import type { KeyObject } from 'node:crypto';
import type { QueryResult, QueryResultRow } from 'pg';
import { readPostgresRecoveryProvenance } from './recovery-postgres-observer';
import {
  canonicalJson,
  comparePostgresLsn,
  digestDocument,
  hmacRecoveryReference,
  verifiedIdentityReference,
  type LocalRecoveryEvidenceStore,
  type SignedEvidenceRecord,
} from './recovery-evidence';
import {
  inventoryReferenceKeyId,
  inventoryRow,
  signRecoveryInventory,
  type InventoryCut,
  type RecoveryEventLink,
  type InventoryPosition,
  type InventoryRow,
  type SignedRecoveryInventory,
} from './recovery-inventory';

type Projection = {
  table: string;
  holder: string;
  key: string[];
  omit?: string[];
  presence?: string[];
  pending?: string;
  filter?: string;
  join?: string;
};

const projections: Record<string, Projection> = {};

function project(
  table: string,
  key: string[] = ['id'],
  holder = 'r.user_id',
  extra: Partial<Projection> = {},
): void {
  projections[table] = { table, key, holder, ...extra };
}

for (const table of [
  'accounts',
  'categories',
  'transactions',
  'mvp_balance_checks',
  'mvp_expense_recoveries',
  'mvp_movement_versions',
  'mvp_base_versions',
  'mvp_attribution_versions',
  'idempotency_keys',
])
  project(table);
project('mvp_accounts', ['account_id']);
project('mvp_ofx_sources', ['user_id', 'account_id']);
project('mvp_ofx_identities', ['user_id', 'account_id', 'identity']);
project('mvp_check_replacements', ['original_id']);
project('mvp_check_resolution_events', ['account_id', 'check_id', 'revision']);
project('mvp_check_resolution_state', ['account_id', 'check_id']);
project('mvp_write_intents', ['holder', 'intent_key'], 'r.holder', {
  pending: "r.status = 'reserved'",
});
project('mvp_contextual_authorizations', ['id'], 'r.holder');
project('mvp_protected_receipt_anchors', ['holder', 'intent'], 'r.holder');
project('account_creation_receipts', ['user_id', 'idempotency_key']);
project('identity_method_receipts', ['user_id', 'family_id', 'operation_id']);
project('identity_recovery_receipts', ['operation_ref']);
const deletion: Projection = {
  table: 'account_deletion_requests',
  key: ['request_id'],
  holder: `CASE WHEN t.holder_id IS NULL THEN r.holder_id
                WHEN r.holder_id IS NULL OR r.holder_id = t.holder_id
                THEN t.holder_id END`,
  join: 'LEFT JOIN public.account_deletion_tombstones t ON t.request_id = r.request_id',
  omit: ['lookup_proof_hash', 'provider_refresh_token_ciphertext'],
  presence: ['provider_refresh_token_ciphertext'],
  pending:
    't.request_id IS NULL OR (r.holder_id IS NOT NULL AND r.holder_id <> t.holder_id)',
};
projections.account_deletion_requests = deletion;
project('account_deletion_tombstones', ['request_id'], 'r.holder_id');
project('users', ['id'], 'r.id', {
  omit: ['password_hash'],
  presence: ['password_hash'],
});
project('auth_identities', ['id'], 'r.user_id', {
  omit: ['provider_refresh_token_ciphertext', 'revoked_at'],
  presence: ['provider_refresh_token_ciphertext', 'revoked_at'],
});
project('identity_email_proofs', ['user_id', 'purpose'], 'r.user_id', {
  omit: ['proof_hash'],
});
project(
  'identity_password_changes',
  ['user_id', 'family_id', 'operation_id'],
  'r.user_id',
  { omit: ['proof_hash'] },
);
project('refresh_sessions', ['id'], 'r.user_id', {
  omit: ['token_hash', 'revoked_at'],
  presence: ['revoked_at'],
});
projections.provider_revocation_state = {
  ...deletion,
  filter: 'r.provider_required',
  pending:
    "t.request_id IS NULL OR r.provider_status IN ('pending', 'simulated', 'temporary_failure', 'indeterminate')",
};

const MAX_INVENTORY_ROWS = 10_000;

/**
 * Called by an external collector after it has verified its checkpoint/fork
 * binding. Sampling live WAL in this transaction does not establish that binding.
 */
export async function capturePostgresRecoveryInventory(input: {
  pool: {
    connect(): Promise<{
      query<Row extends QueryResultRow>(
        sql: string,
        values?: unknown[],
      ): Promise<QueryResult<Row>>;
      release(destroy?: boolean): void;
    }>;
  };
  evidenceStore: Pick<LocalRecoveryEvidenceStore, 'readVerifiedRecords'>;
  cut: InventoryCut;
  side: SignedRecoveryInventory['side'];
  referenceKey: Buffer;
  privateKey: KeyObject;
  publicKey: KeyObject;
}): Promise<SignedRecoveryInventory> {
  const { cut, evidenceStore, referenceKey } = input;
  if (cut.referenceKeyId !== inventoryReferenceKeyId(referenceKey)) {
    throw new Error('Recovery inventory reference key does not match the cut');
  }
  const records = await evidenceStore.readVerifiedRecords();
  const seal = records.at(-1);
  if (
    seal?.sequence !== cut.evidenceSequence ||
    seal.digest !== cut.evidenceDigest ||
    seal.eventType !== 'COVERAGE_SEAL' ||
    seal.environmentId !== cut.environmentId ||
    seal.schemaMarker !== cut.schemaMarker ||
    seal.sourceGeneration !== cut.sourceGeneration ||
    comparePostgresLsn(seal.sourcePosition, cut.sourcePosition) > 0
  ) {
    throw new Error('Recovery inventory cut has no verified evidence seal');
  }
  if (records.length > MAX_INVENTORY_ROWS)
    throw new Error('Recovery evidence row limit exceeded');
  const snapshot: RecoverySnapshotRow[] = [];
  const rows = new Map<string, InventoryRow[]>();
  const client = await input.pool.connect();
  let discard = false;
  let observation: InventoryPosition;
  let schemaDigest: string;
  let eventLinks: RecoveryEventLink[];
  let remaining = MAX_INVENTORY_ROWS;
  try {
    await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
    await client.query(
      "SET LOCAL TIME ZONE 'UTC'; SET LOCAL DateStyle = 'ISO, YMD'; SET LOCAL row_security = off",
    );
    observation = await readPostgresRecoveryProvenance(client);
    if (
      input.side === 'reference' &&
      (observation.sourceGeneration !== cut.sourceGeneration ||
        comparePostgresLsn(observation.sourcePosition, cut.sourcePosition) < 0)
    )
      throw new Error(
        'Reference SQL snapshot does not match the checkpoint position',
      );
    if (observation.schemaMarker !== cut.schemaMarker) {
      throw new Error('Recovery inventory schema does not match the cut');
    }
    // Compare the actual projected relation structure as well as the external
    // migration checksum. Exclude ownership and ACLs, which are verified apart.
    const tables = [
      ...new Set(Object.values(projections).map(({ table }) => table)),
    ];
    const { rows: schema } = await client.query(
      `
      SELECT c.relname::text, c.relkind, c.relrowsecurity,
             ARRAY(SELECT jsonb_build_array(a.attname, format_type(a.atttypid, a.atttypmod),
                          a.attnotnull, a.attidentity, a.attgenerated)
                   FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0
                     AND NOT a.attisdropped ORDER BY a.attnum) AS columns,
             ARRAY(SELECT pg_get_constraintdef(k.oid)
                   FROM pg_constraint k WHERE k.conrelid = c.oid ORDER BY k.conname) AS constraints
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND c.relname = ANY($1::text[])
      ORDER BY c.relname COLLATE "C"
    `,
      [tables],
    );
    if (schema.length !== tables.length) {
      throw new Error('Recovery inventory schema is missing a relation');
    }
    schemaDigest = digestDocument(schema);
    for (const [dataset, p] of Object.entries(projections)) {
      const presence = p.presence?.map(
        (column) => `'${column}_present', r.${column} IS NOT NULL`,
      );
      const presenceJson = presence
        ? ` || jsonb_build_object(${presence.join(', ')})`
        : '';
      const { rows: entries } = await client.query<{
        id: string[];
        holder: string | null;
        content: string;
        pending: boolean;
        proof_hash: string | null;
        numeric_fields: Record<string, string>;
      }>(
        `
        SELECT ARRAY[${p.key.map((key) => `r.${key}::text`).join(', ')}] AS id,
               (${p.holder})::text AS holder,
               ((to_jsonb(r) - $1::text[])${presenceJson})::text AS content,
               ${dataset === 'identity_password_changes' ? 'r.proof_hash' : 'NULL'} AS proof_hash,
               COALESCE((SELECT jsonb_object_agg(field, value::text)
                 FROM jsonb_each(to_jsonb(r)) AS entry(field, value)
                 WHERE jsonb_typeof(value) = 'number'), '{}'::jsonb) AS numeric_fields,
               ${p.pending ?? 'false'} AS pending
        FROM public.${p.table} r ${p.join ?? ''} WHERE ${p.filter ?? 'true'}
        LIMIT $2
      `,
        [p.omit ?? [], remaining + 1],
      );
      remaining -= entries.length;
      if (remaining < 0)
        throw new Error('Recovery inventory row limit exceeded');
      rows.set(
        dataset,
        entries.map((row) => {
          const inventory = inventoryRow(
            referenceKey,
            dataset,
            row.id,
            row.holder,
            row.content,
            row.pending,
          );
          snapshot.push({
            dataset,
            rowRef: inventory.rowRef,
            holder: row.holder,
            data: {
              ...(JSON.parse(row.content) as Record<string, unknown>),
              ...row.numeric_fields,
            },
            sensitiveProofHash: row.proof_hash ?? undefined,
          });
          return inventory;
        }),
      );
    }

    const identities = await client.query<{
      method: 'password' | 'apple';
      value: string;
      holder: string;
    }>(`
      SELECT 'password' AS method, email AS value, id::text AS holder FROM public.users WHERE email IS NOT NULL
      UNION ALL
      SELECT 'apple', provider_subject, user_id::text FROM public.auth_identities WHERE provider = 'apple'
    `);
    const presentIdentities = new Map<string, string | null>();
    for (const { method, value, holder } of identities.rows) {
      const ref = verifiedIdentityReference(method, value, referenceKey);
      const owner = hmacRecoveryReference(holder, referenceKey);
      presentIdentities.set(
        ref,
        !presentIdentities.has(ref) || presentIdentities.get(ref) === owner
          ? owner
          : null,
      );
    }
    const suppression = new Map<string, (typeof records)[number]>();
    const revocations: SignedEvidenceRecord[] = [];
    const intents = new Map<string, SignedEvidenceRecord[]>();
    const intentEventTypes = new Set([
      'INTENT_RESERVED',
      'EFFECT_COMMITTED',
      'INTENT_CLOSED_NO_EFFECT',
    ]);
    for (const record of records) {
      if (intentEventTypes.has(record.eventType)) {
        const scope = canonicalJson([record.holderRef, record.operationRef]);
        const events = intents.get(scope) ?? [];
        events.push(record);
        intents.set(scope, events);
      }
      if (record.eventType === 'IDENTITY_SUPPRESSED' && record.identityRef) {
        suppression.set(record.identityRef, record);
      } else if (
        record.eventType === 'IDENTITY_SUPPRESSION_RELEASED' &&
        record.identityRef
      ) {
        suppression.delete(record.identityRef);
      }
      if (
        [
          'PROVIDER_REVOCATION_CONFIRMED',
          'DELETION_PROVIDER_SIMULATED',
          ...Object.values(appleDeletionTerminalEvents),
        ].includes(record.eventType)
      ) {
        revocations.push(record);
      }
    }
    if (suppression.size + revocations.length + intents.size > remaining) {
      throw new Error('Recovery inventory row limit exceeded');
    }
    rows.set(
      'intent_evidence',
      [...intents].map(([scope, events]) => {
        const [reservation, terminal] = events;
        const pending =
          events.length !== 2 ||
          reservation.eventType !== 'INTENT_RESERVED' ||
          !reservation.holderRef ||
          !reservation.operationRef ||
          !reservation.requestDigest ||
          terminal.eventType === 'INTENT_RESERVED' ||
          terminal.requestDigest !== reservation.requestDigest ||
          (terminal.eventType === 'EFFECT_COMMITTED' &&
            (!terminal.effectDigest ||
              !terminal.receiptDigest ||
              (terminal.revision === undefined) !==
                (terminal.previousRevision === undefined)));
        return {
          ...inventoryRow(
            referenceKey,
            'intent_evidence',
            [scope],
            null,
            events.map((event) => event.digest),
            pending,
          ),
          holderRef: reservation.holderRef ?? null,
        };
      }),
    );
    rows.set(
      'identity_suppression_evidence',
      [...suppression].map(([identityRef, record]) => ({
        ...inventoryRow(
          referenceKey,
          'identity_suppression_evidence',
          [identityRef],
          null,
          [record.digest, presentIdentities.get(identityRef)],
          presentIdentities.has(identityRef),
        ),
        // A re-created holder must not be scoped only to the old holder.
        holderRef:
          presentIdentities.has(identityRef) &&
          presentIdentities.get(identityRef) !== record.holderRef
            ? null
            : (record.holderRef ?? null),
      })),
    );
    rows.set(
      'provider_revocation_evidence',
      revocations.map((record) => ({
        ...inventoryRow(
          referenceKey,
          'provider_revocation_evidence',
          [record.eventId],
          null,
          record.digest,
          record.eventType === 'DELETION_PROVIDER_SIMULATED',
        ),
        holderRef: record.holderRef ?? null,
      })),
    );
    eventLinks = linkRecoveryEvents(
      records,
      snapshot,
      referenceKey,
      presentIdentities,
    );
    await client.query('COMMIT');
  } catch (error) {
    discard = true;
    throw error;
  } finally {
    client.release(discard);
  }
  return signRecoveryInventory(
    {
      cut,
      side: input.side,
      observation,
      schemaDigest,
    },
    rows,
    input.privateKey,
    input.publicKey,
    eventLinks,
  );
}
