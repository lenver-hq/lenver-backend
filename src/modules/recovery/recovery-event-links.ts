import {
  appleDeletionTerminalEvents,
  appleDeletionTerminalStatus,
} from './deletion-provider-evidence';
import { createHash } from 'node:crypto';
import type { SignedEvidenceRecord } from './recovery-evidence';
import {
  canonicalJson,
  hmacRecoveryReference,
  verifiedIdentityReference,
} from './recovery-evidence';
import type {
  RecoveryEventLink,
  RecoveryEventState,
} from './recovery-inventory';

type Fields = Record<string, unknown>;
export type RecoverySnapshotRow = {
  dataset: string;
  rowRef: string;
  holder: string | null;
  data: Fields;
  sensitiveProofHash?: string;
};

const financialOperations = new Set([
  'mvp.account.open',
  'mvp.transactions.register',
  'mvp.ofx.confirm',
  'mvp.check.confirm',
  'mvp.recovery.confirm',
  'mvp.audit.confirm',
  'transactions.create',
]);
const intentTypes = new Set([
  'INTENT_RESERVED',
  'INTENT_CLOSED_NO_EFFECT',
  'EFFECT_COMMITTED',
]);

const groupBy = <T>(values: readonly T[], key: (value: T) => string) => {
  const groups = new Map<string, T[]>();
  for (const value of values) {
    const index = key(value);
    const group = groups.get(index);
    if (group) group.push(value);
    else groups.set(index, [value]);
  }
  return groups;
};

const object = (value: unknown): Fields =>
  value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Fields)
    : {};

const instant = (value: unknown) =>
  typeof value === 'string' && Number.isFinite(Date.parse(value))
    ? new Date(value).toISOString()
    : undefined;

// Compare SQL timestamps at their stored precision, accepting only equivalent padding.
const timestamp = (value: unknown) =>
  typeof value === 'string'
    ? value
        .replace(' ', 'T')
        .replace(/\+00(?::00)?$/, 'Z')
        .replace(/(?:\.0+|(\.\d*?[1-9])0+)Z$/, '$1Z')
    : undefined;

function correspondingFields(
  actual: Fields,
  receipt: Fields,
  fields: Record<string, string>,
): boolean {
  return Object.entries(fields).every(([key, column]) => {
    const expected = receipt[key];
    const stored = actual[column];
    if (column.endsWith('_at') || column === 'coverage_start')
      return (
        timestamp(expected) !== undefined &&
        timestamp(expected) === timestamp(stored)
      );
    if (typeof expected === 'number' && typeof stored === 'string')
      return Number.isSafeInteger(expected) && String(expected) === stored;
    return expected !== undefined && expected === stored;
  });
}

function deletionProviderAtPurge(
  tombstone: Record<string, unknown>,
  request?: Record<string, unknown>,
) {
  return {
    providerRequired:
      request?.provider_required === true ||
      typeof tombstone.apple_provider_status === 'string',
    providerEvidencePreserved:
      typeof tombstone.apple_provider_had_credential === 'boolean'
        ? tombstone.apple_provider_had_credential
        : request?.provider_refresh_token_ciphertext_present === true &&
          request.provider_refresh_token_identity_id !== null,
  };
}

/** All candidates come from the same bounded SQL snapshot as the inventory. */
export function linkRecoveryEvents(
  records: readonly SignedEvidenceRecord[],
  snapshot: readonly RecoverySnapshotRow[],
  key: Buffer,
  identities: ReadonlyMap<string, string | null>,
): RecoveryEventLink[] {
  const hmac = (value: string) => hmacRecoveryReference(value, key);
  const digest = (value: unknown) => hmac(canonicalJson(value));
  const acceptedEffectMatches = (
    effectDigest: string | undefined,
    stored: unknown,
    effect: Fields,
  ) => {
    const iso = instant(stored);
    return (
      iso !== undefined &&
      (effectDigest === digest({ ...effect, acceptedAt: iso }) ||
        effectDigest === digest({ ...effect, acceptedAt: stored }))
    );
  };
  const operationRef = (operation: string, value: unknown) =>
    `${operation}:${digest(value).split(':').at(-1)}`;
  const data = groupBy(snapshot, (row) => row.dataset);
  const holders = groupBy(snapshot, (row) => row.holder ?? '');
  const related = groupBy(
    records.filter((record) => record.eventType !== 'COVERAGE_SEAL'),
    (record) => record.operationRef ?? '',
  );
  const lookups = new Map<string, Map<string, RecoverySnapshotRow[]>>();
  function find(dataset: string, field: string, value: unknown) {
    const index = `${dataset}:${field}`;
    let lookup = lookups.get(index);
    if (!lookup) {
      lookup = groupBy(data.get(dataset) ?? [], (row) =>
        canonicalJson(row.data[field]),
      );
      lookups.set(index, lookup);
    }
    return lookup.get(canonicalJson(value)) ?? [];
  }

  const methodRefs = groupBy(
    data.get('identity_method_receipts') ?? [],
    (row) =>
      operationRef(`auth.${String(row.data.action)}`, [
        row.holder,
        row.data.family_id,
        row.data.operation_id,
      ]),
  );
  const changeRefs = groupBy(
    data.get('identity_password_changes') ?? [],
    (row) =>
      operationRef('auth.password_change', [
        row.holder,
        row.data.family_id,
        row.data.operation_id,
      ]),
  );
  const proofRefs = groupBy(
    data.get('mvp_contextual_authorizations') ?? [],
    (row) => operationRef('deletions.reauthenticate', row.data.id),
  );
  const deletionRefs = groupBy(
    data.get('account_deletion_tombstones') ?? [],
    (row) =>
      operationRef('deletions.accept', [row.holder, row.data.request_id]),
  );
  const expiryRefs = groupBy(
    (data.get('account_deletion_tombstones') ?? []).filter((row) =>
      instant(row.data.status_expired_at),
    ),
    (row) =>
      operationRef('deletions.status_expiry', [
        row.holder,
        row.data.request_id,
        instant(row.data.status_expired_at),
      ]),
  );

  function resolve(event: SignedEvidenceRecord): RecoveryEventLink {
    const links = new Map<string, RecoverySnapshotRow>();
    const result = (state: RecoveryEventState): RecoveryEventLink => ({
      eventId: event.eventId,
      eventDigest: event.digest,
      holderRef: event.holderRef ?? null,
      state,
      rows: [...links.keys()].sort(),
    });
    const add = (row: RecoverySnapshotRow) => links.set(row.rowRef, row);
    const sameHolder = (row: RecoverySnapshotRow) =>
      row.holder !== null && hmac(row.holder) === event.holderRef;
    const scoped = (rows: RecoverySnapshotRow[]) => rows.filter(sameHolder);
    const verifiedPurgeForHolder = () => {
      const tombstones = scoped(data.get('account_deletion_tombstones') ?? []);
      return tombstones.some((tombstone) => {
        const requestId = tombstone.data.request_id;
        const acceptedAt = instant(tombstone.data.accepted_at);
        if (!requestId || !acceptedAt) return false;
        const holderRows = holders.get(tombstone.holder ?? '') ?? [];
        const deletionOperation = operationRef('deletions.accept', [
          tombstone.holder,
          requestId,
        ]);
        const chain = related.get(deletionOperation) ?? [];
        const matching = (kind: string) =>
          chain.filter((record) => record.eventType === kind);
        const [accepted] = matching('DELETION_ACCEPTED');
        const [sessionsRevoked] = matching('SESSION_REVOKED');
        const [purgePrepared] = matching('DELETION_PURGE_PREPARED');
        const [purged] = matching('DELETION_DATA_PURGED');
        const request = find(
          'account_deletion_requests',
          'request_id',
          requestId,
        ).find((row) => row.holder === tombstone.holder);
        const { providerRequired, providerEvidencePreserved } =
          deletionProviderAtPurge(tombstone.data, request?.data);
        const onlyRetainedRows = holderRows.every((row) =>
          [
            'account_deletion_tombstones',
            'account_deletion_requests',
            'provider_revocation_state',
          ].includes(row.dataset),
        );
        return Boolean(
          accepted &&
          sessionsRevoked &&
          purgePrepared &&
          purged &&
          accepted.holderRef === event.holderRef &&
          accepted.requestDigest ===
            hmac(JSON.stringify(['delete_account', requestId])) &&
          accepted.sequence < sessionsRevoked.sequence &&
          sessionsRevoked.sequence < purgePrepared.sequence &&
          purgePrepared.sequence < purged.sequence &&
          matching('DELETION_ACCEPTED').length === 1 &&
          matching('SESSION_REVOKED').length === 1 &&
          matching('DELETION_PURGE_PREPARED').length === 1 &&
          matching('DELETION_DATA_PURGED').length === 1 &&
          acceptedEffectMatches(
            accepted.effectDigest,
            tombstone.data.accepted_at,
            { providerRequired },
          ) &&
          acceptedEffectMatches(
            sessionsRevoked.effectDigest,
            tombstone.data.accepted_at,
            { scope: 'all-families' },
          ) &&
          purgePrepared.effectDigest ===
            digest({ providerRequired, localPurge: true }) &&
          purged.effectDigest ===
            digest({
              dataStatus: 'complete',
              providerStatus: providerRequired ? 'pending' : 'not_applicable',
              providerEvidencePreserved,
              remainingData: 0,
              liveSessions: 0,
              tombstoneCompleted: true,
            }) &&
          Boolean(tombstone.data.completed_at) &&
          Boolean(tombstone.data.purge_evidence_recorded_at) &&
          (!request || request.data.data_status === 'complete') &&
          holderRows.every(
            (row) =>
              row.dataset !== 'refresh_sessions' ||
              row.data.revoked_at_present === true,
          ) &&
          onlyRetainedRows &&
          (request ||
            (instant(tombstone.data.status_expired_at) &&
              instant(tombstone.data.status_expiry_recorded_at) &&
              (!providerRequired ||
                tombstone.data.apple_provider_terminal_at))),
        );
      });
    };
    // A keyed operation can belong to several independent holders. An opaque,
    // globally scoped operation reference must identify exactly one holder.
    const [operation, id] = event.operationRef?.split(':') ?? [];
    const keyed =
      financialOperations.has(operation) ||
      operation === 'accounts.create.v2' ||
      operation === 'mvp.intent.acknowledge';
    const reference = event.operationRef;
    if (
      !operation ||
      !id ||
      reference !== `${operation}:${id}` ||
      !event.holderRef ||
      !event.requestDigest
    )
      return result('INCONCLUSIVE');
    const group = (related.get(reference) ?? []).filter(
      (record) => !keyed || record.holderRef === event.holderRef,
    );
    if (
      group.some(
        (record) =>
          record.holderRef !== event.holderRef ||
          record.requestDigest !== event.requestDigest,
      )
    )
      return result('DIVERGENT');

    if (operation === 'deletions.accept') {
      const rejected = group.filter(
        (record) => record.eventType === 'DELETION_REJECTED_NO_COMMIT',
      );
      if (rejected.length) {
        const prepared = group.filter(
          (record) => record.eventType === 'DELETION_REQUEST_PREPARED',
        );
        const accepted = group.filter(
          (record) => record.eventType === 'DELETION_ACCEPTED',
        );
        const holderRows = snapshot.filter(sameHolder);
        const hasAcceptanceState = holderRows.some((row) =>
          ['account_deletion_requests', 'account_deletion_tombstones'].includes(
            row.dataset,
          ),
        );
        const cleanRejection =
          rejected.length === 1 &&
          prepared.length === 1 &&
          accepted.length === 0 &&
          !hasAcceptanceState &&
          !group.some((record) =>
            [
              'DELETION_PURGE_PREPARED',
              'DELETION_DATA_PURGED',
              'IDENTITY_SUPPRESSED',
              'DELETION_APPLE_PREPARED',
              ...Object.values(appleDeletionTerminalEvents),
            ].includes(record.eventType),
          ) &&
          prepared[0].sequence < rejected[0].sequence &&
          !rejected[0].effectDigest &&
          !rejected[0].receiptDigest &&
          rejected[0].revision === undefined &&
          rejected[0].previousRevision === undefined;
        if (!cleanRejection) return result('DIVERGENT');
        return result('REJECTED_NO_COMMIT');
      }
    }

    if (event.eventType === 'PROVIDER_REVOCATION_CONFIRMED') {
      if (!event.identityRef) return result('INCONCLUSIVE');
      const matchingEvents = group.filter(
        (record) =>
          record.eventType === 'PROVIDER_REVOCATION_CONFIRMED' &&
          record.identityRef === event.identityRef,
      );
      if (matchingEvents.length !== 1) return result('DIVERGENT');
      const identitiesForRef = (data.get('auth_identities') ?? []).filter(
        (row) =>
          row.data.provider === 'apple' &&
          typeof row.data.provider_subject === 'string' &&
          verifiedIdentityReference('apple', row.data.provider_subject, key) ===
            event.identityRef,
      );
      const [identity] = identitiesForRef;
      if (!identity) return result('CONFIRMED_LOST');
      if (identitiesForRef.length !== 1 || !sameHolder(identity))
        return result('DIVERGENT');
      add(identity);
      return result(
        identity.data.revoked_at_present === true &&
          !identity.data.provider_refresh_token_ciphertext_present
          ? 'PRESERVED'
          : 'INCONCLUSIVE',
      );
    }

    if (intentTypes.has(event.eventType)) {
      const reservations = group.filter(
        (record) => record.eventType === 'INTENT_RESERVED',
      );
      const terminals = group.filter(
        (record) =>
          record.eventType === 'EFFECT_COMMITTED' ||
          record.eventType === 'INTENT_CLOSED_NO_EFFECT',
      );
      const [reservation] = reservations;
      const [terminal] = terminals;
      if (
        group.length !== reservations.length + terminals.length ||
        reservations.length > 1 ||
        terminals.length > 1 ||
        (terminal && reservation && terminal.sequence <= reservation.sequence)
      )
        return result('DIVERGENT');
      if (!reservation || !terminal) return result('INCONCLUSIVE');
      if (
        terminal.eventType === 'INTENT_CLOSED_NO_EFFECT' &&
        (terminal.effectDigest ||
          terminal.receiptDigest ||
          terminal.previousRevision !== undefined ||
          terminal.revision !== undefined)
      )
        return result('DIVERGENT');
      if (terminal !== event) {
        const verified = resolve(terminal);
        return { ...result(verified.state), rows: verified.rows };
      }

      const effect = (
        request: string,
        value: unknown,
        receipt: unknown,
        revision?: string,
      ) => {
        const previous =
          revision && /^\d+$/.test(revision)
            ? (BigInt(revision) - 1n).toString()
            : undefined;
        return result(
          hmac(request) === event.requestDigest &&
            digest(value) === event.effectDigest &&
            digest(receipt) === event.receiptDigest &&
            event.previousRevision === previous &&
            event.revision === revision
            ? 'PRESERVED'
            : 'DIVERGENT',
        );
      };
      if (!keyed && event.eventType === 'INTENT_CLOSED_NO_EFFECT')
        return result('INCONCLUSIVE');
      if (
        operation === 'mvp.intent.acknowledge' &&
        event.eventType === 'EFFECT_COMMITTED'
      ) {
        const candidates = scoped(find('mvp_write_intents', 'intent_key', id));
        const [intent] = candidates;
        if (
          !intent ||
          candidates.length !== 1 ||
          !intent.data.acknowledged_at ||
          intent.data.status === 'reserved'
        )
          return result(candidates.length ? 'DIVERGENT' : 'CONFIRMED_LOST');
        add(intent);
        return effect(
          requestHashOf(['mvp.intent.acknowledge', 1, intent.holder, id]),
          { intentKey: id, acknowledged: true },
          { acknowledged: true },
        );
      }
      if (keyed) {
        const accountCreation = operation === 'accounts.create.v2';
        const receiptRows = find(
          accountCreation ? 'account_creation_receipts' : 'idempotency_keys',
          'idempotency_key',
          id,
        );
        const receipts = scoped(receiptRows);
        const intents = scoped(find('mvp_write_intents', 'intent_key', id));
        const anchors = accountCreation
          ? []
          : scoped(find('mvp_protected_receipt_anchors', 'intent', id));
        const [intent] = intents;
        const [receipt] = receipts;
        const [anchor] = anchors;
        for (const row of [...intents, ...receipts, ...anchors]) add(row);
        const financialEffects = [
          ['transactions', 'mvp_write_key'],
          ['mvp_balance_checks', 'mvp_write_key'],
          ['mvp_expense_recoveries', 'mvp_write_key'],
          ['mvp_movement_versions', 'mvp_write_key'],
          ['mvp_base_versions', 'write_key'],
          ['mvp_attribution_versions', 'write_key'],
          ...(operation === 'mvp.ofx.confirm'
            ? [
                ['mvp_ofx_identities', 'batch_key'],
                ['transactions', 'mvp_ofx_batch_key'],
              ]
            : []),
        ].flatMap(([dataset, field]) => scoped(find(dataset, field, id)));
        if (
          receipts.length > 1 ||
          intents.length > 1 ||
          anchors.length > 1 ||
          (intent &&
            (intent.data.operation !== operation ||
              typeof intent.data.request_hash !== 'string' ||
              hmac(intent.data.request_hash) !== event.requestDigest))
        )
          return result('DIVERGENT');
        if (event.eventType === 'INTENT_CLOSED_NO_EFFECT') {
          if (
            receipt ||
            anchor ||
            financialEffects.length ||
            (intent && intent.data.status !== 'closed_no_effect')
          )
            return result('DIVERGENT');
          return result(intent ? 'PRESERVED' : 'INCONCLUSIVE');
        }
        if (!receipt) {
          if (intent || anchor || financialEffects.length)
            return result('DIVERGENT');
          if (
            event.eventType === 'EFFECT_COMMITTED' &&
            verifiedPurgeForHolder()
          )
            return result('LEGITIMATELY_REMOVED');
          return result('CONFIRMED_LOST');
        }
        const response = object(receipt.data.response);
        if (operation === 'mvp.ofx.confirm') {
          const match =
            intent &&
            anchors.length === 0 &&
            ofxBatchEffect(
              id,
              response,
              intent,
              receipt,
              financialEffects,
              find,
            );
          if (!match || match.rows.some((row) => !sameHolder(row)))
            return result('DIVERGENT');
          for (const row of match.rows) add(row);
          return effect(match.requestHash, match.proof, match.receipt);
        }
        const anchoredAudit =
          operation === 'mvp.audit.confirm' &&
          [
            'correct',
            'invalidate',
            'replace_check',
            'correct_base',
            'suspend_base',
          ].includes(String(response.action));
        if (
          (!accountCreation && !intent && !(anchoredAudit && anchor)) ||
          (anchoredAudit && !anchor) ||
          typeof receipt.data.request_hash !== 'string' ||
          (intent &&
            (intent.data.status !== 'committed' ||
              intent.data.request_hash !== receipt.data.request_hash)) ||
          (anchor &&
            (anchor.data.request_hash !== receipt.data.request_hash ||
              anchor.data.effect_id !== response.id ||
              (intent &&
                anchor.data.environment !== intent.data.environment))) ||
          (response.authorId !== undefined &&
            response.authorId !== receipt.holder)
        )
          return result('DIVERGENT');
        const match = financialEffect(
          operation,
          response,
          financialEffects,
          find,
        );
        if (
          !match ||
          match.rows.some((row) => !sameHolder(row)) ||
          (accountCreation && receipt.data.account_id !== response.id) ||
          (intent &&
            operation !== 'mvp.account.open' &&
            intent.data.target_id !== match.target)
        )
          return result('DIVERGENT');
        const [primaryEffect] = match.rows;
        const conflicts = find(
          accountCreation ? 'account_creation_receipts' : 'idempotency_keys',
          'user_id',
          receipt.holder,
        ).filter(
          (candidate) =>
            candidate !== receipt &&
            object(candidate.data.response).id === primaryEffect.data.id,
        );
        if (conflicts.length) return result('DIVERGENT');
        for (const row of match.rows) add(row);
        return effect(
          receipt.data.request_hash,
          match.value,
          response,
          match.revision,
        );
      }

      const witness = find(
        'identity_recovery_receipts',
        'operation_ref',
        event.operationRef,
      );
      const candidates = [
        ...witness,
        ...(methodRefs.get(reference) ?? []),
        ...(changeRefs.get(reference) ?? []),
        ...(proofRefs.get(reference) ?? []),
      ];
      const [row] = candidates;
      if (!row) return result('CONFIRMED_LOST');
      if (candidates.length !== 1 || !sameHolder(row))
        return result('DIVERGENT');
      add(row);
      const value = row.data;
      if (
        row.dataset === 'identity_recovery_receipts' &&
        typeof value.request_ref === 'string' &&
        typeof value.effect_ref === 'string'
      )
        return effect(value.request_ref, value.effect_ref, {
          operationRef: event.operationRef,
          effectRef: value.effect_ref,
        });
      if (
        row.dataset === 'identity_method_receipts' &&
        typeof value.recovery_request_ref === 'string'
      )
        return effect(
          value.recovery_request_ref,
          { action: value.action },
          { familyId: value.family_id, operationId: value.operation_id },
        );
      if (row.dataset === 'identity_password_changes' && value.committed_at) {
        const receipt = {
          familyId: value.family_id,
          operationId: value.operation_id,
          proofHash: row.sensitiveProofHash,
        };
        return result(
          row.sensitiveProofHash &&
            digest(receipt) === event.receiptDigest &&
            digest({ type: 'password-credential-replaced' }) ===
              event.effectDigest
            ? 'INCONCLUSIVE'
            : 'DIVERGENT',
        );
      }
      if (
        row.dataset === 'mvp_contextual_authorizations' &&
        object(value.terms).action === 'delete_account' &&
        object(value.terms).requestId === value.intent &&
        String(value.revision) === '1' &&
        event.revision === undefined
      ) {
        const issuedAt = instant(value.issued_at);
        const deadline = instant(value.session_expires_at);
        if (!deadline || !issuedAt) return result('DIVERGENT');
        const expiresAt = new Date(
          Math.min(Date.parse(issuedAt) + 300_000, Date.parse(deadline)),
        ).toISOString();
        const requestHash = requestHashOf({
          action: 'delete_account',
          requestId: value.intent,
        });
        if (value.request_hash !== requestHash) return result('DIVERGENT');
        return effect(
          JSON.stringify([
            row.holder,
            value.family,
            value.method,
            value.intent,
            requestHash,
            deadline,
          ]),
          { action: 'delete_account', proofId: value.id, issuedAt, expiresAt },
          { proofId: value.id, expiresIn: 300 },
        );
      }
      return result('INCONCLUSIVE');
    }

    const candidates =
      deletionRefs.get(reference) ?? expiryRefs.get(reference) ?? [];
    const [tombstone] = candidates;
    if (!tombstone) return result('INCONCLUSIVE');
    if (candidates.length !== 1 || !sameHolder(tombstone))
      return result('DIVERGENT');
    add(tombstone);
    const t = tombstone.data;
    const requests = find(
      'account_deletion_requests',
      'request_id',
      t.request_id,
    );
    const [request] = requests;
    if (requests.length > 1 || (request && !sameHolder(request)))
      return result('DIVERGENT');
    if (request) add(request);
    const acceptedAt = instant(t.accepted_at);
    const holderRows = holders.get(tombstone.holder ?? '') ?? [];
    const noLiveSessions = holderRows.every(
      (row) =>
        row.dataset !== 'refresh_sessions' ||
        row.data.revoked_at_present === true,
    );
    const purged = holderRows.every((row) =>
      [
        'account_deletion_tombstones',
        'account_deletion_requests',
        'provider_revocation_state',
      ].includes(row.dataset),
    );
    const requestState = request?.data;
    const { providerRequired, providerEvidencePreserved } =
      deletionProviderAtPurge(t, requestState);
    const expiredRetentionVerified = Boolean(
      !requestState &&
      instant(t.status_expired_at) &&
      instant(t.status_expiry_recorded_at) &&
      instant(t.purge_evidence_recorded_at) &&
      instant(t.completed_at) &&
      purged,
    );
    const unique = (kind: string, identityRef?: string) =>
      group.filter(
        (record) =>
          record.eventType === kind && record.identityRef === identityRef,
      );
    if (unique(event.eventType, event.identityRef).length !== 1)
      return result('DIVERGENT');
    const preceding = (kind: string, identityRef?: string) => {
      const matches = unique(kind, identityRef);
      return matches.length === 1 && matches[0].sequence < event.sequence;
    };
    const matching = (value: unknown) => event.effectDigest === digest(value);
    if (operation === 'deletions.status_expiry') {
      const terminalAt = instant(t.status_expired_at);
      if (
        !terminalAt ||
        hmac(
          JSON.stringify(['delete_status_expiry', t.request_id, terminalAt]),
        ) !== event.requestDigest ||
        !matching({ terminalAt, retentionDays: 30 }) ||
        request ||
        !purged ||
        !t.completed_at ||
        !t.status_expiry_recorded_at
      )
        return result('DIVERGENT');
      const acceptance =
        related.get(
          operationRef('deletions.accept', [tombstone.holder, t.request_id]),
        ) ?? [];
      const purge = acceptance.filter(
        (record) => record.eventType === 'DELETION_DATA_PURGED',
      );
      if (purge.length !== 1 || purge[0].sequence >= event.sequence)
        return result('INCONCLUSIVE');
      if (event.eventType === 'DELETION_STATUS_EXPIRED')
        return result(
          preceding('DELETION_STATUS_EXPIRY_PREPARED')
            ? 'LEGITIMATELY_REMOVED'
            : 'INCONCLUSIVE',
        );
      if (event.eventType === 'DELETION_STATUS_EXPIRY_PREPARED') {
        const [expiry] = unique('DELETION_STATUS_EXPIRED');
        return result(
          expiry &&
            expiry.sequence > event.sequence &&
            expiry.effectDigest === event.effectDigest
            ? 'LEGITIMATELY_REMOVED'
            : 'INCONCLUSIVE',
        );
      }
      return result('INCONCLUSIVE');
    }
    if (
      hmac(JSON.stringify(['delete_account', t.request_id])) !==
        event.requestDigest ||
      (requestState &&
        timestamp(requestState.accepted_at) !== timestamp(t.accepted_at)) ||
      unique('DELETION_REJECTED_NO_COMMIT').length
    )
      return result('DIVERGENT');

    const [accepted] = unique('DELETION_ACCEPTED');
    const [prepared] = unique('DELETION_REQUEST_PREPARED');
    const identityPreparations = group.filter(
      (record) => record.eventType === 'DELETION_IDENTITY_PREPARED',
    );
    const refs = identityPreparations
      .map((record) => record.identityRef)
      .sort();
    if (
      !prepared ||
      !accepted ||
      !acceptedAt ||
      unique('DELETION_ACCEPTED').length !== 1 ||
      unique('DELETION_REQUEST_PREPARED').length !== 1 ||
      prepared.sequence >= accepted.sequence ||
      refs.includes(undefined) ||
      refs.length !== new Set(refs).size ||
      identityPreparations.some(
        (record) =>
          record.sequence <= prepared.sequence ||
          record.sequence >= accepted.sequence,
      ) ||
      prepared.effectDigest !== digest(refs)
    )
      return result('INCONCLUSIVE');

    // A completed, retained expiry can intentionally remove the lookup row.
    // Its removed provider attributes cannot be reconstructed from the tombstone.
    if (!requestState && !expiredRetentionVerified)
      return result('INCONCLUSIVE');
    const providerTerminal = group.filter((record) =>
      appleDeletionTerminalStatus(record.eventType),
    );
    if (
      event.eventType === 'DELETION_APPLE_PREPARED' ||
      appleDeletionTerminalStatus(event.eventType)
    ) {
      const [terminal] = providerTerminal;
      const [applePrepared] = unique('DELETION_APPLE_PREPARED');
      const [localPurge] = unique('DELETION_DATA_PURGED');
      if (providerTerminal.length > 1) return result('DIVERGENT');
      if (
        !terminal ||
        !applePrepared ||
        !localPurge ||
        unique('DELETION_APPLE_PREPARED').length !== 1 ||
        unique('DELETION_DATA_PURGED').length !== 1 ||
        !(
          accepted.sequence < localPurge.sequence &&
          localPurge.sequence < applePrepared.sequence &&
          applePrepared.sequence < terminal.sequence
        ) ||
        !purged ||
        !noLiveSessions ||
        !providerRequired ||
        !t.purge_evidence_recorded_at
      )
        return result('INCONCLUSIVE');
      const status = appleDeletionTerminalStatus(terminal.eventType);
      const terminalAt = instant(t.apple_provider_terminal_at);
      if (
        !terminalAt ||
        t.apple_provider_status !== status ||
        t.apple_provider_event_digest !== terminal.digest ||
        t.apple_provider_had_credential !== (status !== 'no_credential') ||
        (requestState &&
          (requestState.status !== 'completed' ||
            requestState.data_status !== 'complete' ||
            requestState.provider_required !== true ||
            requestState.provider_status !== status ||
            requestState.provider_refresh_token_ciphertext_present !== false ||
            requestState.provider_refresh_token_identity_id !== null ||
            instant(requestState.terminal_at) !== terminalAt)) ||
        (expiredRetentionVerified &&
          instant(t.status_expired_at) !== terminalAt)
      )
        return result('INCONCLUSIVE');
      return result(
        expiredRetentionVerified ? 'LEGITIMATELY_REMOVED' : 'PRESERVED',
      );
    }

    switch (event.eventType) {
      case 'DELETION_REQUEST_PREPARED':
      case 'DELETION_ACCEPTED': {
        if (!requestState && !expiredRetentionVerified)
          return result('INCONCLUSIVE');
        const holder = holderRows.find((row) => row.dataset === 'users');
        const revocation = unique('SESSION_REVOKED');
        if (
          revocation.length !== 1 ||
          revocation[0].sequence <= accepted.sequence
        )
          return result('INCONCLUSIVE');

        return result(
          acceptedEffectMatches(accepted.effectDigest, t.accepted_at, {
            providerRequired,
          }) &&
            noLiveSessions &&
            (!holder ||
              instant(holder.data.deletion_requested_at) === acceptedAt) &&
            (!requestState || requestState.data_status !== 'complete' || purged)
            ? expiredRetentionVerified
              ? 'LEGITIMATELY_REMOVED'
              : 'PRESERVED'
            : 'DIVERGENT',
        );
      }
      case 'SESSION_REVOKED':
        return result(
          preceding('DELETION_ACCEPTED') &&
            noLiveSessions &&
            acceptedEffectMatches(event.effectDigest, t.accepted_at, {
              scope: 'all-families',
            })
            ? 'PRESERVED'
            : 'DIVERGENT',
        );
      case 'IDENTITY_SUPPRESSED':
      case 'DELETION_IDENTITY_PREPARED': {
        const [suppressed] = unique('IDENTITY_SUPPRESSED', event.identityRef);
        if (
          !event.identityRef ||
          !refs.includes(event.identityRef) ||
          identities.has(event.identityRef)
        )
          return result('DIVERGENT');
        const until = new Date(
          Date.parse(acceptedAt) + 7 * 86_400_000,
        ).toISOString();
        return result(
          suppressed &&
            unique('IDENTITY_SUPPRESSED', event.identityRef).length === 1 &&
            suppressed.sequence > accepted.sequence &&
            suppressed.suppressionUntil === until
            ? 'PRESERVED'
            : 'INCONCLUSIVE',
        );
      }
      case 'DELETION_PURGE_PREPARED':
      case 'DELETION_DATA_PURGED': {
        const [purge] = unique('DELETION_PURGE_PREPARED');
        const [complete] = unique('DELETION_DATA_PURGED');
        if (
          (!requestState && !expiredRetentionVerified) ||
          !purge ||
          !complete ||
          unique('DELETION_PURGE_PREPARED').length !== 1 ||
          unique('DELETION_DATA_PURGED').length !== 1 ||
          purge.sequence <= accepted.sequence ||
          complete.sequence <= purge.sequence ||
          !t.purge_evidence_recorded_at
        )
          return result('INCONCLUSIVE');
        return result(
          purged &&
            t.completed_at &&
            (!requestState || requestState.data_status === 'complete') &&
            purge.effectDigest ===
              digest({
                providerRequired,
                localPurge: true,
              }) &&
            complete.effectDigest ===
              digest({
                dataStatus: 'complete',
                providerStatus: providerRequired ? 'pending' : 'not_applicable',
                providerEvidencePreserved,
                remainingData: 0,
                liveSessions: 0,
                tombstoneCompleted: true,
              })
            ? expiredRetentionVerified
              ? 'LEGITIMATELY_REMOVED'
              : 'PRESERVED'
            : 'DIVERGENT',
        );
      }
      default:
        return result('INCONCLUSIVE');
    }
  }

  return records
    .filter((record) => record.eventType !== 'COVERAGE_SEAL')
    .map(resolve);
}

function requestHashOf(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

type FindRows = (
  dataset: string,
  field: string,
  value: unknown,
) => RecoverySnapshotRow[];

function ofxBatchEffect(
  batchId: string,
  stored: Fields,
  intent: RecoverySnapshotRow,
  parent: RecoverySnapshotRow,
  effects: RecoverySnapshotRow[],
  find: (
    dataset: string,
    field: string,
    value: unknown,
  ) => RecoverySnapshotRow[],
) {
  const receipt = object(stored.receipt);
  const proof = object(stored.proof);
  const accountId = intent.data.target_id;
  const requestHash = parent.data.request_hash;
  const validRevision = (value: unknown): value is string =>
    typeof value === 'string' && /^[1-9]\d{0,18}$/.test(value);
  if (
    typeof accountId !== 'string' ||
    typeof requestHash !== 'string' ||
    intent.data.status !== 'committed' ||
    intent.data.request_hash !== requestHash ||
    receipt.id !== batchId ||
    receipt.accountId !== accountId ||
    !validRevision(receipt.previousRevision) ||
    !validRevision(receipt.revision) ||
    object(intent.data.terms).previousRevision !== receipt.previousRevision ||
    !instant(receipt.confirmedAt) ||
    !Array.isArray(receipt.items) ||
    !receipt.items.length ||
    receipt.items.length > 100 ||
    !Array.isArray(proof.effects)
  )
    return;

  const rows: RecoverySnapshotRow[] = [];
  if (proof.effects.length) {
    const [source, extra] = find(
      'mvp_ofx_sources',
      'account_id',
      accountId,
    ).filter((row) => row.holder === parent.holder);
    if (!source || extra || source.data.source_digest !== proof.sourceDigest)
      return;
    rows.push(source);
  } else if (proof.sourceDigest !== null) return;

  let revision = BigInt(receipt.previousRevision);
  let proofIndex = 0;
  let matchedEffects = 0;
  for (const [index, value] of receipt.items.entries()) {
    const item = object(value);
    if (item.row !== index + 1) return;
    if (item.status === 'ignored' || item.status === 'ineligible') {
      if (
        typeof item.reason !== 'string' ||
        'movementId' in item ||
        'revision' in item
      )
        return;
      continue;
    }
    if (
      !['imported', 'linked'].includes(String(item.status)) ||
      item.revision !== String(++revision)
    )
      return;
    const witness = object(proof.effects[proofIndex++]);
    const [identity, extraIdentity] = effects.filter(
      (row) =>
        row.dataset === 'mvp_ofx_identities' &&
        row.data.source_row === String(item.row),
    );
    if (
      !identity ||
      extraIdentity ||
      witness.row !== item.row ||
      identity.data.account_id !== accountId ||
      identity.data.identity !== witness.identity ||
      identity.data.fingerprint !== witness.fingerprint ||
      identity.data.child_key !== witness.childKey ||
      identity.data.movement_id !== item.movementId ||
      String(identity.data.revision) !== item.revision
    )
      return;
    const [movement, extraMovement] = find(
      'transactions',
      'id',
      item.movementId,
    ).filter(
      (row) =>
        row.holder === parent.holder && row.data.account_id === accountId,
    );
    if (!movement || extraMovement) return;
    rows.push(identity, movement);
    matchedEffects++;
    if (item.status === 'linked') {
      if (
        witness.childKey !== null ||
        witness.childReceipt !== null ||
        movement.data.mvp_ofx_batch_key !== null ||
        movement.data.mvp_recovery_id !== null
      )
        return;
      continue;
    }
    if (typeof witness.childKey !== 'string') return;
    const [child, extraChild] = find(
      'idempotency_keys',
      'idempotency_key',
      witness.childKey,
    ).filter((row) => row.holder === parent.holder);
    const [childIntent, extraIntent] = find(
      'mvp_write_intents',
      'intent_key',
      witness.childKey,
    ).filter((row) => row.holder === parent.holder);
    const individual = object(witness.childReceipt);
    if (
      !child ||
      extraChild ||
      !childIntent ||
      extraIntent ||
      childIntent.data.operation !== 'mvp.ofx.movement' ||
      childIntent.data.status !== 'committed' ||
      childIntent.data.target_id !== accountId ||
      childIntent.data.environment !== intent.data.environment ||
      childIntent.data.request_hash !== child.data.request_hash ||
      object(childIntent.data.terms).batchId !== batchId ||
      object(childIntent.data.terms).row !== item.row ||
      canonicalJson(child.data.response) !== canonicalJson(individual) ||
      individual.id !== item.movementId ||
      individual.batchId !== batchId ||
      individual.revision !== item.revision ||
      individual.accountId !== accountId ||
      (individual.description ?? null) !== movement.data.description ||
      (individual.occurrenceDay ?? null) !== movement.data.occurrence_day ||
      (individual.occurrenceZone ?? null) !== movement.data.occurrence_zone ||
      (individual.occurrenceDay === null
        ? timestamp(individual.occurredAt) !==
          timestamp(movement.data.occurred_at)
        : individual.occurredAt !== null) ||
      timestamp(individual.occurrenceStart) !==
        timestamp(movement.data.occurred_at) ||
      (individual.occurrenceEnd === null
        ? movement.data.latest_occurrence_at !== null
        : timestamp(individual.occurrenceEnd) !==
          timestamp(movement.data.latest_occurrence_at)) ||
      !correspondingFields(movement.data, individual, {
        type: 'type',
        currency: 'currency',
        amountMinor: 'amount_minor',
        createdAt: 'created_at',
      }) ||
      String(movement.data.mvp_revision) !== item.revision ||
      movement.data.mvp_ofx_batch_key !== batchId ||
      movement.data.mvp_write_key !== witness.childKey ||
      !effects.includes(movement)
    )
      return;
    rows.push(child, childIntent);
    matchedEffects++;
  }
  if (
    proofIndex !== proof.effects.length ||
    matchedEffects !== effects.length ||
    String(revision) !== receipt.revision
  )
    return;
  return { rows, requestHash, proof, receipt };
}

function financialEffect(
  operation: string,
  response: Fields,
  keyedEffects: RecoverySnapshotRow[],
  find: FindRows,
):
  | {
      rows: RecoverySnapshotRow[];
      value: unknown;
      target?: unknown;
      revision?: string;
    }
  | undefined {
  const accountFields = {
    id: 'id',
    name: 'name',
    currency: 'currency',
    createdAt: 'created_at',
  };
  if (operation === 'accounts.create.v2' || operation === 'mvp.account.open') {
    const opening = operation === 'mvp.account.open';
    const account = opening ? object(response.account) : response;
    const [row] = find('accounts', 'id', account.id);
    if (
      !row ||
      keyedEffects.length ||
      !correspondingFields(row.data, account, accountFields)
    )
      return;
    if (!opening) return { rows: [row], value: response };
    const [current] = find('mvp_accounts', 'account_id', account.id);
    const bases = find('mvp_base_versions', 'account_id', account.id).filter(
      (value) =>
        String(value.data.revision) === '1' && value.data.action === 'original',
    );
    const [base] = bases;
    if (
      !current ||
      bases.length !== 1 ||
      response.revision !== '1' ||
      response.principalId !== row.holder ||
      !correspondingFields(base.data, object(response.base), {
        baseMinor: 'base_minor',
        coverageStart: 'coverage_start',
        referenceZone: 'reference_zone',
        confirmedAt: 'created_at',
      })
    )
      return;
    return {
      rows: [row, current, base],
      value: { account, base: response.base, revision: response.revision },
    };
  }

  const legacy = operation === 'transactions.create';
  const registration = operation === 'mvp.transactions.register';
  const candidates = legacy
    ? find('transactions', 'id', response.id).filter(
        (row) => row.data.mvp_write_key === null,
      )
    : keyedEffects.filter(
        (row) =>
          row.data.id === response.id &&
          (operation !== 'mvp.recovery.confirm' ||
            row.dataset === 'mvp_expense_recoveries'),
      );
  const [row] = candidates;
  if (candidates.length !== 1 || (legacy && keyedEffects.length)) return;
  const revision = legacy ? undefined : response.revision;
  if (
    !legacy &&
    (typeof revision !== 'string' ||
      !/^[1-9]\d*$/.test(revision) ||
      String(row.data.mvp_revision ?? row.data.revision) !== revision)
  )
    return;
  const revisionFields =
    typeof revision === 'string'
      ? { previousRevision: (BigInt(revision) - 1n).toString(), revision }
      : {};
  const value: Fields = {
    id: response.id,
    accountId: response.accountId,
    ...revisionFields,
  };
  let target = response.accountId;
  const fields: Record<string, string> = {
    id: 'id',
    accountId: 'account_id',
    createdAt: 'created_at',
  };
  const rows = [row];
  if ((legacy || registration) && row.dataset === 'transactions') {
    if (!legacy && keyedEffects.length !== 1) return;
    Object.assign(fields, {
      type: 'type',
      amountMinor: 'amount_minor',
      currency: 'currency',
      occurredAt: 'occurred_at',
    });
    if (
      (response.description ?? null) !== row.data.description ||
      (legacy && (response.categoryId ?? null) !== row.data.category_id)
    )
      return;
    Object.assign(value, {
      type: response.type,
      amountMinor: response.amountMinor,
      currency: response.currency,
      description: legacy
        ? (response.description ?? null)
        : response.description,
      occurredAt: response.occurredAt,
      ...(legacy ? { categoryId: response.categoryId ?? null } : {}),
    });
  } else if (
    operation === 'mvp.check.confirm' &&
    row.dataset === 'mvp_balance_checks'
  ) {
    if (keyedEffects.length !== 1) return;
    const checkFields = {
      observedMinor: 'observed_minor',
      referenceAt: 'reference_at',
      baseConfirmedAt: 'base_confirmed_at',
      originalCalculatedMinor: 'original_calculated_minor',
      originalDifferenceMinor: 'original_difference_minor',
      createdAt: 'created_at',
    };
    Object.assign(fields, checkFields);
    for (const field of Object.keys(checkFields))
      value[field] = response[field];
  } else if (
    operation === 'mvp.recovery.confirm' &&
    row.dataset === 'mvp_expense_recoveries'
  ) {
    Object.assign(fields, {
      checkId: 'check_id',
      transactionId: 'transaction_id',
      action: 'action',
    });
    target = response.checkId;
    const [movement] = find('transactions', 'id', response.transactionId);
    if (
      !movement ||
      movement.data.account_id !== response.accountId ||
      (response.action === 'create'
        ? keyedEffects.length !== 2 ||
          !keyedEffects.includes(movement) ||
          movement.data.mvp_recovery_id !== row.data.id
        : response.action !== 'link' || keyedEffects.length !== 1)
    )
      return;
    rows.push(movement);
    Object.assign(value, {
      checkId: response.checkId,
      transactionId: response.transactionId,
      action: response.action,
    });
  } else if (operation === 'mvp.audit.confirm' && keyedEffects.length === 1) {
    const action = response.action;
    fields.reason = 'reason';
    if (
      row.dataset === 'mvp_movement_versions' &&
      ['correct', 'invalidate', 'refine_occurrence'].includes(String(action))
    ) {
      fields.transactionId = 'transaction_id';
      target = row.data.transaction_id;
    } else if (
      row.dataset === 'mvp_base_versions' &&
      ['correct_base', 'suspend_base'].includes(String(action))
    ) {
      fields.baseMinor = 'base_minor';
      fields.coverageStart = 'coverage_start';
      fields.referenceZone = 'reference_zone';
    } else if (
      row.dataset === 'mvp_balance_checks' &&
      action === 'replace_check'
    ) {
      delete fields.reason;
      Object.assign(fields, {
        observedMinor: 'observed_minor',
        referenceAt: 'reference_at',
        baseConfirmedAt: 'base_confirmed_at',
        originalCalculatedMinor: 'original_calculated_minor',
        originalDifferenceMinor: 'original_difference_minor',
      });
      const replacements = find(
        'mvp_check_replacements',
        'replacement_id',
        row.data.id,
      );
      const [replacement] = replacements;
      if (
        replacements.length !== 1 ||
        replacement.data.account_id !== row.data.account_id ||
        !correspondingFields(replacement.data, response, {
          replacesCheckId: 'original_id',
          reason: 'reason',
        })
      )
        return;
      rows.push(replacement);
      target = replacement.data.original_id;
    } else if (
      row.dataset === 'mvp_attribution_versions' &&
      ['withdraw_attribution', 'restore_attribution'].includes(String(action))
    ) {
      fields.recoveryId = 'recovery_id';
      target = row.data.recovery_id;
    } else return;
    if (action !== 'replace_check') fields.action = 'action';
    Object.assign(value, { targetId: target, action });
  } else return;
  if (!correspondingFields(row.data, response, fields)) return;
  return {
    rows,
    value,
    target,
    revision: typeof revision === 'string' ? revision : undefined,
  };
}
