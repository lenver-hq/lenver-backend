import type { Pool, PoolClient } from 'pg';
import type { RecoveryEpoch } from '../../common/database/recovery-epoch-context';
import {
  canonicalJson,
  digestDocument,
  hmacRecoveryReference,
} from './recovery-evidence';
import type { SignedEvidenceRecord } from './recovery-evidence';

export type RecoveryReplayEvidenceRef = {
  eventId: string;
  eventDigest: string;
  holderRef: string;
  operationRef: string;
  requestDigest: string;
};

export interface RecoveryReplayPlan {
  evidenceDigest: string;
  tombstones: readonly {
    holder_id: string;
    request_id: string;
    accepted_at: string;
    provider_required: boolean;
    evidence: RecoveryReplayEvidenceRef;
  }[];
  blockedHolders: readonly {
    holder_id: string;
    holderRef: string;
    evidence: readonly RecoveryReplayEvidenceRef[];
  }[];
  revokedAppleMethods: readonly {
    method_id: string;
    identityRef: string;
    evidence: RecoveryReplayEvidenceRef;
  }[];
}

/**
 * This port runs in the recovery operator, with a separately provisioned DB
 * connection. Its verifier must pin the complete independently sealed J/K
 * prefix and check the target and plans for every impacted holder. Unresolved
 * provider revocations/credentials must map to blocked holders. If a
 * restriction cannot be mapped, verification fails. Identity suppressions
 * stay in the verified J/K stream and must be available to the runtime
 * verifier before admitting the epoch.
 */
export interface RecoveryReplayAuthority {
  withVerifiedReplay<T>(
    work: (epoch: RecoveryEpoch, plan: RecoveryReplayPlan) => Promise<T>,
  ): Promise<T>;
}

export function recoveryReplayDigest(
  {
    epoch,
    sourceGeneration,
    schemaMarker,
  }: Omit<RecoveryEpoch, 'replayDigest' | 'evidenceDigest'>,
  plan: RecoveryReplayPlan,
) {
  return digestDocument({
    epoch,
    sourceGeneration,
    schemaMarker,
    evidenceDigest: plan.evidenceDigest,
    tombstones: plan.tombstones.map(
      ({ holder_id, request_id, accepted_at, provider_required, evidence }) => [
        holder_id,
        request_id,
        accepted_at,
        provider_required,
        evidence,
      ],
    ),
    blockedHolders: plan.blockedHolders.map(
      ({ holder_id, holderRef, evidence }) => [
        holder_id,
        holderRef,
        [...evidence],
      ],
    ),
    revokedAppleMethods: plan.revokedAppleMethods.map(
      ({ method_id, identityRef, evidence }) => [
        method_id,
        identityRef,
        evidence,
      ],
    ),
  });
}

export function verifyRecoveryReplayPlan(
  records: readonly SignedEvidenceRecord[],
  plan: RecoveryReplayPlan,
  referenceKey: Buffer,
): boolean {
  const validDigest = (value: string) => /^[a-f0-9]{64}$/.test(value);
  const eventRef = (record: SignedEvidenceRecord) => ({
    eventId: record.eventId,
    eventDigest: record.digest,
    holderRef: record.holderRef ?? '',
    operationRef: record.operationRef ?? '',
    requestDigest: record.requestDigest ?? '',
  });
  const byId = new Map(records.map((record) => [record.eventId, record]));
  const accepted = records.filter(
    (record) => record.eventType === 'DELETION_ACCEPTED',
  );
  const sessionRevocations = records.filter(
    (record) => record.eventType === 'SESSION_REVOKED',
  );
  const confirmedMethods = records.filter(
    (record) => record.eventType === 'PROVIDER_REVOCATION_CONFIRMED',
  );
  if (
    accepted.length !== plan.tombstones.length ||
    confirmedMethods.length !== plan.revokedAppleMethods.length
  )
    return false;

  const expectedTombstones = [...accepted].sort((a, b) =>
    (a.operationRef ?? '').localeCompare(b.operationRef ?? ''),
  );
  const actualTombstones = [...plan.tombstones].sort((a, b) =>
    a.evidence.operationRef.localeCompare(b.evidence.operationRef),
  );
  if (
    expectedTombstones.some((record, index) => {
      const item = actualTombstones[index];
      if (
        !item ||
        digestDocument(item.evidence) !== digestDocument(eventRef(record)) ||
        !validDigest(item.evidence.eventDigest) ||
        !record.operationRef ||
        !record.requestDigest ||
        !record.holderRef
      )
        return true;
      const acceptedAt = item.accepted_at;
      const effectDigest = record.effectDigest;
      const expectedOperation = hmacRecoveryReference(
        canonicalJson([item.holder_id, item.request_id]),
        referenceKey,
      )
        .split(':')
        .at(-1);
      const expectedRequestDigest = hmacRecoveryReference(
        JSON.stringify(['delete_account', item.request_id]),
        referenceKey,
      );
      return (
        !Number.isFinite(Date.parse(acceptedAt)) ||
        item.evidence.holderRef !==
          hmacRecoveryReference(item.holder_id, referenceKey) ||
        item.evidence.operationRef !==
          `deletions.accept:${expectedOperation}` ||
        item.evidence.requestDigest !== expectedRequestDigest ||
        effectDigest !==
          hmacRecoveryReference(
            canonicalJson({
              acceptedAt,
              providerRequired: item.provider_required,
            }),
            referenceKey,
          )
      );
    })
  )
    return false;

  const holders = new Map<string, (typeof plan.blockedHolders)[number]>();
  for (const item of plan.blockedHolders) {
    if (holders.has(item.holderRef)) return false;
    holders.set(item.holderRef, item);
  }
  const acceptedHolders = new Set(
    accepted.flatMap((record) => (record.holderRef ? [record.holderRef] : [])),
  );
  if (
    acceptedHolders.size !== holders.size ||
    [...acceptedHolders].some((holderRef) => !holders.has(holderRef))
  )
    return false;
  for (const [holderRef, item] of holders) {
    if (item.holderRef !== hmacRecoveryReference(item.holder_id, referenceKey))
      return false;
    const relatedAccepted = accepted.filter(
      (record) => record.holderRef === holderRef,
    );
    const relatedRevocations = sessionRevocations.filter(
      (record) => record.holderRef === holderRef,
    );
    for (const tombstone of plan.tombstones.filter(
      (entry) => entry.evidence.holderRef === holderRef,
    )) {
      const acceptedRecord = byId.get(tombstone.evidence.eventId);
      const matchingRevocations = sessionRevocations.filter(
        (record) =>
          record.holderRef === holderRef &&
          record.operationRef === tombstone.evidence.operationRef &&
          record.requestDigest === tombstone.evidence.requestDigest,
      );
      if (
        !acceptedRecord ||
        matchingRevocations.length !== 1 ||
        matchingRevocations[0].sequence <= acceptedRecord.sequence ||
        matchingRevocations[0].effectDigest !==
          hmacRecoveryReference(
            canonicalJson({
              acceptedAt: tombstone.accepted_at,
              scope: 'all-families',
            }),
            referenceKey,
          )
      )
        return false;
    }
    const expected = [...relatedAccepted, ...relatedRevocations]
      .sort((a, b) => a.sequence - b.sequence)
      .map(eventRef);
    const actual = [...item.evidence].sort((a, b) =>
      a.eventId.localeCompare(b.eventId),
    );
    if (
      item.holderRef !== holderRef ||
      item.evidence.length !== expected.length ||
      expected.some(
        (reference) =>
          !actual.some(
            (candidate) =>
              digestDocument(candidate) === digestDocument(reference),
          ),
      )
    )
      return false;
  }

  const expectedMethods = [...confirmedMethods].sort((a, b) =>
    (a.identityRef ?? '').localeCompare(b.identityRef ?? ''),
  );
  const actualMethods = [...plan.revokedAppleMethods].sort((a, b) =>
    a.identityRef.localeCompare(b.identityRef),
  );
  return expectedMethods.every((record, index) => {
    const item = actualMethods[index];
    return Boolean(
      item &&
      item.identityRef === record.identityRef &&
      item.evidence.holderRef === record.holderRef &&
      item.evidence.operationRef === record.operationRef &&
      item.evidence.requestDigest === record.requestDigest &&
      digestDocument(item.evidence) === digestDocument(eventRef(record)) &&
      validDigest(item.evidence.eventDigest) &&
      byId.get(item.evidence.eventId)?.eventType ===
        'PROVIDER_REVOCATION_CONFIRMED',
    );
  });
}

export function reapplyRecoveryEpoch(
  authority: RecoveryReplayAuthority,
  operator: Pick<Pool, 'connect'>,
) {
  return authority.withVerifiedReplay(async (epoch, proposed) => {
    const plan = structuredClone(proposed);
    if (
      epoch.evidenceDigest !== plan.evidenceDigest ||
      recoveryReplayDigest(epoch, plan) !== epoch.replayDigest
    )
      throw new Error('Incompatible recovery replay digest');
    if (epoch.fenceActive?.() === false)
      throw new Error('Recovery fence expired');
    const client = await operator.connect();
    let discard = false;
    try {
      await client.query('BEGIN');
      const parameters = [
        epoch.epoch,
        epoch.sourceGeneration,
        epoch.schemaMarker,
        epoch.replayDigest,
        JSON.stringify(plan.tombstones),
        plan.blockedHolders.map(({ holder_id }) => holder_id),
        plan.revokedAppleMethods.map(({ method_id }) => method_id),
      ];
      await client.query(
        'SELECT public.reapply_recovery_epoch($1,$2,$3,$4,$5,$6,$7)',
        parameters,
      );
      await assertRecoveryReplayReadback(client, epoch, plan, true);
      if (epoch.fenceActive?.() === false)
        throw new Error('Recovery fence expired');
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {
        discard = true;
      });
      throw error;
    } finally {
      client.release(discard || undefined);
    }
  });
}

/** Verify the committed projection from a new, independently scoped connection. */
export async function assertRecoveryReplayReadback(
  client: Pick<PoolClient, 'query'>,
  epoch: RecoveryEpoch,
  plan: RecoveryReplayPlan,
  fenced: boolean,
): Promise<void> {
  const { rows } = await client.query<{ verified: boolean }>(
    `SELECT EXISTS (
           SELECT FROM public.recovery_epoch_projection p
           WHERE p.epoch = $1 AND p.generation = $2 AND p.schema_marker = $3
             AND p.replay_digest = $4 AND p.database_name = current_database()
         ) AND (SELECT reconciliation_required FROM public.lenver_environment WHERE singleton) = $8
           AND NOT EXISTS (
             SELECT FROM jsonb_to_recordset($5::jsonb)
               i(holder_id uuid, request_id uuid, accepted_at timestamptz)
             WHERE NOT EXISTS (
               SELECT FROM public.account_deletion_tombstones t
               WHERE t.holder_id = i.holder_id AND t.request_id = i.request_id
                 AND t.accepted_at = i.accepted_at
             )
           ) AND NOT EXISTS (
             SELECT FROM unnest($6::uuid[]) i(holder_id)
             WHERE NOT EXISTS (SELECT FROM public.recovery_blocked_holders b WHERE b.holder_id = i.holder_id)
           ) AND NOT EXISTS (
             SELECT FROM public.auth_identities a
             WHERE a.provider = 'apple' AND a.id = ANY($7::uuid[])
               AND (a.revoked_at IS NULL OR a.provider_refresh_token_ciphertext IS NOT NULL
                 OR NOT EXISTS (
                   SELECT FROM public.recovery_blocked_holders b WHERE b.holder_id = a.user_id
                 ))
           ) AND NOT EXISTS (SELECT FROM public.refresh_sessions WHERE revoked_at IS NULL
               AND ($8 OR authority_epoch IS DISTINCT FROM $1::bigint))
             AND NOT EXISTS (SELECT FROM public.identity_email_proofs WHERE consumed_at IS NULL)
             AND NOT EXISTS (SELECT FROM public.identity_password_changes WHERE committed_at IS NULL)
             AND NOT EXISTS (SELECT FROM public.mvp_contextual_authorizations) AS verified`,
    [
      epoch.epoch,
      epoch.sourceGeneration,
      epoch.schemaMarker,
      epoch.replayDigest,
      JSON.stringify(plan.tombstones),
      plan.blockedHolders.map(({ holder_id }) => holder_id),
      plan.revokedAppleMethods.map(({ method_id }) => method_id),
      fenced,
    ],
  );
  if (rows[0]?.verified !== true)
    throw new Error('Recovery replay readback mismatch');
}
