import type { KeyObject } from 'node:crypto';
import type { RecoveryEpoch } from '../../common/database/recovery-epoch-context';
import {
  comparePostgresLsn,
  digestDocument,
  keyIdFor,
  RecoveryEvidenceError,
  type SignedDocument,
  verifyDocument,
} from './recovery-evidence';
import type { VerifiedRecoveryCustody } from './recovery-custody';
import { isRecoveryEpoch, type RecoveryEpochAuthority } from './recovery-epoch';
import type { PostgresRecoveryProvenance } from './recovery-postgres-observer';
import type {
  RecoveryReplayAuthority,
  RecoveryReplayPlan,
} from './recovery-epoch-replay';
import { REQUIRED_RECOVERY_WRITER_DIGEST } from './recovery-writers';

export const RECOVERY_FENCE = Symbol('RECOVERY_FENCE');

export type SignedRecoveryFence = SignedDocument & {
  kind: 'lenver-recovery-fence-v1';
  environmentId: string;
  keyId: string;
  revision: string;
  state:
    | 'ACTIVE'
    | 'OPEN'
    | 'FENCED'
    | 'RESTORING'
    | 'RECONCILING'
    | 'RECONCILED'
    | 'READY_FOR_AUTHORIZED_REOPEN';
  observationDigest?: string;
  replayAppliedDigest?: string;
  finalObservationDigest?: string;
  finalReconciliationDigest?: string;
  reopen?: {
    authorizationDigest: string;
    releaseRevision: string;
    readback?: {
      digest: string;
      sequence: number;
      headDigest: string;
    };
  };
  epoch: string;
  restoreId: string;
  originId: string;
  destinationId: string;
  origin: PostgresRecoveryProvenance;
  destination?: PostgresRecoveryProvenance;
  sealSequence: number;
  evidenceDigest: string;
  reconciliationDigest?: string;
  replayDigest?: string;
};

export function recoveryEvidenceBindingDigest(grant: SignedRecoveryFence) {
  return digestDocument({
    environmentId: grant.environmentId,
    epoch: grant.epoch,
    restoreId: grant.restoreId,
    originId: grant.originId,
    destinationId: grant.destinationId,
    origin: grant.origin,
    destination: grant.destination,
    sealSequence: grant.sealSequence,
    evidenceDigest: grant.evidenceDigest,
    observationDigest: grant.observationDigest,
    reconciliationDigest: grant.reconciliationDigest,
    replayDigest: grant.replayDigest,
    replayAppliedDigest: grant.replayAppliedDigest,
    finalObservationDigest: grant.finalObservationDigest,
    finalReconciliationDigest: grant.finalReconciliationDigest,
  });
}

export interface RecoveryFenceReader {
  /**
   * A linearizable lease of the current durable revision, scoped to one
   * environment. Before changing revision or restoring a target, the external
   * authority must drain admitted callbacks or establish that their PostgreSQL
   * transactions and evidence publications cannot complete. Hold the lease
   * through callback settlement and read only the authoritative current state.
   * A time-limited bearer or a read of a cached signed document is insufficient.
   */
  withLease<T>(
    environmentId: string,
    work: (fence: SignedRecoveryFence, leaseId: string) => Promise<T>,
  ): Promise<T>;
}

function immutableFenceDigest(grant: SignedRecoveryFence) {
  const {
    signature,
    revision,
    state,
    reopen,
    destination,
    observationDigest,
    reconciliationDigest,
    replayDigest,
    replayAppliedDigest,
    finalObservationDigest,
    finalReconciliationDigest,
    ...immutable
  } = grant;
  void signature;
  void revision;
  void state;
  void reopen;
  void destination;
  void observationDigest;
  void reconciliationDigest;
  void replayDigest;
  void replayAppliedDigest;
  void finalObservationDigest;
  void finalReconciliationDigest;
  return digestDocument(immutable);
}

function sameFields(
  first: SignedRecoveryFence,
  second: SignedRecoveryFence,
  fields: readonly (keyof SignedRecoveryFence)[],
) {
  return fields.every(
    (field) =>
      digestDocument(first[field] ?? null) ===
      digestDocument(second[field] ?? null),
  );
}

function isMonotonicRecoveryBindingAdvance(
  previous: SignedRecoveryFence,
  current: SignedRecoveryFence,
) {
  if (immutableFenceDigest(previous) !== immutableFenceDigest(current))
    return false;
  const digest = (value: unknown) =>
    typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  const unchangedReplayBinding = sameFields(previous, current, [
    'destination',
    'observationDigest',
    'reconciliationDigest',
    'replayDigest',
  ]);
  if (previous.state === 'FENCED' && current.state === 'RESTORING')
    return (
      current.destination === undefined &&
      current.observationDigest === undefined &&
      current.reconciliationDigest === undefined &&
      current.replayDigest === undefined &&
      current.replayAppliedDigest === undefined &&
      current.finalObservationDigest === undefined &&
      current.finalReconciliationDigest === undefined
    );
  if (previous.state === 'RESTORING' && current.state === 'RECONCILING')
    return (
      current.destination !== undefined &&
      digest(current.observationDigest) &&
      digest(current.reconciliationDigest) &&
      digest(current.replayDigest) &&
      current.replayAppliedDigest === undefined &&
      current.finalObservationDigest === undefined &&
      current.finalReconciliationDigest === undefined
    );
  if (previous.state === 'RECONCILING' && current.state === 'RECONCILED')
    return (
      unchangedReplayBinding &&
      digest(current.replayAppliedDigest) &&
      current.finalObservationDigest === undefined &&
      current.finalReconciliationDigest === undefined
    );
  if (
    previous.state === 'RECONCILED' &&
    current.state === 'READY_FOR_AUTHORIZED_REOPEN'
  )
    return (
      unchangedReplayBinding &&
      previous.replayAppliedDigest === current.replayAppliedDigest &&
      digest(current.finalObservationDigest) &&
      digest(current.finalReconciliationDigest)
    );
  return false;
}

export class CustodyRecoveryEpochAuthority implements RecoveryEpochAuthority {
  private highest?: {
    revision: bigint;
    epoch: bigint;
    digest: string;
    state: SignedRecoveryFence['state'];
    signedDigest: string;
    wasActive: boolean;
    grant: SignedRecoveryFence;
  };

  constructor(
    private readonly fence: RecoveryFenceReader,
    private readonly custody: Pick<
      VerifiedRecoveryCustody,
      'readCheckpoint' | 'hasIndependentAuthorityKey'
    >,
    private readonly options: {
      environmentId: string;
      authorityPublicKey: KeyObject;
      expectedDestinationId: string;
      currentDestination: () => Promise<PostgresRecoveryProvenance>;
      readReleasedProjection?: (grant: SignedRecoveryFence) => Promise<boolean>;
    },
  ) {
    if (
      options.authorityPublicKey.type !== 'public' ||
      !custody.hasIndependentAuthorityKey(options.authorityPublicKey)
    )
      throw new RecoveryEvidenceError(
        'Fence verification requires a public key',
      );
  }

  withCurrent<T>(work: (current: RecoveryEpoch) => Promise<T>): Promise<T> {
    return this.withVerifiedFence('OPEN', work);
  }

  forOperatorReplay(plan: RecoveryReplayPlan): RecoveryReplayAuthority {
    return {
      withVerifiedReplay: (work) =>
        this.withVerifiedFence('RECONCILING', (epoch) => work(epoch, plan)),
    };
  }

  private withVerifiedFence<T>(
    expectedState: SignedRecoveryFence['state'],
    work: (epoch: RecoveryEpoch) => Promise<T>,
  ): Promise<T> {
    return this.fence.withLease(
      this.options.environmentId,
      async (grant, leaseId) => {
        this.verifyGrant(grant);
        if (typeof leaseId !== 'string' || !leaseId || leaseId.length > 1024)
          throw new RecoveryEvidenceError('Recovery fence lease is invalid');
        const { signature, revision, state, reopen, ...binding } = grant;
        void signature;
        const serving =
          state === 'ACTIVE' || (state === 'OPEN' && Boolean(reopen?.readback));
        const previous = this.highest;
        const current = {
          revision: BigInt(revision),
          epoch: BigInt(grant.epoch),
          digest: digestDocument(binding),
          state,
          signedDigest: digestDocument(grant),
          grant: structuredClone(grant),
          wasActive:
            serving ||
            Boolean(
              previous?.epoch === BigInt(grant.epoch) && previous.wasActive,
            ),
        };
        if (
          previous &&
          (current.revision < previous.revision ||
            current.epoch < previous.epoch ||
            (current.revision === previous.revision &&
              current.signedDigest !== previous.signedDigest) ||
            (current.epoch === previous.epoch &&
              ((current.digest !== previous.digest &&
                !isMonotonicRecoveryBindingAdvance(previous.grant, grant)) ||
                (previous.wasActive &&
                  previous.state === 'FENCED' &&
                  serving))))
        )
          throw new RecoveryEvidenceError('Recovery fence regressed or forked');
        this.highest = current;
        if (expectedState === 'OPEN' ? !serving : state !== expectedState)
          throw new RecoveryEvidenceError(
            'Recovery fence state is incompatible',
          );
        if (!grant.replayDigest || !grant.reconciliationDigest)
          throw new RecoveryEvidenceError(
            'Recovery epoch binding is incomplete',
          );

        const { destination } = await this.verifyCheckpoint(grant);
        if (
          state === 'OPEN' &&
          (await this.options.readReleasedProjection?.(grant)) !== true
        )
          throw new RecoveryEvidenceError(
            'Recovery release projection is unavailable',
          );

        let active = true;
        try {
          return await work({
            epoch: grant.epoch,
            replayDigest: grant.replayDigest,
            evidenceDigest: grant.evidenceDigest,
            sourceGeneration: destination.sourceGeneration,
            schemaMarker: destination.schemaMarker,
            fenceRevision: grant.revision,
            fenceLeaseId: leaseId,
            restoreId: grant.restoreId,
            recoveryBindingDigest:
              state === 'OPEN'
                ? recoveryEvidenceBindingDigest(grant)
                : undefined,
            reconciliationDigest: grant.reconciliationDigest,
            reopenReadbackDigest: reopen?.readback?.digest,
            sealSequence: grant.sealSequence,
            fenceActive: () => active,
          });
        } finally {
          active = false;
        }
      },
    );
  }

  hasIndependentReopenKey(key: KeyObject): boolean {
    return (
      key.type === 'public' &&
      keyIdFor(key) !== keyIdFor(this.options.authorityPublicKey) &&
      this.custody.hasIndependentAuthorityKey(key)
    );
  }

  verifyGrant(grant: SignedRecoveryFence): void {
    const { environmentId, authorityPublicKey, expectedDestinationId } =
      this.options;
    const digest = (value: unknown) =>
      typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
    if (
      grant?.kind !== 'lenver-recovery-fence-v1' ||
      grant.environmentId !== environmentId ||
      grant.keyId !== keyIdFor(authorityPublicKey) ||
      !verifyDocument(grant, authorityPublicKey) ||
      !isRecoveryEpoch(grant.revision) ||
      !isRecoveryEpoch(grant.epoch) ||
      ![
        'ACTIVE',
        'OPEN',
        'FENCED',
        'RESTORING',
        'RECONCILING',
        'RECONCILED',
        'READY_FOR_AUTHORIZED_REOPEN',
      ].includes(grant.state) ||
      (grant.state === 'ACTIVE' &&
        (grant.originId !== grant.destinationId ||
          grant.reopen !== undefined)) ||
      (grant.state === 'OPEN' &&
        (!digest(grant.observationDigest) ||
          !digest(grant.reopen?.authorizationDigest) ||
          !isRecoveryEpoch(grant.reopen?.releaseRevision) ||
          (grant.reopen?.readback === undefined
            ? grant.reopen?.releaseRevision !== grant.revision
            : !digest(grant.reopen.readback?.digest) ||
              !digest(grant.reopen.readback?.headDigest) ||
              !Number.isSafeInteger(grant.reopen.readback?.sequence) ||
              grant.reopen.readback.sequence < grant.sealSequence ||
              BigInt(grant.reopen.releaseRevision) >=
                BigInt(grant.revision)))) ||
      (grant.state !== 'OPEN' && grant.reopen !== undefined) ||
      typeof grant.restoreId !== 'string' ||
      !grant.restoreId ||
      typeof grant.originId !== 'string' ||
      !grant.originId ||
      !expectedDestinationId ||
      grant.destinationId !== expectedDestinationId ||
      !Number.isSafeInteger(grant.sealSequence) ||
      grant.sealSequence <= 0 ||
      !digest(grant.evidenceDigest) ||
      ((grant.state === 'ACTIVE' ||
        grant.state === 'OPEN' ||
        grant.state === 'RECONCILING' ||
        grant.state === 'RECONCILED' ||
        grant.state === 'READY_FOR_AUTHORIZED_REOPEN') &&
        (!grant.destination ||
          !digest(grant.observationDigest) ||
          !digest(grant.replayDigest) ||
          !digest(grant.reconciliationDigest))) ||
      (grant.state === 'RESTORING' &&
        (grant.destination !== undefined ||
          grant.observationDigest !== undefined ||
          grant.reconciliationDigest !== undefined ||
          grant.replayDigest !== undefined ||
          grant.replayAppliedDigest !== undefined ||
          grant.finalObservationDigest !== undefined ||
          grant.finalReconciliationDigest !== undefined)) ||
      ((grant.state === 'RECONCILING' || grant.state === 'RECONCILED') &&
        (grant.finalObservationDigest !== undefined ||
          grant.finalReconciliationDigest !== undefined)) ||
      ((grant.state === 'RECONCILED' ||
        grant.state === 'READY_FOR_AUTHORIZED_REOPEN' ||
        grant.state === 'OPEN') &&
        !digest(grant.replayAppliedDigest)) ||
      ((grant.state === 'READY_FOR_AUTHORIZED_REOPEN' ||
        grant.state === 'OPEN') &&
        (!digest(grant.finalObservationDigest) ||
          !digest(grant.finalReconciliationDigest)))
    )
      throw new RecoveryEvidenceError('Recovery fence is invalid');
  }

  async verifyCheckpoint(grant: SignedRecoveryFence) {
    this.verifyGrant(grant);
    const snapshot = await this.custody.readCheckpoint();
    const seal = snapshot.records[grant.sealSequence - 1];
    const destination = await this.options.currentDestination();
    if (
      !seal ||
      (grant.reopen?.readback !== undefined &&
        snapshot.records[grant.reopen.readback.sequence - 1]?.digest !==
          grant.reopen.readback.headDigest) ||
      seal.eventType !== 'COVERAGE_SEAL' ||
      seal.writerCoverageDigest !== REQUIRED_RECOVERY_WRITER_DIGEST ||
      seal.digest !== grant.evidenceDigest ||
      String(seal.authorityEpoch) !== grant.epoch ||
      seal.sourceGeneration !== grant.origin?.sourceGeneration ||
      seal.schemaMarker !== grant.origin?.schemaMarker ||
      comparePostgresLsn(seal.sourcePosition, grant.origin.sourcePosition) !==
        0 ||
      (grant.destination !== undefined &&
        (destination.sourceGeneration !== grant.destination.sourceGeneration ||
          destination.schemaMarker !== grant.destination.schemaMarker ||
          comparePostgresLsn(
            destination.sourcePosition,
            grant.destination.sourcePosition,
          ) < 0)) ||
      (grant.destination === undefined && grant.state !== 'RESTORING') ||
      (grant.origin.sourceGeneration === destination.sourceGeneration &&
        comparePostgresLsn(
          destination.sourcePosition,
          grant.origin.sourcePosition,
        ) < 0) ||
      snapshot.records
        .slice(grant.sealSequence)
        .some(
          (record) =>
            String(record.authorityEpoch) !== grant.epoch ||
            record.sourceGeneration !== destination.sourceGeneration ||
            record.schemaMarker !== destination.schemaMarker ||
            (grant.state === 'OPEN' &&
              record.recoveryBindingDigest !==
                recoveryEvidenceBindingDigest(grant)) ||
            comparePostgresLsn(
              record.sourcePosition,
              destination.sourcePosition,
            ) > 0,
        )
    )
      throw new RecoveryEvidenceError(
        'Recovery fence does not match the sealed source and destination',
      );

    return { snapshot, seal, destination };
  }
}
