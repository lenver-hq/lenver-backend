import type { KeyObject } from 'node:crypto';
import type { Pool } from 'pg';
import type { RecoveryEpoch } from '../../common/database/recovery-epoch-context';
import { isCompleteReconciliation, isFresh } from './recovery-admission';
import type {
  CustodyRecoveryEpochAuthority,
  SignedRecoveryFence,
} from './recovery-custody-authority';
import { isReplayableReconciliation } from './recovery-admission';
import {
  comparePostgresLsn,
  digestDocument,
  keyIdFor,
  type SignedDocument,
  verifyDocument,
} from './recovery-evidence';
import type { SignedRestoreObservation } from './recovery-observation';
import {
  assertRecoveryReplayReadback,
  reapplyRecoveryEpoch,
  recoveryReplayDigest,
  verifyRecoveryReplayPlan,
  type RecoveryReplayPlan,
} from './recovery-epoch-replay';
import type { SignedRecoveryReconciliationManifest } from './recovery-reconciliation';

/**
 * The same durable authority that issues runtime leases serializes this
 * administrative operation, drains earlier leases and signs each CAS. A lost
 * administrative lease cannot publish, even if a SQL call already committed.
 * Current revisions and pending OPEN survive the operator process.
 */
interface RecoveryTransition {
  current(): Promise<SignedRecoveryFence>;
  compareAndSet(
    expected: SignedRecoveryFence,
    next: RecoveryFencePatch,
  ): Promise<SignedRecoveryFence>;
}

type RecoveryFencePatch = Pick<SignedRecoveryFence, 'state'> &
  Partial<
    Pick<
      SignedRecoveryFence,
      | 'reopen'
      | 'destination'
      | 'observationDigest'
      | 'reconciliationDigest'
      | 'replayDigest'
      | 'replayAppliedDigest'
      | 'finalObservationDigest'
      | 'finalReconciliationDigest'
    >
  >;

export interface RecoveryTransitionAuthority {
  withExclusive<T>(
    environmentId: string,
    operation: (transition: RecoveryTransition) => Promise<T>,
  ): Promise<T>;
}

type ScopedDecision = SignedDocument & {
  fenceDigest: string;
  keyId: string;
  issuedAt: string;
  expiresAt: string;
};

export type RecoveryReopenReview = ScopedDecision & {
  kind: 'lenver-reopen-review-v1';
  decision: 'VERIFIED';
  writerDispositionDigest: string;
  // Covers the independent review of writer disposition, replay mapping and
  // the isolated validation route scope for this exact ready revision.
};

export type RecoveryReopenAuthorization = ScopedDecision & {
  kind: 'lenver-reopen-authorization-v1';
  decision: 'OPEN';
  reviewDigest: string;
  validationDigest: string;
};

export type RecoveryValidationAuthorization = ScopedDecision & {
  kind: 'lenver-recovery-validation-v1';
  decision: 'VALIDATE_ISOLATED';
  probeScopeDigest: string;
};

export type RecoveryReopenReadback = ScopedDecision & {
  kind: 'lenver-reopen-readback-v1';
  headSequence: number;
  headDigest: string;
  onlyAuthorizedValidationEffects: true;
  newSessionAndFinancialReadback: true;
  oldSessionsDenied: true;
  deletedHoldersDenied: true;
  suppressedIdentitiesDenied: true;
};

type ReconciliationEvidence = {
  observation: SignedRestoreObservation;
  manifest: SignedRecoveryReconciliationManifest;
  plan: RecoveryReplayPlan;
};

function epochFor(grant: SignedRecoveryFence): RecoveryEpoch {
  if (!grant.destination || !grant.replayDigest)
    throw new Error('Recovery epoch binding is incomplete');
  return {
    epoch: grant.epoch,
    sourceGeneration: grant.destination.sourceGeneration,
    schemaMarker: grant.destination.schemaMarker,
    replayDigest: grant.replayDigest,
    evidenceDigest: grant.evidenceDigest,
    sealSequence: grant.sealSequence,
  };
}

export function recoveryReleaseParameters(grant: SignedRecoveryFence) {
  if (!grant.reopen) throw new Error('Recovery release is missing');
  const { epoch, sourceGeneration, schemaMarker, replayDigest } =
    epochFor(grant);
  return [
    epoch,
    sourceGeneration,
    schemaMarker,
    replayDigest,
    digestDocument({
      authorizationDigest: grant.reopen.authorizationDigest,
      releaseRevision: grant.reopen.releaseRevision,
    }),
  ];
}

type ReopenOptions = {
  environmentId: string;
  clock?: () => number;
  authority: RecoveryTransitionAuthority;
  verifier: Pick<
    CustodyRecoveryEpochAuthority,
    'verifyCheckpoint' | 'verifyGrant' | 'hasIndependentReopenKey'
  >;
  observationKey: KeyObject;
  reconciliationKey: KeyObject;
  referenceKey: Buffer;
  reviewKey: KeyObject;
  authorizationKey: KeyObject;
  readbackKey: KeyObject;
  replayWriter: Pick<Pool, 'connect'>;
  releaseWriter: Pick<Pool, 'query'>;
  independentReader: Pick<Pool, 'query'>;
  /**
   * A separate, isolated validation client exercises fresh authentication and
   * real readback before general admission. The connector enforces the
   * reviewed validation scope, independently of the administrative lease.
   */
  readAuthenticated: (
    pending: SignedRecoveryFence,
    validation: RecoveryValidationAuthorization,
  ) => Promise<RecoveryReopenReadback>;
};

export class RecoveryReopenOperator {
  constructor(private readonly options: ReopenOptions) {
    const keys = [
      options.observationKey,
      options.reconciliationKey,
      options.reviewKey,
      options.authorizationKey,
      options.readbackKey,
    ];
    if (
      options.referenceKey.length !== 32 ||
      keys.some(
        (key) =>
          key.type !== 'public' ||
          key.asymmetricKeyType !== 'ed25519' ||
          !options.verifier.hasIndependentReopenKey(key),
      ) ||
      new Set(keys.map(keyIdFor)).size !== keys.length
    )
      throw new Error(
        'Recovery reopening requires independent verification keys',
      );
  }

  /**
   * The external controller fences/drains the old target and reserves the
   * restore binding. This records the start of its isolated restore.
   */
  async beginRestore(
    expected: SignedRecoveryFence,
  ): Promise<SignedRecoveryFence> {
    const { authority, environmentId } = this.options;
    const expectedDigest = digestDocument(expected);
    return authority.withExclusive(environmentId, async (transition) => {
      const current = await transition.current();
      this.options.verifier.verifyGrant(current);
      if (
        current.environmentId !== environmentId ||
        current.state !== 'FENCED' ||
        digestDocument(current) !== expectedDigest
      )
        throw new Error('Recovery restore expects the current fenced revision');
      return this.advance(transition, current, {
        state: 'RESTORING',
        destination: undefined,
        observationDigest: undefined,
        reconciliationDigest: undefined,
        replayDigest: undefined,
        replayAppliedDigest: undefined,
        finalObservationDigest: undefined,
        finalReconciliationDigest: undefined,
      });
    });
  }

  async prepare(
    evidence: ReconciliationEvidence,
  ): Promise<SignedRecoveryFence> {
    const { authority, environmentId, replayWriter, independentReader } =
      this.options;
    evidence = structuredClone(evidence);
    return authority.withExclusive(environmentId, async (transition) => {
      let current = await transition.current();
      this.options.verifier.verifyGrant(current);
      if (
        current.environmentId !== environmentId ||
        (current.state !== 'RESTORING' &&
          current.state !== 'RECONCILING' &&
          current.state !== 'RECONCILED')
      )
        throw new Error('Recovery target is outside reconciliation');
      try {
        await this.verifyReplayEvidence(current, evidence);
        const replayDigest = recoveryReplayDigest(
          {
            epoch: current.epoch,
            sourceGeneration: evidence.observation.sourceGeneration,
            schemaMarker: evidence.observation.schemaMarker,
          },
          evidence.plan,
        );
        if (current.state === 'RESTORING') {
          current = await this.advance(transition, current, {
            state: 'RECONCILING',
            destination: {
              sourceGeneration: evidence.observation.sourceGeneration,
              schemaMarker: evidence.observation.schemaMarker,
              sourcePosition: evidence.observation.sourcePosition,
            },
            observationDigest: digestDocument(evidence.observation),
            reconciliationDigest: digestDocument(evidence.manifest),
            replayDigest,
          });
        } else if (
          current.destination?.sourceGeneration !==
            evidence.observation.sourceGeneration ||
          current.destination.schemaMarker !==
            evidence.observation.schemaMarker ||
          current.observationDigest !== digestDocument(evidence.observation) ||
          current.reconciliationDigest !== digestDocument(evidence.manifest) ||
          current.replayDigest !== replayDigest
        ) {
          throw new Error('Recovery replay evidence changed after binding');
        }
        if (current.state === 'RECONCILED') return current;
        const epoch = epochFor(current);
        await reapplyRecoveryEpoch(
          { withVerifiedReplay: (work) => work(epoch, evidence.plan) },
          replayWriter,
        );
        await assertRecoveryReplayReadback(
          independentReader,
          epoch,
          evidence.plan,
          true,
        );
        return this.advance(transition, current, {
          state: 'RECONCILED',
          replayAppliedDigest: digestDocument({
            replayDigest: current.replayDigest,
            planDigest: digestDocument(evidence.plan),
          }),
        });
      } catch (error) {
        return this.fail(transition, current, error);
      }
    });
  }

  async completeReconciliation(
    evidence: ReconciliationEvidence,
  ): Promise<SignedRecoveryFence> {
    const { authority, environmentId } = this.options;
    evidence = structuredClone(evidence);
    return authority.withExclusive(environmentId, async (transition) => {
      const current = await transition.current();
      this.options.verifier.verifyGrant(current);
      if (
        current.environmentId !== environmentId ||
        (current.state !== 'RECONCILED' &&
          current.state !== 'READY_FOR_AUTHORIZED_REOPEN')
      )
        throw new Error('Recovery replay is not complete');
      try {
        await this.verifyFinalEvidence(current, evidence);
        if (current.state === 'READY_FOR_AUTHORIZED_REOPEN') return current;
        return await this.advance(transition, current, {
          state: 'READY_FOR_AUTHORIZED_REOPEN',
          finalObservationDigest: digestDocument(evidence.observation),
          finalReconciliationDigest: digestDocument(evidence.manifest),
        });
      } catch (error) {
        return this.fail(transition, current, error);
      }
    });
  }

  async open(
    input: ReconciliationEvidence & {
      ready: SignedRecoveryFence;
      review: RecoveryReopenReview;
      authorization: RecoveryReopenAuthorization;
      validation: RecoveryValidationAuthorization;
    },
  ): Promise<SignedRecoveryFence> {
    const { authority, environmentId, independentReader, releaseWriter } =
      this.options;
    input = structuredClone(input);
    const { ready, authorization, plan } = input;
    return authority.withExclusive(environmentId, async (transition) => {
      let current = await transition.current();
      this.options.verifier.verifyGrant(current);
      this.options.verifier.verifyGrant(ready);
      const authorizationDigest = digestDocument(authorization);
      const releaseRevision = this.nextRevision(ready);
      const sameRelease =
        current.state === 'OPEN' &&
        current.reopen?.authorizationDigest === authorizationDigest &&
        current.reopen.releaseRevision === releaseRevision &&
        this.binding(current) === this.binding(ready);
      if (
        current.environmentId !== environmentId ||
        ready.state !== 'READY_FOR_AUTHORIZED_REOPEN' ||
        (!sameRelease && digestDocument(current) !== digestDocument(ready))
      )
        throw new Error('Recovery authorization targets an obsolete revision');

      // An acknowledged release is durable. Retrying its exact request does
      // not re-run probes or mutate SQL even after authorization expiry.
      if (sameRelease && current.reopen?.readback) {
        await this.options.verifier.verifyCheckpoint(current);
        await this.assertReleased(current);
        return current;
      }
      try {
        this.verifyAuthorization(input);
        await this.verifyFinalEvidence(current, input);
        const epoch = epochFor(current);
        if (!sameRelease) {
          await assertRecoveryReplayReadback(
            independentReader,
            epoch,
            plan,
            true,
          );
          current = await this.advance(transition, current, {
            state: 'OPEN',
            reopen: { authorizationDigest, releaseRevision },
          });
        }

        const parameters = recoveryReleaseParameters(current);
        await releaseWriter.query(
          'SELECT public.release_recovery_marker($1,$2,$3,$4,$5)',
          parameters,
        );
        await assertRecoveryReplayReadback(
          independentReader,
          epoch,
          plan,
          false,
        );
        const readback = await this.options.readAuthenticated(
          current,
          input.validation,
        );
        if (
          readback.kind !== 'lenver-reopen-readback-v1' ||
          !this.verifyDecision(readback, current, this.options.readbackKey) ||
          readback.onlyAuthorizedValidationEffects !== true ||
          readback.newSessionAndFinancialReadback !== true ||
          readback.oldSessionsDenied !== true ||
          readback.deletedHoldersDenied !== true ||
          readback.suppressedIdentitiesDenied !== true
        )
          throw new Error('Independent authenticated readback is inconclusive');
        await assertRecoveryReplayReadback(
          independentReader,
          epoch,
          plan,
          false,
        );
        await this.assertReleased(current);
        const { snapshot } =
          await this.options.verifier.verifyCheckpoint(current);
        const head = snapshot.records.at(-1);
        if (
          !head ||
          readback.headSequence !== head.sequence ||
          readback.headDigest !== head.digest
        )
          throw new Error(
            'Independent readback did not confirm the current custody head',
          );
        this.verifyAuthorization(input);
        return await this.advance(transition, current, {
          state: 'OPEN',
          reopen: {
            authorizationDigest,
            releaseRevision,
            readback: {
              digest: digestDocument(readback),
              sequence: head.sequence,
              headDigest: head.digest,
            },
          },
        });
      } catch (error) {
        return this.fail(transition, current, error);
      }
    });
  }

  private async assertReleased(grant: SignedRecoveryFence) {
    const { rows } = await this.options.independentReader.query<{
      released: boolean;
    }>(
      'SELECT public.recovery_marker_released($1,$2,$3,$4,$5) AS released',
      recoveryReleaseParameters(grant),
    );
    if (rows[0]?.released !== true)
      throw new Error('Recovery marker readback mismatch');
  }

  private verifyAuthorization(input: {
    ready: SignedRecoveryFence;
    review: RecoveryReopenReview;
    authorization: RecoveryReopenAuthorization;
    validation: RecoveryValidationAuthorization;
  }) {
    const { ready, review, authorization, validation } = input;
    if (
      review.kind !== 'lenver-reopen-review-v1' ||
      review.decision !== 'VERIFIED' ||
      !this.verifyDecision(review, ready, this.options.reviewKey) ||
      !/^[a-f0-9]{64}$/.test(review.writerDispositionDigest) ||
      validation.kind !== 'lenver-recovery-validation-v1' ||
      validation.decision !== 'VALIDATE_ISOLATED' ||
      !/^[a-f0-9]{64}$/.test(validation.probeScopeDigest) ||
      !this.verifyDecision(validation, ready, this.options.authorizationKey) ||
      authorization.validationDigest !== digestDocument(validation) ||
      authorization.kind !== 'lenver-reopen-authorization-v1' ||
      authorization.decision !== 'OPEN' ||
      authorization.reviewDigest !== digestDocument(review) ||
      !this.verifyDecision(authorization, ready, this.options.authorizationKey)
    )
      throw new Error('Recovery review or authorization is invalid');
  }

  private async verifyReplayEvidence(
    grant: SignedRecoveryFence,
    evidence: ReconciliationEvidence,
  ) {
    const { observation, manifest } = evidence;
    const { snapshot, seal, destination } =
      await this.options.verifier.verifyCheckpoint(grant);
    const { observationKey, reconciliationKey } = this.options;
    const now = this.options.clock?.() ?? Date.now();
    const replayDigest = recoveryReplayDigest(
      {
        epoch: grant.epoch,
        sourceGeneration: observation.sourceGeneration,
        schemaMarker: observation.schemaMarker,
      },
      evidence.plan,
    );
    if (
      evidence.plan.evidenceDigest !== grant.evidenceDigest ||
      (grant.replayDigest !== undefined &&
        replayDigest !== grant.replayDigest) ||
      snapshot.records.at(-1)?.digest !== seal.digest ||
      observation.documentVersion !== 2 ||
      observation.environmentId !== grant.environmentId ||
      observation.restoreDetected !== true ||
      observation.restoreId !== grant.restoreId ||
      observation.checkpoint.originId !== grant.originId ||
      observation.checkpoint.destinationId !== grant.destinationId ||
      observation.sourceGeneration !== destination.sourceGeneration ||
      observation.schemaMarker !== destination.schemaMarker ||
      (grant.destination !== undefined &&
        (observation.sourceGeneration !== grant.destination.sourceGeneration ||
          observation.schemaMarker !== grant.destination.schemaMarker ||
          comparePostgresLsn(
            observation.sourcePosition,
            grant.destination.sourcePosition,
          ) !== 0)) ||
      comparePostgresLsn(
        destination.sourcePosition,
        observation.sourcePosition,
      ) < 0 ||
      observation.keyId !== keyIdFor(observationKey) ||
      !verifyDocument(observation, observationKey) ||
      !isFresh(observation.observedAt, now) ||
      (grant.state !== 'RESTORING' &&
        (digestDocument(observation) !== grant.observationDigest ||
          digestDocument(manifest) !== grant.reconciliationDigest)) ||
      !isReplayableReconciliation(
        manifest,
        snapshot.records.slice(0, seal.sequence),
        seal,
        observation,
        grant.environmentId,
        reconciliationKey,
        observationKey,
        this.options.referenceKey,
        evidence.plan,
        now,
      )
    )
      throw new Error('Recovery provenance or replay plan is inconclusive');
  }

  private async verifyFinalEvidence(
    grant: SignedRecoveryFence,
    evidence: ReconciliationEvidence,
  ) {
    const { observation, manifest, plan } = evidence;
    const { snapshot, seal, destination } =
      await this.options.verifier.verifyCheckpoint(grant);
    const { observationKey, reconciliationKey } = this.options;
    const now = this.options.clock?.() ?? Date.now();
    const appliedDigest = digestDocument({
      replayDigest: grant.replayDigest,
      planDigest: digestDocument(plan),
    });
    if (
      !grant.destination ||
      !grant.replayDigest ||
      grant.replayAppliedDigest !== appliedDigest ||
      plan.evidenceDigest !== grant.evidenceDigest ||
      recoveryReplayDigest(epochFor(grant), plan) !== grant.replayDigest ||
      !verifyRecoveryReplayPlan(
        snapshot.records.slice(0, seal.sequence),
        plan,
        this.options.referenceKey,
      ) ||
      snapshot.records.at(-1)?.digest !== seal.digest ||
      observation.documentVersion !== 2 ||
      observation.environmentId !== grant.environmentId ||
      observation.restoreDetected !== true ||
      observation.restoreId !== grant.restoreId ||
      observation.checkpoint.originId !== grant.originId ||
      observation.checkpoint.destinationId !== grant.destinationId ||
      observation.sourceGeneration !== grant.destination.sourceGeneration ||
      observation.schemaMarker !== grant.destination.schemaMarker ||
      comparePostgresLsn(
        observation.sourcePosition,
        grant.destination.sourcePosition,
      ) < 0 ||
      observation.sourceGeneration !== destination.sourceGeneration ||
      observation.schemaMarker !== destination.schemaMarker ||
      comparePostgresLsn(
        destination.sourcePosition,
        observation.sourcePosition,
      ) < 0 ||
      observation.keyId !== keyIdFor(observationKey) ||
      !verifyDocument(observation, observationKey) ||
      !isFresh(observation.observedAt, now) ||
      (grant.state === 'READY_FOR_AUTHORIZED_REOPEN' &&
        (digestDocument(observation) !== grant.finalObservationDigest ||
          digestDocument(manifest) !== grant.finalReconciliationDigest)) ||
      !isCompleteReconciliation(
        manifest,
        snapshot.records.slice(0, seal.sequence),
        seal,
        observation,
        grant.environmentId,
        reconciliationKey,
        observationKey,
        now,
      )
    )
      throw new Error('Post-replay reconciliation is incomplete');
  }

  private verifyDecision(
    decision: ScopedDecision,
    fence: SignedRecoveryFence,
    key: KeyObject,
  ) {
    const now = this.options.clock?.() ?? Date.now();
    const issued = Date.parse(decision.issuedAt);
    const expires = Date.parse(decision.expiresAt);
    return (
      decision.fenceDigest === digestDocument(fence) &&
      decision.keyId === keyIdFor(key) &&
      verifyDocument(decision, key) &&
      issued <= now &&
      now < expires &&
      expires - issued <= 120_000
    );
  }

  private nextRevision(fence: SignedRecoveryFence) {
    return String(BigInt(fence.revision) + 1n);
  }

  private binding(fence: SignedRecoveryFence) {
    const { signature, revision, state, reopen, ...binding } = fence;
    void signature;
    void revision;
    void state;
    void reopen;
    return digestDocument(binding);
  }

  private async advance(
    transition: RecoveryTransition,
    current: SignedRecoveryFence,
    next: RecoveryFencePatch,
  ) {
    const expectedBinding = this.binding({
      ...current,
      ...next,
      reopen: next.reopen,
    });
    const expectedReopen = digestDocument(next.reopen ?? null);
    let result: SignedRecoveryFence;
    try {
      result = await transition.compareAndSet(current, next);
    } catch (error) {
      const observed = await transition.current();
      this.options.verifier.verifyGrant(observed);
      if (
        observed.revision === this.nextRevision(current) &&
        observed.state === next.state &&
        this.binding(observed) === expectedBinding &&
        digestDocument(observed.reopen ?? null) === expectedReopen
      )
        return observed;
      throw error;
    }
    this.options.verifier.verifyGrant(result);
    if (
      result.revision !== this.nextRevision(current) ||
      result.state !== next.state ||
      this.binding(result) !== expectedBinding ||
      digestDocument(result.reopen ?? null) !== expectedReopen
    )
      throw new Error('Recovery transition returned an incompatible revision');
    return result;
  }

  private async fail(
    transition: RecoveryTransition,
    attempted: SignedRecoveryFence,
    error: unknown,
  ): Promise<SignedRecoveryFence> {
    // Resolve ambiguous external transitions from the durable revision before
    // compensating the SQL release marker.
    const current = await transition.current();
    this.options.verifier.verifyGrant(current);
    if (
      this.binding(current) === this.binding(attempted) &&
      current.state === 'OPEN' &&
      current.reopen?.readback
    ) {
      await this.options.verifier.verifyCheckpoint(current);
      await this.assertReleased(current);
      return current;
    }
    let compensationError: unknown;
    if (
      this.binding(current) === this.binding(attempted) &&
      current.state === 'OPEN' &&
      !current.reopen?.readback
    ) {
      try {
        const { epoch, sourceGeneration, schemaMarker, replayDigest } =
          epochFor(current);
        await this.options.releaseWriter.query(
          'SELECT public.rearm_recovery_marker($1,$2,$3,$4)',
          [epoch, sourceGeneration, schemaMarker, replayDigest],
        );
        const { rows } = await this.options.independentReader.query<{
          rearmed: boolean;
        }>(
          `SELECT e.reconciliation_required AND p.release_digest IS NULL AS rearmed
             FROM public.lenver_environment e
             CROSS JOIN public.recovery_epoch_projection p
            WHERE e.singleton AND p.singleton AND p.epoch = $1
              AND p.generation = $2 AND p.schema_marker = $3
              AND p.replay_digest = $4 AND p.database_name = current_database()`,
          [epoch, sourceGeneration, schemaMarker, replayDigest],
        );
        if (rows[0]?.rearmed !== true)
          throw new Error('Recovery SQL rearm readback mismatch');
      } catch (rearmError) {
        compensationError = rearmError;
      }
    }
    if (
      this.binding(current) === this.binding(attempted) &&
      (current.state === 'RESTORING' ||
        current.state === 'RECONCILING' ||
        current.state === 'RECONCILED' ||
        current.state === 'READY_FOR_AUTHORIZED_REOPEN' ||
        (current.state === 'OPEN' && !current.reopen?.readback))
    ) {
      try {
        await this.advance(transition, current, {
          state: 'FENCED',
          reopen: undefined,
        });
        if (compensationError)
          throw new AggregateError(
            [error, compensationError],
            'Recovery failed and SQL rearm could not be confirmed',
          );
        throw error;
      } catch (fenceError) {
        if (
          fenceError === error ||
          (fenceError instanceof AggregateError &&
            fenceError.message ===
              'Recovery failed and SQL rearm could not be confirmed')
        )
          throw fenceError;
        const observed = await transition.current();
        this.options.verifier.verifyGrant(observed);
        if (
          observed.state !== 'FENCED' ||
          this.binding(observed) !== this.binding(current)
        )
          throw fenceError;
        if (compensationError)
          throw new AggregateError(
            [error, compensationError, fenceError],
            'Recovery failed and a compensating fence was not fully verified',
          );
        throw error;
      }
    }
    if (compensationError)
      throw new AggregateError(
        [error, compensationError],
        'Recovery failed and SQL rearm could not be confirmed',
      );
    throw error;
  }
}
