import {
  isRuntimeRecoveryEvent,
  type RecoveryCustodyPublisher,
  type RecoveryPublicationRequest,
} from './recovery-custody';
import {
  RecoveryEvidenceError,
  validateRecoveryEvidenceInput,
} from './recovery-evidence';

export type DurableAppend = Readonly<{
  environmentId: string;
  sequence: number;
  eventId: string;
  previousDigest: string;
  digest: string;
  objectVersionId: string;
  anchorVersionId?: string;
}>;

/** All three ports live outside the application process. */
export interface RecoveryPublicationAuthorization {
  /**
   * Verify the caller, its live lease and revision, writer coverage, and the
   * typed operation's evidence. Preserve the lease across the append and pin.
   */
  underLiveLease<T>(
    request: RecoveryPublicationRequest,
    publish: (publicationId?: string) => Promise<T>,
  ): Promise<T>;
}

export interface ConditionalRecoveryLogWriter {
  /**
   * Sign and write one create-only version conditional on the exact expected
   * pin/head. Recover an unpinned winner idempotently by scope and event ID.
   * Report a conflict only if this request was definitively not appended.
   */
  append(
    request: RecoveryPublicationRequest,
  ): Promise<DurableAppend | 'conflict'>;
}

export interface IndependentRecoveryPinWriter {
  /**
   * Independently verify continuity, signatures and immutable version, then
   * advance the durable pin by CAS. The log writer cannot invoke this as its
   * own storage principal. Return only after durable pin readback.
   */
  confirm(
    append: DurableAppend,
    request: RecoveryPublicationRequest,
    publicationId?: string,
  ): Promise<void>;
}

export class RecoveryCustodyProducer implements RecoveryCustodyPublisher {
  constructor(
    private readonly authorization: RecoveryPublicationAuthorization,
    private readonly log: ConditionalRecoveryLogWriter,
    private readonly pin: IndependentRecoveryPinWriter,
  ) {}

  requestAppend(
    proposed: RecoveryPublicationRequest,
  ): Promise<'accepted' | 'conflict'> {
    const request = Object.freeze({
      ...proposed,
      input: Object.freeze({ ...proposed.input }),
    });
    validateRecoveryEvidenceInput(request.input);
    if (
      !isRuntimeRecoveryEvent(request.input.eventType) ||
      typeof request.input.authorityEpoch !== 'string' ||
      !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(
        request.input.eventId,
      ) ||
      !/^[a-z][a-z0-9._-]{0,63}:(?:[0-9a-f]{64}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/.test(
        request.input.operationRef ?? '',
      ) ||
      !request.input.holderRef ||
      !request.input.requestDigest ||
      request.input.writerCoverageDigest !== undefined ||
      new Date(request.input.occurredAt).toISOString() !==
        request.input.occurredAt ||
      !request.leaseId ||
      !request.fenceRevision ||
      !request.environmentId ||
      !request.expectedPinVersion ||
      !/^[a-f0-9]{64}$/.test(request.expectedHeadDigest)
    )
      throw new RecoveryEvidenceError('Invalid custody publication request');
    return this.authorization.underLiveLease(request, async (publicationId) => {
      const append = await this.log.append(request);
      if (append === 'conflict') return 'conflict';
      if (
        append.environmentId !== request.environmentId ||
        append.eventId !== request.input.eventId ||
        append.previousDigest !== request.expectedHeadDigest ||
        !Number.isSafeInteger(append.sequence) ||
        append.sequence <= 0 ||
        !/^[a-f0-9]{64}$/.test(append.digest) ||
        !append.objectVersionId
      )
        throw new RecoveryEvidenceError('Invalid immutable append result');
      await this.pin.confirm(append, request, publicationId);
      return 'accepted';
    });
  }
}
