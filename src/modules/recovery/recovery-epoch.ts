import { RecoveryWriterEvidenceService } from './recovery-writer-evidence';
import {
  Inject,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';
import {
  assertRecoveryFenceActive,
  type RecoveryEpoch,
  recoveryEpochContext,
} from '../../common/database/recovery-epoch-context';

export const RECOVERY_EPOCH_AUTHORITY = Symbol('RECOVERY_EPOCH_AUTHORITY');

/**
 * Independent of the restored database. The adapter must verify a fresh,
 * monotonic epoch for the configured environment, target and completed replay.
 * It must hold a fence through settlement of work, including COMMIT/ROLLBACK.
 * Rotation and restoration must drain fenced work or prove its DB connection
 * cannot commit before proceeding. A point-in-time read or a TTL alone
 * cannot satisfy this contract. Unverified state must never invoke work.
 */
export interface RecoveryEpochAuthority {
  withCurrent<T>(work: (current: RecoveryEpoch) => Promise<T>): Promise<T>;
}

export function isRecoveryEpoch(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[1-9][0-9]{0,18}$/.test(value) &&
    BigInt(value) <= 9223372036854775807n
  );
}

@Injectable()
export class RecoveryEpochService {
  constructor(
    @Inject(RECOVERY_EPOCH_AUTHORITY)
    private readonly authority: RecoveryEpochAuthority | null,
    private readonly evidence: RecoveryWriterEvidenceService,
  ) {}

  async withCurrent<T>(work: () => Promise<T>): Promise<T> {
    const unavailable = () =>
      new ServiceUnavailableException({ status: 'recovery_fenced' });
    if (recoveryEpochContext.getStore()) {
      assertRecoveryFenceActive();
      return work();
    }
    if (!this.authority) throw unavailable();
    let entered = false;
    try {
      const result = await this.authority.withCurrent(async (current) => {
        if (
          entered ||
          !isRecoveryEpoch(current?.epoch) ||
          !/^\d+:\d+$/.test(current.sourceGeneration) ||
          typeof current.schemaMarker !== 'string' ||
          !current.schemaMarker ||
          !/^[a-f0-9]{64}$/.test(current.replayDigest) ||
          !/^[a-f0-9]{64}$/.test(current.evidenceDigest)
        )
          throw unavailable();
        entered = true;
        if (!current.localStaging)
          await this.evidence.assertRecoveryEpochEvidence(current.evidenceDigest);
        return recoveryEpochContext.run(Object.freeze({ ...current }), work);
      });
      if (!entered) throw unavailable();
      return result;
    } catch (error) {
      if (!entered) throw unavailable();
      throw error;
    }
  }
}
