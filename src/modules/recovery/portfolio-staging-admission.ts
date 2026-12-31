import { RecoveryAdmissionService } from './recovery-admission';
import { RecoveryEpochService } from './recovery-epoch';
import type { RecoveryEvidenceReader } from './recovery-evidence';
import {
  INTEGRATED_RECOVERY_WRITERS, SYNTHETIC_STAGING_QUERY_ROUTES,
} from './recovery-writers';

/** Operational admission for the explicitly approved single-database profile.
 * It does not attest independent writer disposition or recovery reconciliation. */
export class PortfolioStagingAdmission extends RecoveryAdmissionService {
  constructor(
    private readonly epochs: RecoveryEpochService,
    private readonly journal: RecoveryEvidenceReader,
  ) { super(); }

  override async isOpen() {
    try {
      return await this.epochs.withCurrent(async () => {
        await this.journal.readVerifiedRecords();
        return true;
      });
    } catch {
      return false;
    }
  }

  override async isWriterCovered(writer: string) {
    return INTEGRATED_RECOVERY_WRITERS.includes(writer) && this.isOpen();
  }

  override async isRouteAdmitted(route: string) {
    return (INTEGRATED_RECOVERY_WRITERS.includes(route) ||
      SYNTHETIC_STAGING_QUERY_ROUTES.includes(route) ||
      route === 'GET /accounts') && this.isOpen();
  }
}
