import { ServiceUnavailableException } from '@nestjs/common';
import { DatabaseService } from '../../common/database/database.service';
import type { RecoveryEpoch } from '../../common/database/recovery-epoch-context';
import type { RecoveryEpochAuthority } from './recovery-epoch';
import type { PostgresRecoveryProvenance } from './recovery-postgres-observer';
import {
  assertPortfolioConfiguration, portfolioReleaseDigest,
} from './portfolio-staging-config';

type Binding = {
  environment_id: string;
  epoch: string;
  generation: string;
  schema_marker: string;
  baseline_digest: string;
  release_digest: string;
};

/** Authority is the same database as the application. SQL binds and locks the
 * projection for each transaction. This does not provide an independent fence. */
export class PortfolioStagingAuthority implements RecoveryEpochAuthority {
  constructor(
    private readonly database: DatabaseService,
    private readonly observe: () => Promise<PostgresRecoveryProvenance>,
  ) {}

  async withCurrent<T>(work: (current: RecoveryEpoch) => Promise<T>): Promise<T> {
    assertPortfolioConfiguration();
    const { rows } = await this.database.queryWithTimeout<Binding>(
      'SELECT * FROM public.portfolio_staging_binding()', 1500,
    );
    const binding = rows[0];
    const source = await this.observe();
    const expected = portfolioReleaseDigest({
      serviceId: process.env.RENDER_SERVICE_ID!,
      commit: process.env.RENDER_GIT_COMMIT!,
      environmentId: process.env.LENVER_PORTFOLIO_ENVIRONMENT_ID!,
      targetFingerprint: process.env.LENVER_PORTFOLIO_TARGET_FINGERPRINT!,
    });
    if (!binding ||
        binding.environment_id !== process.env.LENVER_PORTFOLIO_ENVIRONMENT_ID ||
        binding.release_digest !== expected ||
        binding.generation !== source.sourceGeneration ||
        binding.schema_marker !== source.schemaMarker ||
        !/^[1-9][0-9]{0,18}$/.test(binding.epoch) ||
        !/^[a-f0-9]{64}$/.test(binding.baseline_digest))
      throw new ServiceUnavailableException({ status: 'portfolio_staging_fenced' });
    return work({
      localStaging: true,
      epoch: binding.epoch,
      sourceGeneration: binding.generation,
      schemaMarker: binding.schema_marker,
      replayDigest: binding.baseline_digest,
      evidenceDigest: binding.baseline_digest,
    });
  }
}
