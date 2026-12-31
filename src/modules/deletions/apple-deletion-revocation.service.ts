import { Injectable, ServiceUnavailableException } from '@nestjs/common';
import type { PoolClient } from 'pg';
import { DeletionWorkerDatabaseService } from '../../common/database/database.service';
import {
  assertRecoveryFenceActive,
  beginAuthorizedTransaction,
  commitTransaction,
  releaseTransactionClient,
  rollbackTransaction,
} from '../../common/database/recovery-epoch-context';
import { syntheticStagingRequested } from '../../common/synthetic-staging';
import { portfolioStagingRequested, assertPortfolioConfiguration } from '../recovery/portfolio-staging-config';
import { AppleRefreshTokenCipherService } from '../auth/apple-refresh-token-cipher.service';
import { AppleTokenService } from '../auth/apple-token.service';
import { AuthConfig } from '../auth/auth.config';
import {
  appleDeletionTerminalEvents,
  appleDeletionTerminalStatus,
} from '../recovery/deletion-provider-evidence';
import {
  RecoveryWriterEvidenceService,
  type DeletionWorkerStep,
} from '../recovery/recovery-writer-evidence';

type Candidate = { request_id: string; holder_id: string };
type Claim = {
  ciphertext: string | null;
  identity_id: string | null;
  deadline_passed: boolean;
};

export function appleDeletionRevocationRequested(): boolean {
  return process.env.LENVER_APPLE_DELETION_REVOCATION === '1';
}

@Injectable()
export class AppleDeletionRevocationService {
  private configured = false;
  constructor(
    private readonly db: DeletionWorkerDatabaseService,
    private readonly evidence: RecoveryWriterEvidenceService,
    private readonly tokens: AppleTokenService,
    private readonly cipher: AppleRefreshTokenCipherService,
    private readonly config: AuthConfig,
  ) {}

  async assertConfigured(expectedTarget: string): Promise<void> {
    if (portfolioStagingRequested()) assertPortfolioConfiguration();
    if (
      (process.env.NODE_ENV === 'production' && !portfolioStagingRequested()) ||
      syntheticStagingRequested() ||
      process.env.LENVER_DEVICE_DEVELOPMENT === '1' ||
      this.config.appleClientId !== 'com.ferrari.lenver.staging'
    )
      throw new Error('Real Apple deletion requires regular Staging admission');
    this.cipher.assertConfigured();
    const target = await this.db.authority('lenver_deletion_worker');
    const result = await this.db.query<{ installed: boolean }>(
      "SELECT to_regprocedure('public.apply_apple_account_deletion_step(uuid,uuid,text,bigint,text,bytea)') IS NOT NULL AS installed",
    );
    if (target !== expectedTarget || !result.rows[0]?.installed)
      throw new Error('Apple deletion revocation migration is required');
    this.configured = true;
  }

  async processDue(): Promise<void> {
    if (!this.configured) return;
    assertRecoveryFenceActive();
    const { rows } = await this.db.query<Candidate>(
      'SELECT * FROM public.due_apple_account_deletions()',
    );
    for (const row of rows) {
      if (await this.process(row)) return;
    }
  }

  private async process({
    request_id: requestId,
    holder_id: holderId,
  }: Candidate): Promise<boolean> {
    const operationRef = this.evidence.operationReference('deletions.accept', [
      holderId,
      requestId,
    ]);
    const requestHash = JSON.stringify(['delete_account', requestId]);
    const context = { operationRef, requestHash, holderId };
    const records = await this.evidence.readDeletionEvents(
      operationRef,
      holderId,
      requestHash,
    );
    if (!records.some((record) => record.eventType === 'DELETION_DATA_PURGED'))
      return false;
    await this.evidence.recordDeletionEvent({
      ...context,
      eventType: 'DELETION_APPLE_PREPARED',
    });

    const client = await this.db.getClient();
    try {
      await beginAuthorizedTransaction(client);
      await client.query(
        "SET LOCAL idle_in_transaction_session_timeout = '30s'",
      );
      const {
        rows: [{ binding }],
      } = await client.query<{ binding: string }>(
        `SELECT concat_ws('|', current_database(),
           extract(epoch FROM pg_postmaster_start_time())::text,
           pg_backend_pid(), pg_current_xact_id()) AS binding`,
      );
      const step = (kind: DeletionWorkerStep) =>
        this.apply(client, binding, requestId, holderId, kind);
      const claim = await step('apple_claim');
      if (!claim) {
        await commitTransaction(client);
        return false;
      }

      // Re-read with the request locked. If evidence was sealed before a
      // crash/uncertain COMMIT, replay only the SQL projection.
      const current = await this.evidence.readDeletionEvents(
        operationRef,
        holderId,
        requestHash,
      );
      const outcomes = current.flatMap((record) => {
        const status = appleDeletionTerminalStatus(record.eventType);
        return status ? [status] : [];
      });
      if (outcomes.length > 1) throw new ServiceUnavailableException();
      const outcome = outcomes.at(0) ?? (await this.revoke(claim));
      if (
        outcome !== 'temporary_failure' &&
        outcome !== 'indeterminate' &&
        !outcomes.length
      ) {
        await this.evidence.recordDeletionEvent({
          ...context,
          eventType: appleDeletionTerminalEvents[outcome],
        });
      }
      if (!(await step(`apple_${outcome}`)))
        throw new ServiceUnavailableException();
      assertRecoveryFenceActive();
      await commitTransaction(client);
      return true;
    } catch (error) {
      await rollbackTransaction(client);
      throw error;
    } finally {
      releaseTransactionClient(client);
    }
  }

  private async revoke(claim: Claim) {
    if (!claim.ciphertext || !claim.identity_id) return 'no_credential';
    if (claim.deadline_passed) return 'unconfirmed';
    let token: string;
    try {
      token = this.cipher.decrypt(claim.ciphertext, claim.identity_id);
    } catch {
      return 'indeterminate';
    }
    assertRecoveryFenceActive();
    return this.tokens.revokeStagingRefreshToken(token);
  }

  private async apply(
    client: PoolClient,
    binding: string,
    requestId: string,
    holderId: string,
    step: DeletionWorkerStep,
  ): Promise<Claim | undefined> {
    const { expires, digest, mac } =
      await this.evidence.authorizeDeletionWorkerStep(
        binding,
        requestId,
        holderId,
        step,
      );
    assertRecoveryFenceActive();
    const { rows } = await client.query<Claim>(
      'SELECT * FROM public.apply_apple_account_deletion_step($1,$2,$3,$4,$5,$6)',
      [requestId, holderId, step, expires, digest, mac],
    );
    return rows[0];
  }
}
