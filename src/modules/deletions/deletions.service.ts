import { RecoveryEpochService } from '../recovery/recovery-epoch';
import {
  assertRecoveryFenceActive,
  beginAuthorizedTransaction,
  commitTransaction,
  releaseTransactionClient,
  rollbackTransaction,
} from '../../common/database/recovery-epoch-context';
import {
  BadRequestException,
  ForbiddenException,
  Injectable,
  Logger,
  OnModuleDestroy,
  OnModuleInit,
  ServiceUnavailableException,
} from '@nestjs/common';
import { createHash } from 'crypto';
import type { PoolClient } from 'pg';
import {
  DeletionWorkerDatabaseService,
  IdentityDatabaseService,
  ProofIssuerDatabaseService,
} from '../../common/database/database.service';
import { AuthService } from '../auth/auth.service';
import { AuthPrincipal } from '../auth/auth.types';
import { RecoveryAdmissionService } from '../recovery/recovery-admission';
import {
  RecoveryWriterEvidenceService,
  type DeletionWorkerStep,
} from '../recovery/recovery-writer-evidence';
import {
  AppleDeletionRevocationService,
  appleDeletionRevocationRequested,
} from './apple-deletion-revocation.service';
import { DeletionReauthenticationDto } from './deletion.dto';
import { syntheticStagingRequested } from '../../common/synthetic-staging';
import { portfolioStagingRequested, assertPortfolioConfiguration } from '../recovery/portfolio-staging-config';

export type DeletionStatus = {
  requestId: string;
  status: 'accepted' | 'processing' | 'partial' | 'completed';
  dataStatus: 'pending' | 'complete';
  providerStatus:
    | 'pending'
    | 'simulated'
    | 'not_applicable'
    | 'temporary_failure'
    | 'indeterminate'
    | 'revoked'
    | 'no_credential'
    | 'unconfirmed';
  acceptedAt: string;
  updatedAt: string;
  completedAt: string | null;
  errorCode: string | null;
};

const MAX_DEADLOCK_ATTEMPTS = 3;
const SYNTHETIC_BACKUP_WINDOW_MILLISECONDS = 7 * 24 * 60 * 60 * 1000;

export type DeletionAcceptanceWitness = {
  holder_id: string;
  provider_required: boolean;
  result: DeletionStatus | null;
};

type DeletionIdentity = { method: 'password' | 'apple'; value: string };

type DeletionProofWitness = {
  id: string;
  issued_at: Date;
  session_expires_at: Date;
  expires_at: Date;
};

type DeletionWorkerWitness = {
  holder_id: string;
  provider_required: boolean;
  data_status: 'pending' | 'complete';
  provider_status: DeletionStatus['providerStatus'];
  status: 'accepted' | 'processing' | 'partial' | 'completed';
  provider_evidence_preserved: boolean;
  holder_present: boolean;
  live_sessions: string;
  remaining_data: string;
  tombstone_completed: boolean;
};

type ExpiredDeletionStatus = {
  request_id: string;
  holder_id: string;
  terminal_at: Date;
};

@Injectable()
export class DeletionsService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(DeletionsService.name);
  private timer?: NodeJS.Timeout;
  private running = false;
  private stopping = false;

  constructor(
    private readonly db: IdentityDatabaseService,
    private readonly proofs: ProofIssuerDatabaseService,
    private readonly auth: AuthService,
    private readonly recoveryAdmission: RecoveryAdmissionService,
    private readonly recoveryEvidence: RecoveryWriterEvidenceService = new RecoveryWriterEvidenceService(),
    private readonly deletionWorker: DeletionWorkerDatabaseService = db as unknown as DeletionWorkerDatabaseService,
    private readonly epochs?: RecoveryEpochService,
    private readonly appleRevocation?: AppleDeletionRevocationService,
  ) {}

  onModuleInit(): void {
    if (portfolioStagingRequested()) {
      assertPortfolioConfiguration();
      this.schedulePortfolioWork(0);
      return;
    }
    if (process.env.NODE_ENV === 'production' || syntheticStagingRequested())
      return;
    this.timer = setInterval(() => void this.processOne(), 1_000);
    this.timer.unref();
    void this.processOne();
  }

  onModuleDestroy(): void {
    this.stopping = true;
    if (this.timer) clearInterval(this.timer);
  }

  async reauthenticate(
    principal: AuthPrincipal,
    dto: DeletionReauthenticationDto,
  ): Promise<{ proofId: string; expiresIn: 300 }> {
    this.requireDeletionRuntime();
    const requestId = dto.requestId.toLowerCase();
    const terms = { action: 'delete_account', requestId };
    const requestHash = createHash('sha256')
      .update(JSON.stringify(terms))
      .digest('hex');
    const { userId, familyId, authMethod, expiresAt } = principal;
    if (!authMethod || !familyId || !expiresAt) {
      throw new ForbiddenException('Current session required');
    }
    const scope = [userId, familyId, authMethod, requestId, requestHash];
    const latest = (client: PoolClient) =>
      client.query<DeletionProofWitness>(
        'SELECT * FROM public.latest_account_deletion_proof($1,$2,$3,$4,$5)',
        scope,
      );
    const operation = (id: string) =>
      this.recoveryEvidence.operationReference('deletions.reauthenticate', id);
    const proofTerms = (deadline: Date) =>
      JSON.stringify([...scope, deadline.toISOString()]);
    const receipt = (id: string) => ({ proofId: id, expiresIn: 300 as const });
    const confirm = (witness: DeletionProofWitness) =>
      this.recoveryEvidence.confirm(
        operation(witness.id),
        userId,
        proofTerms(witness.session_expires_at),
        {
          action: terms.action,
          proofId: witness.id,
          issuedAt: witness.issued_at.toISOString(),
          expiresAt: witness.expires_at.toISOString(),
        },
        receipt(witness.id),
      );
    const proof = await this.auth.contextualProofWork(
      this.proofs,
      principal,
      { password: dto.password, apple: dto.apple },
      async (client: PoolClient) => {
        const {
          rows: [previous],
        } = await latest(client);
        if (previous) {
          const covered = await this.recoveryEvidence.reserve(
            operation(previous.id),
            userId,
            proofTerms(previous.session_expires_at),
            true,
            client,
          );
          if (previous.expires_at.getTime() > Date.now()) {
            if (!covered) throw new ServiceUnavailableException();
            return previous;
          }
          if (covered) await confirm(previous);
        }
        const generation = this.recoveryEvidence.operationReference(
          'deletions.proof_generation',
          [...scope, previous?.id],
        );
        const hex = generation.split(':')[1];
        const proofId = [
          hex.slice(0, 8),
          hex.slice(8, 12),
          `4${hex.slice(13, 16)}`,
          `8${hex.slice(17, 20)}`,
          hex.slice(20, 32),
        ].join('-');
        const sessionDeadline = new Date(expiresAt);
        await this.recoveryEvidence.reserve(
          operation(proofId),
          userId,
          proofTerms(sessionDeadline),
          false,
          client,
        );
        await this.recoveryEvidence.issueContextualProof(client, {
          operationRef: operation(proofId),
          id: proofId,
          holderId: userId,
          familyId,
          method: authMethod,
          intentId: requestId,
          revision: '1',
          requestHash,
          terms,
          deadline: expiresAt,
          evidenceTerms: proofTerms(sessionDeadline),
        });
        const {
          rows: [created],
        } = await latest(client);
        if (created?.id !== proofId) throw new ServiceUnavailableException();
        return created;
      },
    );
    await confirm(proof);
    if (proof.expires_at.getTime() <= Date.now()) {
      throw new ForbiddenException('Deletion proof expired');
    }
    return receipt(proof.id);
  }

  async accept(
    principal: AuthPrincipal,
    requestId: string,
    proofId: string,
    lookupProof: string,
  ): Promise<DeletionStatus> {
    this.requireDeletionRuntime();
    const { userId, familyId, authMethod, expiresAt } = principal;
    if (!authMethod || !familyId || !expiresAt || expiresAt <= Date.now()) {
      throw new ForbiddenException('Current session required');
    }
    const lookupHash = this.hashLookupProof(lookupProof);
    requestId = requestId.toLowerCase();
    proofId = proofId.toLowerCase();
    const terms = { action: 'delete_account', requestId };
    const proofHash = createHash('sha256')
      .update(JSON.stringify(terms))
      .digest('hex');
    const context = this.acceptanceContext(userId, requestId);
    try {
      await this.auth.holderTransaction(userId, async (client) => {
        const values = [
          userId,
          familyId,
          authMethod,
          requestId,
          proofId,
          proofHash,
        ];
        const { rows: identities } = await client.query<DeletionIdentity>(
          'SELECT * FROM public.prepare_account_deletion_evidence($1,$2,$3,$4,$5,$6)',
          values,
        );
        const refs = await this.recoveryEvidence.lockDeletionIdentityReferences(
          client,
          identities,
        );
        if (expiresAt <= Date.now())
          throw new ForbiddenException('Current session required');
        await this.recoveryEvidence.recordDeletionEvent(
          { ...context, eventType: 'DELETION_REQUEST_PREPARED', effect: refs },
          client,
        );
        for (const ref of refs) {
          await this.recoveryEvidence.recordDeletionEvent(
            {
              ...context,
              eventType: 'DELETION_IDENTITY_PREPARED',
              identityRef: ref,
            },
            client,
          );
        }
        const attestation =
          await this.recoveryEvidence.authorizeDeletionAcceptance(
            client,
            context,
            refs,
            requestId,
            proofHash,
            proofId,
            lookupHash,
            familyId,
            authMethod,
          );
        const result = await client.query<{ result: DeletionStatus }>(
          'SELECT public.accept_account_deletion($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS result',
          [
            ...values,
            lookupHash,
            attestation.termsDigest,
            attestation.expires,
            attestation.mac,
          ],
        );
        if (!result.rows[0]?.result) throw new ServiceUnavailableException();
        if (expiresAt <= Date.now())
          throw new ForbiddenException('Current session required');
      });
    } catch (error) {
      const previous = await this.acceptanceWitness(requestId, lookupHash);
      if (previous?.holder_id !== userId || !previous.result) throw error;
    }
    const witness = await this.acceptanceWitness(requestId, lookupHash);
    if (witness?.holder_id !== userId || !witness.result)
      throw new ServiceUnavailableException();
    try {
      return await this.confirmAcceptance(witness, witness.result);
    } finally {
      if (portfolioStagingRequested()) this.schedulePortfolioWork(0);
    }
  }

  async status(
    requestId: string,
    lookupProof: string,
  ): Promise<DeletionStatus> {
    const lookupHash = this.hashLookupProof(lookupProof);
    const witness = await this.acceptanceWitness(requestId, lookupHash);
    const result = witness?.result;
    if (
      !result ||
      (await this.recoveryEvidence.isDeletionStatusExpired(witness.holder_id))
    )
      throw new ForbiddenException('Request unavailable');
    if (result.status === 'completed' && result.providerStatus === 'simulated')
      return { ...result, status: 'partial', completedAt: null };
    return result;
  }

  private async acceptanceWitness(requestId: string, lookupHash: string) {
    const result = await this.db.query<DeletionAcceptanceWitness>(
      'SELECT * FROM public.account_deletion_acceptance_witness($1,$2)',
      [requestId, lookupHash],
    );
    return result.rows[0];
  }

  private acceptanceContext(holderId: string, requestId: string) {
    return {
      holderId,
      operationRef: this.recoveryEvidence.operationReference(
        'deletions.accept',
        [holderId, requestId],
      ),
      requestHash: JSON.stringify(['delete_account', requestId]),
    };
  }

  private statusExpiryContext(
    holderId: string,
    requestId: string,
    terminalAt: string,
  ) {
    return {
      holderId,
      operationRef: this.recoveryEvidence.operationReference(
        'deletions.status_expiry',
        [holderId, requestId, terminalAt],
      ),
      requestHash: JSON.stringify([
        'delete_status_expiry',
        requestId,
        terminalAt,
      ]),
    };
  }

  private async confirmAcceptance(
    witness: DeletionAcceptanceWitness,
    result: DeletionStatus,
  ): Promise<DeletionStatus> {
    const context = this.acceptanceContext(witness.holder_id, result.requestId);
    const records = await this.recoveryEvidence.readDeletionEvents(
      context.operationRef,
      context.holderId,
      context.requestHash,
    );
    if (
      !records.some(
        (record) => record.eventType === 'DELETION_REQUEST_PREPARED',
      )
    )
      throw new ServiceUnavailableException();
    const identities = records
      .flatMap((record) =>
        record.eventType === 'DELETION_IDENTITY_PREPARED' && record.identityRef
          ? [record.identityRef]
          : [],
      )
      .sort();
    await this.recoveryEvidence.recordDeletionEvent({
      ...context,
      eventType: 'DELETION_REQUEST_PREPARED',
      effect: identities,
    });
    await this.recoveryEvidence.recordDeletionEvent({
      ...context,
      eventType: 'DELETION_ACCEPTED',
      effect: {
        acceptedAt: result.acceptedAt,
        providerRequired: witness.provider_required,
      },
    });
    await this.recoveryEvidence.recordDeletionEvent({
      ...context,
      eventType: 'SESSION_REVOKED',
      effect: { acceptedAt: result.acceptedAt, scope: 'all-families' },
    });
    const suppressionUntil = new Date(
      Date.parse(result.acceptedAt) + SYNTHETIC_BACKUP_WINDOW_MILLISECONDS,
    ).toISOString();
    for (const identityRef of identities) {
      await this.recoveryEvidence.recordDeletionEvent({
        ...context,
        eventType: 'IDENTITY_SUPPRESSED',
        identityRef,
        suppressionUntil,
      });
    }
    return result;
  }

  private hashLookupProof(proof: string): string {
    if (!/^[A-Za-z0-9_-]{43}$/.test(proof)) {
      throw new BadRequestException('Invalid deletion lookup proof');
    }
    const bytes = Buffer.from(proof, 'base64url');
    if (bytes.length !== 32 || bytes.toString('base64url') !== proof) {
      throw new BadRequestException('Invalid deletion lookup proof');
    }
    return createHash('sha256').update(bytes).digest('hex');
  }

  private requireDeletionRuntime(): void {
    if (portfolioStagingRequested()) {
      assertPortfolioConfiguration();
      return;
    }
    if (process.env.NODE_ENV === 'production') {
      throw new ServiceUnavailableException(
        'Deletion is not enabled for production',
      );
    }
  }

  private async processOne(): Promise<void> {
    if (this.running ||
      (process.env.NODE_ENV === 'production' && !portfolioStagingRequested())) return;
    this.running = true;
    try {
      if (!(await this.recoveryAdmission.isWriterCovered('deletions.worker')))
        return;
      if (!this.epochs) return;
      await this.epochs.withCurrent(async () => {
        assertRecoveryFenceActive();
        await this.processQueue();
        if (appleDeletionRevocationRequested() && !syntheticStagingRequested())
          await this.appleRevocation?.processDue();
      });
    } catch {
      this.logger.warn('Deletion queue check unavailable');
    } finally {
      this.running = false;
    }
  }

  // A durable queue in PostgreSQL supplies the next wake time. With no work,
  // there is no polling that would keep the free database compute awake.
  private schedulePortfolioWork(delay: number): void {
    if (this.stopping) return;
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.timer = undefined;
      void this.runPortfolioWork();
    }, delay);
    this.timer.unref();
  }

  private async runPortfolioWork(): Promise<void> {
    try {
      await this.processOne();
      if (!this.epochs) throw new Error('Staging epoch unavailable');
      const next = await this.epochs.withCurrent(async () => {
        const { rows } = await this.db.query<{ next: Date | null }>(
          'SELECT public.portfolio_staging_next_work_at() AS next',
        );
        return rows[0]?.next;
      });
      if (!this.timer && next)
        this.schedulePortfolioWork(Math.min(86_400_000, Math.max(30_000, next.getTime() - Date.now())));
    } catch {
      if (!this.timer) this.schedulePortfolioWork(60_000);
    }
  }

  private async processQueue(): Promise<void> {
    let afterRequestId: string | null = null;
    for (;;) {
      const { rows }: { rows: { request_id: string | null }[] } =
        await this.db.query<{ request_id: string | null }>(
          'SELECT public.next_account_deletion($1) AS request_id',
          [afterRequestId],
        );
      const requestId = rows[0]?.request_id;
      if (!requestId || requestId === afterRequestId) break;
      afterRequestId = requestId;
      if (await this.processCandidate(requestId)) return;
    }
    if (await this.recoveryAdmission.isWriterCovered('deletions.status-expiry'))
      await this.expireStatuses();
  }

  private async processCandidate(requestId: string): Promise<boolean> {
    const {
      rows: [witness],
    } = await this.db.query<DeletionWorkerWitness>(
      'SELECT * FROM public.account_deletion_worker_witness($1)',
      [requestId],
    );
    if (!witness || !witness.holder_id) return false;
    const context = this.acceptanceContext(witness.holder_id, requestId);
    const records = await this.recoveryEvidence.readDeletionEvents(
      context.operationRef,
      context.holderId,
      context.requestHash,
    );
    if (
      !records.some((record) => record.eventType === 'DELETION_ACCEPTED') ||
      !records.some((record) => record.eventType === 'SESSION_REVOKED') ||
      records.some(
        (prepared) =>
          prepared.eventType === 'DELETION_IDENTITY_PREPARED' &&
          !records.some(
            (record) =>
              record.eventType === 'IDENTITY_SUPPRESSED' &&
              record.identityRef === prepared.identityRef,
          ),
      )
    )
      return false;
    await this.recoveryEvidence.recordDeletionEvent({
      ...context,
      eventType: 'DELETION_PURGE_PREPARED',
      effect: {
        providerRequired: witness.provider_required,
        localPurge: true,
      },
    });

    for (let attempt = 0; attempt < MAX_DEADLOCK_ATTEMPTS; attempt += 1) {
      try {
        await this.applyWorkerStep('purge', requestId, witness.holder_id);
        break;
      } catch (error) {
        const deadlock = this.sqlCode(error) === '40P01';
        if (deadlock && attempt + 1 < MAX_DEADLOCK_ATTEMPTS) {
          await new Promise((resolve) =>
            setTimeout(resolve, 25 * (attempt + 1)),
          );
          continue;
        }
        await this.applyWorkerStep(
          deadlock ? 'defer_deadlock' : 'defer_unavailable',
          requestId,
          witness.holder_id,
        );
        this.logger.warn('Deletion processing deferred');
        return true;
      }
    }
    const {
      rows: [after],
    } = await this.db.query<DeletionWorkerWitness>(
      'SELECT * FROM public.account_deletion_worker_witness($1)',
      [requestId],
    );
    if (
      !after ||
      after.data_status !== 'complete' ||
      after.provider_required !== witness.provider_required ||
      after.provider_status !==
        (witness.provider_required ? 'pending' : 'not_applicable') ||
      (after.status !==
        (witness.provider_required ? 'partial' : 'processing') &&
        (witness.provider_required || after.status !== 'completed')) ||
      after.holder_present ||
      Number(after.live_sessions) !== 0 ||
      Number(after.remaining_data) !== 0 ||
      !after.tombstone_completed
    )
      throw new ServiceUnavailableException();
    await this.recoveryEvidence.recordDeletionEvent({
      ...context,
      eventType: 'DELETION_DATA_PURGED',
      effect: {
        dataStatus: after.data_status,
        providerStatus: after.provider_status,
        providerEvidencePreserved: after.provider_evidence_preserved,
        remainingData: 0,
        liveSessions: 0,
        tombstoneCompleted: true,
      },
    });
    await this.applyWorkerStep('confirm_purge', requestId, witness.holder_id);
    return true;
  }

  private async expireStatuses(): Promise<void> {
    const { rows: candidates } = await this.db.query<ExpiredDeletionStatus>(
      'SELECT * FROM public.expired_account_deletion_status_candidates()',
    );
    for (const { terminal_at, holder_id, request_id } of candidates) {
      if (
        !(await this.recoveryAdmission.isWriterCovered(
          'deletions.status-expiry',
        ))
      )
        return;
      try {
        const acceptance = this.acceptanceContext(holder_id, request_id);
        const records = await this.recoveryEvidence.readDeletionEvents(
          acceptance.operationRef,
          acceptance.holderId,
          acceptance.requestHash,
        );
        if (
          !records.some((record) => record.eventType === 'DELETION_DATA_PURGED')
        )
          continue;
        const terminalAt = terminal_at.toISOString();
        const context = this.statusExpiryContext(
          holder_id,
          request_id,
          terminalAt,
        );
        const effect = { terminalAt, retentionDays: 30 };
        await this.recoveryEvidence.recordDeletionEvent({
          ...context,
          eventType: 'DELETION_STATUS_EXPIRY_PREPARED',
          effect,
        });
        const expiredAt = await this.applyWorkerStep(
          'expire',
          request_id,
          holder_id,
          terminalAt,
        );
        if (!expiredAt) continue;
        if (expiredAt.toISOString() !== terminalAt)
          throw new ServiceUnavailableException();
        await this.recoveryEvidence.recordDeletionEvent({
          ...context,
          eventType: 'DELETION_STATUS_EXPIRED',
          effect,
        });
        await this.applyWorkerStep(
          'confirm_expiry',
          request_id,
          holder_id,
          terminalAt,
        );
      } catch {
        this.logger.warn('Deletion status expiry could not be confirmed');
      }
    }
  }

  private async applyWorkerStep(
    step: DeletionWorkerStep,
    requestId: string,
    holderId: string,
    terminalAt?: string,
  ): Promise<Date | null> {
    const client = await this.deletionWorker.getClient();
    try {
      await beginAuthorizedTransaction(client);
      const {
        rows: [{ binding }],
      } = await client.query<{ binding: string }>(
        `SELECT concat_ws('|', current_database(),
           extract(epoch FROM pg_postmaster_start_time())::text,
           pg_backend_pid(), pg_current_xact_id()) AS binding`,
      );
      const { expires, digest, mac } =
        await this.recoveryEvidence.authorizeDeletionWorkerStep(
          binding,
          requestId,
          holderId,
          step,
          terminalAt,
        );
      const {
        rows: [row],
      } = await client.query<{ result: Date | null }>(
        'SELECT public.apply_account_deletion_worker_step($1,$2,$3,$4,$5,$6,$7) AS result',
        [
          requestId,
          holderId,
          step,
          terminalAt ? Date.parse(terminalAt) : null,
          expires,
          digest,
          mac,
        ],
      );
      await commitTransaction(client);
      return row.result;
    } catch (error) {
      await rollbackTransaction(client);
      throw error;
    } finally {
      releaseTransactionClient(client);
    }
  }

  private sqlCode(error: unknown): string | undefined {
    return typeof error === 'object' &&
      error !== null &&
      'code' in error &&
      typeof error.code === 'string'
      ? error.code
      : undefined;
  }
}
