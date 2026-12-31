import {
  beginAuthorizedTransaction,
  releaseTransactionClient,
  rollbackTransaction,
} from '../../common/database/recovery-epoch-context';
import { lookupMvpReceipt } from './mvp-receipt-lookup';
import {
  authorizeFinancialWrite,
  commitFinancialWrite,
} from '../auth/session-authority';
import type { AuthPrincipal } from '../auth/auth.types';
import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { isUUID } from 'class-validator';
import { createHash, randomUUID } from 'node:crypto';
import { DatabaseService } from '../../common/database/database.service';
import { summarySql } from './mvp-account.service';
import type { MvpAccountSummary } from './mvp-account.service';
import type {
  MvpCheckConfirmation,
  MvpCheckInput,
  MvpCheckQuery,
} from './mvp-check.dto';
import {
  MvpWriteIntentService,
  type MvpIntentReservation,
} from './mvp-write-intent.service';
import { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';

export interface MvpCheckReceipt extends MvpCheckInput {
  id: string;
  authorId: string;
  revision: string;
  createdAt: string;
  baseConfirmedAt: string;
  originalCalculatedMinor: string;
  originalDifferenceMinor: string;
}

export interface MvpCheckEntry extends MvpCheckReceipt {
  calculatedAtReferenceMinor: string | null;
  remainingDifferenceMinor: string | null;
  status: 'open' | 'coincident' | 'unavailable';
  resolutionStatus:
    | 'open'
    | 'coincident'
    | 'partially_explained'
    | 'resolved'
    | 'unavailable'
    | 'reopened'
    | 'after_numerical_match';
  supersededBy: string | null;
  replacesCheckId: string | null;
  replacementReason: string | null;
  replacesReason: string | null;
  supersededReason: string | null;
  hasAttributions: boolean;
}

export const receiptFields = `
  id, account_id AS "accountId", user_id AS "authorId",
  observed_minor::pg_catalog.text AS "observedMinor", mvp_revision::pg_catalog.text AS revision,
  to_char(reference_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "referenceAt",
  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "createdAt",
  to_char(base_confirmed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "baseConfirmedAt",
  original_calculated_minor::pg_catalog.text AS "originalCalculatedMinor",
  original_difference_minor::pg_catalog.text AS "originalDifferenceMinor"
`;

const checksSql = `
  WITH summary AS (${summarySql()}), anchor AS (
    SELECT reference_at, created_at, id FROM public.mvp_balance_checks
    WHERE user_id = $1 AND account_id = $2 AND id = $3
  )
  SELECT to_jsonb(s) AS summary, EXISTS (SELECT 1 FROM anchor) AS "hasAnchor",
    COALESCE(page.entries, '[]'::pg_catalog.jsonb) AS entries
  FROM summary s
  LEFT JOIN LATERAL (
    SELECT jsonb_agg(to_jsonb(entry) ORDER BY entry."referenceAt" DESC, entry."createdAt" DESC, entry.id ASC) AS entries
    FROM (
      SELECT ${receiptFields}, cut.balance::pg_catalog.text AS "calculatedAtReferenceMinor",
        (cut.balance - c.observed_minor)::pg_catalog.text AS "remainingDifferenceMinor",
        CASE WHEN cut.balance IS NULL THEN 'unavailable'
          WHEN cut.balance = c.observed_minor THEN 'coincident' ELSE 'open' END AS status,
        COALESCE(public.mvp_recovery_episode_status(c.id, s.revision::pg_catalog.int8,
          classification.status), classification.status) AS "resolutionStatus",
        successor.replacement_id AS "supersededBy",
        predecessor.original_id AS "replacesCheckId",
        COALESCE(successor.outgoing_reason, predecessor.incoming_reason) AS "replacementReason",
        predecessor.incoming_reason AS "replacesReason", successor.outgoing_reason AS "supersededReason",
        EXISTS (SELECT 1 FROM public.mvp_expense_recoveries r WHERE r.check_id = c.id) AS "hasAttributions"
      FROM public.mvp_balance_checks c
      LEFT JOIN LATERAL (
        SELECT x.original_id, x.reason AS incoming_reason
        FROM public.mvp_check_replacements x WHERE x.replacement_id = c.id
      ) predecessor ON true
      LEFT JOIN LATERAL (
        SELECT x.replacement_id, x.reason AS outgoing_reason
        FROM public.mvp_check_replacements x WHERE x.original_id = c.id
      ) successor ON true
      CROSS JOIN LATERAL (
        SELECT CASE WHEN s.status = 'available' THEN
          public.mvp_balance_at(c.user_id, c.account_id, (s.base->>'baseMinor')::pg_catalog.int8,
            (s.base->>'coverageStart')::pg_catalog.timestamptz, c.reference_at) END AS balance
      ) cut
      CROSS JOIN LATERAL (
        SELECT CASE WHEN cut.balance IS NULL THEN 'unavailable' ELSE
          public.mvp_recovery_status(c.original_difference_minor, cut.balance - c.observed_minor,
            public.mvp_recovery_delta(c.id, c.mvp_revision)) END AS status
      ) classification
      WHERE c.user_id = $1 AND c.account_id = $2 AND s.revision IS NOT NULL
        AND ($4::pg_catalog.text IS NULL OR s.revision = $4)
        AND (NOT $5::pg_catalog.bool OR (cut.balance <> c.observed_minor AND NOT EXISTS
          (SELECT 1 FROM public.mvp_check_replacements x WHERE x.original_id = c.id)))
        AND ($6::pg_catalog.uuid IS NULL OR c.id = $6)
        AND ($3::pg_catalog.uuid IS NULL OR EXISTS (
          SELECT 1 FROM anchor p
          WHERE (c.reference_at, c.created_at) < (p.reference_at, p.created_at)
            OR ((c.reference_at, c.created_at) = (p.reference_at, p.created_at) AND c.id > p.id)
        ))
      ORDER BY c.reference_at DESC, c.created_at DESC, c.id ASC
      LIMIT 51
    ) entry
  ) page ON true
`;

@Injectable()
export class MvpCheckService {
  constructor(
    private readonly db: DatabaseService,
    private readonly writeIntents: MvpWriteIntentService = new MvpWriteIntentService(
      db,
    ),
    private readonly recoveryEvidence: RecoveryWriterEvidenceService = new RecoveryWriterEvidenceService(),
  ) {}

  async preview(userId: string, dto: MvpCheckInput) {
    const input = this.normalize(dto);
    const {
      rows: [check],
    } = await this.db.query<{
      revision: string | null;
      covered: boolean;
      ambiguous: boolean;
      suspended: boolean;
      calculatedMinor: string;
      differenceMinor: string;
    }>(
      `SELECT m.revision::pg_catalog.text, m.base_suspended AS suspended,
        $3::pg_catalog.timestamptz BETWEEN m.coverage_start AND statement_timestamp() AS covered,
        public.mvp_cut_needs_occurrence_time(a.user_id, a.id, $3) AS ambiguous,
        cut.balance::pg_catalog.text AS "calculatedMinor",
        (cut.balance - $4::pg_catalog.int8)::pg_catalog.text AS "differenceMinor"
       FROM public.accounts a
       LEFT JOIN public.mvp_accounts m ON m.user_id = a.user_id AND m.account_id = a.id
       CROSS JOIN LATERAL (
         SELECT public.mvp_balance_at(m.user_id, m.account_id, m.base_minor, m.coverage_start, $3) AS balance
       ) cut
       WHERE a.user_id = $1 AND a.id = $2 AND a.currency = 'BRL'`,
      [userId, input.accountId, input.referenceAt, input.observedMinor],
    );
    const revision = this.requireBase(check?.revision);
    if (check.suspended) this.suspended();
    if (!check.covered) {
      throw new BadRequestException(
        'Reference time is outside account coverage',
      );
    }
    if (check.ambiguous) this.ambiguousCut();
    return {
      ...input,
      revision,
      calculatedMinor: check.calculatedMinor,
      differenceMinor: check.differenceMinor,
    };
  }

  async list(userId: string, accountId: string, query: MvpCheckQuery) {
    if (
      (Boolean(query.after) !== Boolean(query.revision) && !query.checkId) ||
      (query.checkId && (query.after || query.view === 'pending'))
    ) {
      throw new BadRequestException(
        'A check page requires both after and revision',
      );
    }
    const {
      rows: [page],
    } = await this.db.query<{
      summary: MvpAccountSummary;
      hasAnchor: boolean;
      entries: MvpCheckEntry[];
    }>(checksSql, [
      userId,
      accountId,
      query.after ?? null,
      query.revision ?? null,
      query.view === 'pending',
      query.checkId ?? null,
    ]);
    const revision = this.requireBase(
      page.summary.account ? page.summary.revision : undefined,
    );
    if (query.revision !== undefined && query.revision !== revision)
      this.stale();
    if (query.after && !page.hasAnchor)
      throw new BadRequestException('Invalid check page anchor');

    const entries = page.entries.slice(0, 50);
    return {
      summary: page.summary,
      entries,
      nextAfter:
        page.entries.length > entries.length ? entries.at(-1)?.id : null,
    };
  }

  async byId(
    userId: string,
    accountId: string,
    checkId: string,
    revision?: string,
  ) {
    const page = await this.list(userId, accountId, { checkId, revision });
    const entry = page.entries[0];
    if (!entry) throw new NotFoundException('Balance check not found');
    return { summary: page.summary, entry };
  }

  async confirm(
    userId: string,
    key: string,
    dto: MvpCheckConfirmation,
    principal?: AuthPrincipal,
  ): Promise<MvpCheckReceipt>;
  async confirm(
    userId: string,
    key: string,
    dto: MvpCheckConfirmation,
    principal: AuthPrincipal,
    receiptOnly: true,
  ): Promise<MvpCheckReceipt | null>;
  async confirm(
    userId: string,
    key: string,
    dto: MvpCheckConfirmation,
    principal?: AuthPrincipal,
    receiptOnly = false,
  ): Promise<MvpCheckReceipt | null> {
    if (!isUUID(key))
      throw new BadRequestException('Idempotency-Key must be a UUID');
    if (BigInt(dto.expectedRevision) >= 1n << 63n) {
      throw new BadRequestException('Revision is outside the supported range');
    }
    key = key.toLowerCase();
    const input = this.normalize(dto);
    const hash = this.requestHash(userId, input, dto.expectedRevision);
    const terms = { ...input, expectedRevision: dto.expectedRevision };
    const operationRef = `mvp.check.confirm:${key}`;
    if (receiptOnly) {
      return lookupMvpReceipt<MvpCheckReceipt>(
        this.db,
        principal,
        userId,
        key,
        [hash],
      );
    }
    const client = await this.db.getClient();
    let committed = false;
    try {
      await beginAuthorizedTransaction(client);
      await client.query("SET LOCAL lock_timeout = '3s'");
      await authorizeFinancialWrite(client, userId, principal);
      await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [
        `${userId}:${key}`,
      ]);
      const {
        rows: [receipt],
      } = await client.query<{
        request_hash: string;
        response: MvpCheckReceipt;
      }>(
        'SELECT request_hash, response FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $2',
        [userId, key],
      );
      if (receipt) {
        if (receipt.request_hash !== hash) {
          throw new ConflictException({
            statusCode: 409,
            code: 'IDEMPOTENCY_CONFLICT',
            message: 'Idempotency key already used for another request',
          });
        }
      }
      const requestHash = receipt?.request_hash ?? hash;
      const evidenceCovered = await this.recoveryEvidence.reserve(
        operationRef,
        userId,
        requestHash,
        Boolean(receipt),
      );
      const commitAndConfirm = async (response: MvpCheckReceipt) => {
        await commitFinancialWrite(client, principal);
        committed = true;
        if (!evidenceCovered) return response;
        const previousRevision = (BigInt(response.revision) - 1n).toString();
        await this.recoveryEvidence.confirm(
          operationRef,
          userId,
          requestHash,
          {
            id: response.id,
            accountId: response.accountId,
            observedMinor: response.observedMinor,
            referenceAt: response.referenceAt,
            baseConfirmedAt: response.baseConfirmedAt,
            originalCalculatedMinor: response.originalCalculatedMinor,
            originalDifferenceMinor: response.originalDifferenceMinor,
            createdAt: response.createdAt,
            previousRevision,
            revision: response.revision,
          },
          response,
          { previousRevision, revision: response.revision },
        );
        return response;
      };
      if (receipt) return await commitAndConfirm(receipt.response);

      const completed = await this.writeIntents.claim<MvpCheckReceipt>(
        client,
        principal,
        key,
        {
          operation: 'mvp.check.confirm',
          targetId: input.accountId,
          requestHash: hash,
          terms,
        },
      );
      if (completed) {
        return await commitAndConfirm(completed);
      }

      const {
        rows: [active],
      } = await client.query<{ revision: string }>(
        'SELECT revision::pg_catalog.text FROM public.mvp_accounts WHERE user_id = $1 AND account_id = $2 ',
        [userId, input.accountId],
      );
      if (!active) {
        const owned = await client.query(
          "SELECT 1 FROM public.accounts WHERE user_id = $1 AND id = $2 AND currency = 'BRL'",
          [userId, input.accountId],
        );
        this.requireBase(owned.rowCount ? null : undefined);
      }
      if (active.revision !== dto.expectedRevision) this.stale();
      const {
        rows: [created],
      } = await this.recoveryEvidence.applyFinanceCommand<MvpCheckReceipt>(
        client,
        principal,
        operationRef,
        userId,
        hash,
        'check',
        [
          randomUUID(),
          input.accountId,
          input.observedMinor,
          input.referenceAt,
          active.revision,
        ],
      );
      await this.recoveryEvidence.applyFinanceCommand(
        client,
        principal,
        operationRef,
        userId,
        hash,
        'receipt',
        [randomUUID(), created],
      );
      return await commitAndConfirm(created);
    } catch (error) {
      if (!committed) await rollbackTransaction(client);
      const { code, constraint } = error as {
        code?: string;
        constraint?: string;
      };
      if (code === '55P03') {
        throw new ServiceUnavailableException(
          'Check confirmation is temporarily unavailable; retry the same request',
        );
      }
      if (constraint === 'mvp_base_suspended') this.suspended();
      if (constraint === 'mvp_cut_requires_time') this.ambiguousCut();
      if (constraint === 'mvp_check_coverage') {
        throw new BadRequestException(
          'Reference time is outside account coverage',
        );
      }
      throw error;
    } finally {
      releaseTransactionClient(client);
    }
  }

  async reserve(
    userId: string,
    key: string,
    dto: MvpCheckConfirmation,
    principal: AuthPrincipal,
  ): Promise<MvpIntentReservation> {
    if (!isUUID(key))
      throw new BadRequestException('Idempotency-Key must be a UUID');
    if (BigInt(dto.expectedRevision) >= 1n << 63n)
      throw new BadRequestException('Revision is outside the supported range');
    const input = this.normalize(dto);
    const terms = { ...input, expectedRevision: dto.expectedRevision };
    key = key.toLowerCase();
    const requestHash = this.requestHash(userId, input, dto.expectedRevision);
    const operationRef = `mvp.check.confirm:${key}`;
    return this.writeIntents.reserve(
      principal,
      key,
      {
        operation: 'mvp.check.confirm',
        targetId: input.accountId,
        requestHash,
        terms,
      },
      (client, existingReceipt) =>
        this.recoveryEvidence.reserve(
          operationRef,
          userId,
          requestHash,
          existingReceipt,
          client,
        ),
    );
  }

  private requestHash(
    userId: string,
    input: MvpCheckInput,
    expectedRevision: string,
  ) {
    return createHash('sha256')
      .update(
        JSON.stringify([
          'mvp.check.confirm',
          1,
          userId,
          input,
          expectedRevision,
        ]),
      )
      .digest('hex');
  }

  private normalize(dto: MvpCheckInput): MvpCheckInput {
    const value = BigInt(dto.observedMinor);
    if (value < -(1n << 63n) || value >= 1n << 63n) {
      throw new BadRequestException(
        'Observed balance is outside the supported range',
      );
    }
    const [seconds, fraction = ''] = dto.referenceAt.slice(0, -1).split('.');
    return {
      accountId: dto.accountId.toLowerCase(),
      observedMinor: dto.observedMinor,
      referenceAt: `${seconds}.${fraction.padEnd(6, '0')}Z`,
    };
  }

  private requireBase(revision: string | null | undefined): string {
    if (revision === undefined)
      throw new NotFoundException('Account not found');
    if (revision === null) {
      throw new ConflictException({
        statusCode: 409,
        code: 'BASE_REQUIRED',
        message: 'A confirmed balance base is required',
      });
    }
    return revision;
  }

  private suspended(): never {
    throw new ConflictException({
      statusCode: 409,
      code: 'BASE_SUSPENDED',
      message: 'The opening balance is under review',
    });
  }

  private ambiguousCut(): never {
    throw new ConflictException({
      statusCode: 409,
      code: 'OCCURRENCE_TIME_REQUIRED',
      message:
        'Choose another cut; a date-only movement is ambiguous at this time',
    });
  }

  private stale(): never {
    throw new ConflictException({
      statusCode: 409,
      code: 'STALE_REVISION',
      message: 'Account changed; review the current balance',
    });
  }
}
