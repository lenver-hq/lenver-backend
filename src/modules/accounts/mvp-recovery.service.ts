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
import {
  createHash,
  createHmac,
  randomUUID,
  timingSafeEqual,
} from 'node:crypto';
import type { PoolClient } from 'pg';
import { DatabaseService } from '../../common/database/database.service';
import { AuthConfig } from '../auth/auth.config';
import type {
  MvpRecoveryConfirmation,
  MvpRecoveryInput,
  MvpRecoveryPreviewInput,
} from './mvp-recovery.dto';
import {
  MvpWriteIntentService,
  type MvpIntentReservation,
} from './mvp-write-intent.service';
import { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';

type DateStatus =
  'eligible' | 'time_required' | 'outside_coverage' | 'after_check';
interface RecoveryCandidate {
  id: string;
  amountMinor: string;
  description: string | null;
  occurredAt: string | null;
  occurrenceDay: string | null;
  occurrenceZone: string | null;
  alreadyLinked: boolean;
}

export interface RecoveryPreview {
  checkId: string;
  accountId: string;
  revision: string;
  referenceZone: string;
  dateStatus: DateStatus;
  balanceMinor: string;
  remainingDifferenceMinor: string;
  projectedBalanceMinor: string | null;
  projectedRemainingDifferenceMinor: string | null;
  ambiguousCheckIds: string[];
  candidates: RecoveryCandidate[];
  selectedMovement: RecoveryCandidate | null;
  existingRecovery: RecoveryReceipt | null;
  previewToken: string | null;
}

export interface RecoveryReceipt {
  id: string;
  accountId: string;
  checkId: string;
  authorId: string;
  action: 'link' | 'create';
  transactionId: string;
  revision: string;
  createdAt: string;
}

const previewSql = `
  SELECT c.id AS "checkId", m.account_id AS "accountId", m.revision::pg_catalog.text,
    m.reference_zone AS "referenceZone",
    eligibility.status AS "dateStatus",
    balances.current::pg_catalog.text AS "balanceMinor",
    balances.remaining::pg_catalog.text AS "remainingDifferenceMinor",
    CASE WHEN eligibility.status = 'eligible' AND existing.receipt IS NULL AND balances.remaining <> 0
      THEN (balances.current - $4::pg_catalog.int4)::pg_catalog.text END AS "projectedBalanceMinor",
    CASE WHEN eligibility.status = 'eligible' AND existing.receipt IS NULL AND balances.remaining <> 0
      THEN (balances.remaining - $4::pg_catalog.int4)::pg_catalog.text END AS "projectedRemainingDifferenceMinor",
    cuts.ids AS "ambiguousCheckIds",
    candidates.items AS candidates,
    selected.movement AS "selectedMovement",
    existing.receipt AS "existingRecovery"
  FROM public.mvp_accounts m
  JOIN public.mvp_balance_checks c ON c.user_id = m.user_id AND c.account_id = m.account_id AND c.id = $3
  CROSS JOIN LATERAL (
    SELECT public.mvp_civil_day_start($5::pg_catalog.date, m.reference_zone) AS start,
      public.mvp_civil_day_start($5::pg_catalog.date + 1, m.reference_zone) AS next
  ) day
  CROSS JOIN LATERAL (
    SELECT COALESCE($6::pg_catalog.timestamptz, day.start) AS first,
      COALESCE($6::pg_catalog.timestamptz, LEAST(day.next - interval '1 microsecond', statement_timestamp())) AS last
  ) occurrence
  CROSS JOIN LATERAL (
    SELECT ARRAY(SELECT other.id FROM public.mvp_balance_checks other
      WHERE other.user_id = m.user_id AND other.account_id = m.account_id
        AND other.reference_at >= occurrence.first AND other.reference_at < occurrence.last
      ORDER BY other.reference_at, other.id) AS ids
  ) cuts
  CROSS JOIN LATERAL (
    SELECT CASE
      WHEN day.start >= day.next OR occurrence.first > occurrence.last
        OR occurrence.last < m.coverage_start OR occurrence.last > statement_timestamp()
        OR ($6::pg_catalog.timestamptz IS NOT NULL AND ($6 AT TIME ZONE m.reference_zone)::pg_catalog.date <> $5::pg_catalog.date)
        THEN 'outside_coverage'
      WHEN occurrence.first < m.coverage_start OR cardinality(cuts.ids) > 0
        OR public.mvp_cut_needs_occurrence_time(m.user_id, m.account_id, c.reference_at)
        THEN 'time_required'
      WHEN occurrence.last > c.reference_at THEN 'after_check'
      ELSE 'eligible'
    END AS status
  ) eligibility
  CROSS JOIN LATERAL (
    SELECT public.mvp_balance_at(m.user_id, m.account_id, m.base_minor, m.coverage_start, statement_timestamp()) AS current,
      public.mvp_balance_at(m.user_id, m.account_id, m.base_minor, m.coverage_start, c.reference_at) - c.observed_minor AS remaining
  ) balances
  CROSS JOIN LATERAL (
    SELECT COALESCE(jsonb_agg(to_jsonb(match) - 'description_match' - 'sort_at'
      ORDER BY description_match DESC, sort_at DESC, id DESC), '[]'::pg_catalog.jsonb) AS items
    FROM (
      SELECT t.id, t.amount_minor::pg_catalog.text AS "amountMinor", t.description,
        CASE WHEN t.occurrence_day IS NULL
          THEN to_char(t.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') END AS "occurredAt",
        t.occurrence_day::pg_catalog.text AS "occurrenceDay", t.occurrence_zone AS "occurrenceZone",
        t.occurred_at AS sort_at,
        COALESCE(lower(regexp_replace(t.description, '\\s+', ' ', 'g')) =
          lower(regexp_replace($7::pg_catalog.text, '\\s+', ' ', 'g')), false) AS description_match,
        EXISTS (SELECT 1 FROM public.mvp_expense_recoveries r
          WHERE r.check_id = c.id AND r.transaction_id = t.id) AS "alreadyLinked"
      FROM public.mvp_effective_movements t
      WHERE t.user_id = m.user_id AND t.account_id = m.account_id AND t.type = 'expense'
        AND NOT t.invalidated AND t.amount_minor = $4 AND t.occurred_at < day.next
        AND COALESCE(t.latest_occurrence_at, t.occurred_at) >= day.start
        AND t.occurred_at >= m.coverage_start AND COALESCE(t.latest_occurrence_at, t.occurred_at) <= c.reference_at
        AND (balances.remaining <> 0 OR public.mvp_recovery_can_link_at_cut(c.id, t.id))
      ORDER BY description_match DESC, sort_at DESC, t.id DESC
      LIMIT 50
    ) match
  ) candidates
  LEFT JOIN LATERAL (
    SELECT k.response AS receipt FROM public.mvp_expense_recoveries r
    JOIN public.idempotency_keys k ON k.user_id = r.user_id AND k.idempotency_key = r.mvp_write_key
    WHERE r.user_id = m.user_id AND r.account_id = m.account_id
      AND r.external_source = $8 AND r.external_reference = $9
  ) existing ON true
  LEFT JOIN LATERAL (
    SELECT jsonb_build_object(
      'id', t.id,
      'amountMinor', t.amount_minor::pg_catalog.text,
      'description', t.description,
      'occurredAt', CASE WHEN t.occurrence_day IS NULL
        THEN to_char(t.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') END,
      'occurrenceDay', t.occurrence_day::pg_catalog.text,
      'occurrenceZone', t.occurrence_zone,
      'alreadyLinked', EXISTS (SELECT 1 FROM public.mvp_expense_recoveries r
        WHERE r.check_id = c.id AND r.transaction_id = t.id)
    ) AS movement
    FROM public.mvp_effective_movements t
    WHERE t.user_id = $1 AND t.account_id = $2 AND t.id = $10
      AND ((existing.receipt->>'checkId' = c.id::pg_catalog.text
          AND existing.receipt->>'transactionId' = t.id::pg_catalog.text)
        OR (public.mvp_recovery_can_link_at_cut(c.id, t.id)
          AND NOT EXISTS (SELECT 1 FROM public.mvp_expense_recoveries r
            WHERE r.check_id = c.id AND r.transaction_id = t.id)))
  ) selected ON true
  WHERE m.user_id = $1 AND m.account_id = $2 AND NOT m.base_suspended
    AND c.reference_at >= m.coverage_start
    AND NOT EXISTS (SELECT 1 FROM public.mvp_check_replacements x WHERE x.original_id = c.id)
`;

@Injectable()
export class MvpRecoveryService {
  private readonly previewKey: Buffer;

  constructor(
    private readonly db: DatabaseService,
    config: AuthConfig,
    private readonly writeIntents: MvpWriteIntentService = new MvpWriteIntentService(
      db,
    ),
    private readonly recoveryEvidence: RecoveryWriterEvidenceService = new RecoveryWriterEvidenceService(),
  ) {
    this.previewKey = createHmac('sha256', config.jwtSecret)
      .update('mvp.recovery.preview.v1')
      .digest();
  }

  async attributions(userId: string, accountId: string, checkId: string) {
    const {
      rows: [result],
    } = await this.db.query<{ entries: unknown[] }>(
      `SELECT COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
          'id', r.id, 'transactionId', r.transaction_id, 'action', r.action, 'declaration', r.declaration,
          'evidence', r.evidence, 'authorId', r.user_id, 'createdAt', r.created_at, 'revision', r.mvp_revision::pg_catalog.text,
          'decisions', COALESCE((
            SELECT jsonb_agg(jsonb_build_object(
              'id', v.id, 'action', v.action, 'evidence', v.evidence, 'reason', v.reason, 'authorId', v.user_id,
              'revision', v.revision::pg_catalog.text, 'createdAt', v.created_at) ORDER BY v.revision)
            FROM public.mvp_attribution_versions v WHERE v.recovery_id = r.id
          ), '[]'::pg_catalog.jsonb)) ORDER BY r.mvp_revision)
        FROM public.mvp_expense_recoveries r
        WHERE (r.user_id, r.account_id, r.check_id) = (c.user_id, c.account_id, c.id)
      ), '[]'::pg_catalog.jsonb) AS entries
      FROM public.mvp_balance_checks c WHERE c.user_id = $1 AND c.account_id = $2 AND c.id = $3`,
      [userId, accountId, checkId],
    );
    if (!result) throw new NotFoundException('Balance check not found');
    return result.entries;
  }

  async preview(
    userId: string,
    dto: MvpRecoveryPreviewInput,
  ): Promise<RecoveryPreview> {
    const input = this.normalize(dto);
    const selected =
      dto.action !== undefined ||
      dto.transactionId !== undefined ||
      dto.evidence !== undefined;
    if (!selected) return this.readPreview(this.db, userId, input, null);

    const action = dto.action;
    const target = dto.transactionId?.toLowerCase() ?? null;
    const evidence = dto.evidence?.trim() ?? '';
    if (
      !action ||
      (action === 'link') !== Boolean(target) ||
      !evidence ||
      evidence.includes('\u0000')
    ) {
      throw new BadRequestException(
        'Review the selected recovery and evidence together',
      );
    }

    const preview = await this.readPreview(this.db, userId, input, target);
    const original = preview.existingRecovery;
    const returnsOriginal = original && original.checkId === input.checkId;
    if (original && (returnsOriginal || target !== original.transactionId)) {
      await this.requireCompatibleReference(this.db, original, input, target);
    }
    if (action === 'link' && !preview.selectedMovement) {
      this.conflict(
        'MOVEMENT_INELIGIBLE',
        'This movement is not eligible at the balance check cut',
      );
    }
    const canConfirm =
      returnsOriginal ||
      (action === 'link'
        ? preview.selectedMovement !== null
        : preview.dateStatus === 'eligible' &&
          preview.remainingDifferenceMinor !== '0' &&
          preview.projectedRemainingDifferenceMinor !== null &&
          original === null);
    preview.previewToken = canConfirm
      ? this.token(userId, input, action, target, evidence, preview.revision)
      : null;
    return preview;
  }

  async confirm(
    userId: string,
    key: string,
    dto: MvpRecoveryConfirmation,
    principal?: AuthPrincipal,
  ): Promise<RecoveryReceipt>;
  async confirm(
    userId: string,
    key: string,
    dto: MvpRecoveryConfirmation,
    principal: AuthPrincipal,
    receiptOnly: true,
  ): Promise<RecoveryReceipt | null>;
  async confirm(
    userId: string,
    key: string,
    dto: MvpRecoveryConfirmation,
    principal?: AuthPrincipal,
    receiptOnly = false,
  ): Promise<RecoveryReceipt | null> {
    if (!isUUID(key))
      throw new BadRequestException('Idempotency-Key must be a UUID');
    if (BigInt(dto.expectedRevision) >= 1n << 63n) {
      throw new BadRequestException('Revision is outside the supported range');
    }
    const input = this.normalize(dto);
    const action = dto.action;
    const target = dto.transactionId?.toLowerCase() ?? null;
    if ((action === 'link') !== Boolean(target)) {
      throw new BadRequestException(
        'Link requires a movement; create requires a distinct expense',
      );
    }
    const evidence = dto.evidence.trim();
    if (!evidence || evidence.includes('\u0000')) {
      throw new BadRequestException(
        'Describe the evidence supporting the recovery',
      );
    }
    const confirmation =
      dto.confirmed === true && dto.previewToken
        ? { confirmed: dto.confirmed, previewToken: dto.previewToken }
        : null;
    const isLegacyReplay =
      dto.confirmed === undefined && dto.previewToken === undefined;
    if (!confirmation && !isLegacyReplay) {
      throw new BadRequestException('Confirm the reviewed recovery explicitly');
    }
    if (confirmation && !/^[0-9a-f]{64}$/.test(confirmation.previewToken)) {
      this.conflict(
        'RECOVERY_PREVIEW_REQUIRED',
        'Review this recovery before confirming it',
      );
    }
    key = key.toLowerCase();
    const hashTerms: unknown[] = [
      'mvp.recovery.confirm',
      1,
      userId,
      input,
      action,
      target,
      evidence,
      dto.expectedRevision,
    ];
    if (confirmation) {
      hashTerms.push(confirmation.previewToken, confirmation.confirmed);
    }
    const hash = createHash('sha256')
      .update(JSON.stringify(hashTerms))
      .digest('hex');
    const operationRef = `mvp.recovery.confirm:${key}`;
    const intentTerms = {
      ...input,
      action,
      ...(target ? { transactionId: target } : {}),
      evidence,
      expectedRevision: dto.expectedRevision,
      ...(confirmation ?? {}),
    };
    if (receiptOnly) {
      return lookupMvpReceipt<RecoveryReceipt>(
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
        response: RecoveryReceipt;
      }>(
        'SELECT request_hash, response FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $2',
        [userId, key],
      );
      if (receipt) {
        if (receipt.request_hash !== hash)
          this.conflict(
            'IDEMPOTENCY_CONFLICT',
            'Idempotency key already used for another request',
          );
      }
      const evidenceCovered = await this.recoveryEvidence.reserve(
        operationRef,
        userId,
        receipt?.request_hash ?? hash,
        Boolean(receipt),
        client,
      );
      const commitAndConfirm = async (response: RecoveryReceipt) => {
        await commitFinancialWrite(client, principal);
        committed = true;
        if (!evidenceCovered) return response;
        const previousRevision =
          BigInt(response.revision) === BigInt(dto.expectedRevision) + 1n
            ? dto.expectedRevision
            : response.revision;
        await this.recoveryEvidence.confirm(
          operationRef,
          userId,
          receipt?.request_hash ?? hash,
          {
            id: response.id,
            accountId: response.accountId,
            checkId: response.checkId,
            transactionId: response.transactionId,
            action: response.action,
            previousRevision,
            revision: response.revision,
          },
          response,
          { previousRevision, revision: response.revision },
        );
        return response;
      };
      if (receipt) return await commitAndConfirm(receipt.response);

      const completed = await this.writeIntents.claim<RecoveryReceipt>(
        client,
        principal,
        key,
        {
          operation: 'mvp.recovery.confirm',
          targetId: input.checkId,
          requestHash: hash,
          terms: intentTerms,
        },
      );
      if (completed) {
        return await commitAndConfirm(completed);
      }
      if (!confirmation) {
        this.conflict(
          'RECOVERY_PREVIEW_REQUIRED',
          'Review this recovery before confirming it',
        );
      }
      const expectedToken = this.token(
        userId,
        input,
        action,
        target,
        evidence,
        dto.expectedRevision,
      );
      if (
        !timingSafeEqual(
          Buffer.from(expectedToken, 'hex'),
          Buffer.from(confirmation.previewToken, 'hex'),
        )
      ) {
        this.conflict(
          'RECOVERY_PREVIEW_REQUIRED',
          'Review this recovery before confirming it',
        );
      }

      const {
        rows: [active],
      } = await client.query<{ revision: string }>(
        'SELECT revision::pg_catalog.text FROM public.mvp_accounts WHERE user_id = $1 AND account_id = $2 ',
        [userId, input.accountId],
      );
      if (!active)
        throw new NotFoundException(
          'Recovery account or balance check not found',
        );
      const preview = await this.readPreview(client, userId, input, target);
      if (preview.revision !== dto.expectedRevision) {
        this.conflict(
          'STALE_REVISION',
          'Account changed; review the recovery again',
        );
      }
      const existing = preview.existingRecovery;
      const independentLink =
        existing &&
        target === existing.transactionId &&
        existing.checkId !== input.checkId;
      if (existing && !independentLink) {
        await this.requireCompatibleReference(client, existing, input, target);
        await this.saveReceipt(
          client,
          principal,
          operationRef,
          userId,
          hash,
          existing,
        );
        return await commitAndConfirm(existing);
      }
      const id = randomUUID();
      if (target) {
        const {
          rows: [movement],
        } = await client.query<{ eligible: boolean }>(
          `SELECT public.mvp_recovery_can_link_at_cut($4, id) AS eligible
           FROM public.transactions WHERE user_id = $1 AND account_id = $2 AND id = $3`,
          [userId, input.accountId, target, input.checkId],
        );
        if (!movement) throw new NotFoundException('Movement not found');
        if (!movement.eligible)
          this.conflict(
            'MOVEMENT_INELIGIBLE',
            'This movement is not eligible at the balance check cut',
          );
      } else {
        if (
          preview.remainingDifferenceMinor == null ||
          preview.remainingDifferenceMinor === '0'
        ) {
          this.conflict(
            'RECOVERY_DIVERGENCE_REQUIRED',
            'A distinct expense requires an open difference at the cut',
          );
        }
        if (preview.dateStatus === 'time_required') {
          this.conflict(
            'OCCURRENCE_TIME_REQUIRED',
            'Provide the occurrence time or defer the recovery',
          );
        }
        if (preview.dateStatus !== 'eligible') {
          throw new BadRequestException(
            'Expense is outside the recovery coverage or cut',
          );
        }
        const occurrence = input.occurredAt
          ? { occurred_at: input.occurredAt }
          : (
              await client.query<{ occurred_at: string }>(
                `SELECT to_char(public.mvp_civil_day_start($1::pg_catalog.date, $2)
                    AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS occurred_at`,
                [input.day, preview.referenceZone],
              )
            ).rows[0];
        const movement = {
          id,
          user_id: userId,
          account_id: input.accountId,
          category_id: null,
          type: 'expense',
          amount_minor: input.amountMinor,
          currency: 'BRL',
          description: input.description,
          occurred_at: occurrence.occurred_at,
          occurrence_day: input.occurredAt ? null : input.day,
          occurrence_zone: input.occurredAt ? null : preview.referenceZone,
          latest_occurrence_at: null,
          mvp_write_key: key,
          mvp_revision: (BigInt(active.revision) + 1n).toString(),
          mvp_recovery_id: id,
        };
        const attestation =
          await this.recoveryEvidence.authorizeFinancialMutation(
            client,
            operationRef,
            userId,
            hash,
            movement,
            principal?.familyId,
            principal?.authMethod,
          );
        await client.query(
          `SELECT public.insert_authorized_transaction(
            $1,$2,$3,$4::pg_catalog.jsonb,$5,$6,$7,$8,$9)`,
          [
            operationRef,
            userId,
            hash,
            JSON.stringify(movement),
            principal?.familyId ?? null,
            principal?.authMethod ?? null,
            attestation.termsDigest,
            attestation.expires,
            attestation.mac,
          ],
        );
      }

      const {
        rows: [created],
      } = await this.recoveryEvidence.applyFinanceCommand<RecoveryReceipt>(
        client,
        principal,
        operationRef,
        userId,
        hash,
        'recovery',
        [
          id,
          input.accountId,
          input.checkId,
          target ?? id,
          action,
          input,
          evidence,
          independentLink ? null : input.externalSource,
          independentLink ? null : input.externalReference,
          active.revision,
        ],
      );
      await this.saveReceipt(
        client,
        principal,
        operationRef,
        userId,
        hash,
        created,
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
          'Recovery confirmation is temporarily unavailable; retry the same request',
        );
      }
      if (constraint === 'mvp_expense_recoveries_check_id_transaction_id_key') {
        this.conflict(
          'MOVEMENT_ALREADY_LINKED',
          'This movement is already linked to this balance check',
        );
      }
      if (constraint === 'mvp_recovery_movement_ineligible') {
        this.conflict(
          'MOVEMENT_INELIGIBLE',
          'This movement does not contribute at the balance check cut',
        );
      }
      if (constraint === 'mvp_cut_requires_time') {
        this.conflict(
          'OCCURRENCE_TIME_REQUIRED',
          'Provide the occurrence time or defer the recovery',
        );
      }
      if (constraint === 'mvp_recovery_divergence_required') {
        this.conflict(
          'RECOVERY_DIVERGENCE_REQUIRED',
          'A distinct expense requires an open difference at the cut',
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
    dto: MvpRecoveryConfirmation,
    principal: AuthPrincipal,
  ): Promise<MvpIntentReservation> {
    if (!isUUID(key))
      throw new BadRequestException('Idempotency-Key must be a UUID');
    if (BigInt(dto.expectedRevision) >= 1n << 63n)
      throw new BadRequestException('Revision is outside the supported range');
    const input = this.normalize(dto);
    const action = dto.action;
    const target = dto.transactionId?.toLowerCase() ?? null;
    if ((action === 'link') !== Boolean(target))
      throw new BadRequestException(
        'Link requires a movement; create requires a distinct expense',
      );
    const evidence = dto.evidence.trim();
    if (!evidence || evidence.includes('\u0000'))
      throw new BadRequestException(
        'Describe the evidence supporting the recovery',
      );
    const confirmation =
      dto.confirmed === true && dto.previewToken
        ? { confirmed: dto.confirmed, previewToken: dto.previewToken }
        : null;
    if (
      dto.confirmed !== true ||
      !confirmation ||
      !/^[0-9a-f]{64}$/.test(confirmation.previewToken)
    )
      throw new BadRequestException('Confirm the reviewed recovery explicitly');
    const intentTerms = {
      ...input,
      action,
      ...(target ? { transactionId: target } : {}),
      evidence,
      expectedRevision: dto.expectedRevision,
      ...confirmation,
    };
    const hashTerms: unknown[] = [
      'mvp.recovery.confirm',
      1,
      userId,
      input,
      action,
      target,
      evidence,
      dto.expectedRevision,
      confirmation.previewToken,
      confirmation.confirmed,
    ];
    const requestHash = createHash('sha256')
      .update(JSON.stringify(hashTerms))
      .digest('hex');
    key = key.toLowerCase();
    const operationRef = `mvp.recovery.confirm:${key}`;
    return this.writeIntents.reserve(
      principal,
      key.toLowerCase(),
      {
        operation: 'mvp.recovery.confirm',
        targetId: input.checkId,
        requestHash,
        terms: intentTerms,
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

  private async readPreview(
    db: Pick<DatabaseService, 'query'>,
    userId: string,
    input: ReturnType<MvpRecoveryService['normalize']>,
    target: string | null,
  ): Promise<RecoveryPreview> {
    const {
      rows: [preview],
    } = await db.query<RecoveryPreview>(previewSql, [
      userId,
      input.accountId,
      input.checkId,
      input.amountMinor,
      input.day,
      input.occurredAt,
      input.description,
      input.externalSource,
      input.externalReference,
      target,
    ]);
    if (!preview)
      throw new NotFoundException(
        'Recovery account or balance check not found',
      );
    preview.selectedMovement ??= null;
    preview.previewToken = null;
    return preview;
  }

  private token(
    userId: string,
    input: ReturnType<MvpRecoveryService['normalize']>,
    action: 'link' | 'create',
    target: string | null,
    evidence: string,
    revision: string,
  ) {
    return createHmac('sha256', this.previewKey)
      .update(
        JSON.stringify([
          'mvp.recovery.confirm',
          1,
          userId,
          input,
          action,
          target,
          evidence,
          revision,
        ]),
      )
      .digest('hex');
  }

  private async requireCompatibleReference(
    client: Pick<DatabaseService, 'query'>,
    existing: RecoveryReceipt,
    input: ReturnType<MvpRecoveryService['normalize']>,
    target: string | null,
  ) {
    if (
      existing.checkId !== input.checkId ||
      (target
        ? existing.transactionId !== target
        : existing.action !== 'create')
    ) {
      this.conflict(
        'EXTERNAL_REFERENCE_CONFLICT',
        'This external reference already identifies another recovery',
      );
    }
    if (target) return;
    const {
      rows: [row],
    } = await client.query<{ compatible: boolean }>(
      `SELECT declaration->>'amountMinor' = $2 AND declaration->>'day' = $3
         AND declaration->>'occurredAt' IS NOT DISTINCT FROM $4 AS compatible
       FROM public.mvp_expense_recoveries WHERE id = $1`,
      [existing.id, input.amountMinor, input.day, input.occurredAt],
    );
    if (!row?.compatible) {
      this.conflict(
        'EXTERNAL_REFERENCE_CONFLICT',
        'This external reference already identifies another recovery',
      );
    }
  }

  private async saveReceipt(
    client: PoolClient,
    principal: AuthPrincipal | undefined,
    operationRef: string,
    owner: string,
    hash: string,
    receipt: RecoveryReceipt,
  ) {
    await this.recoveryEvidence.applyFinanceCommand(
      client,
      principal,
      operationRef,
      owner,
      hash,
      'receipt',
      [randomUUID(), receipt],
    );
  }

  private normalize(input: MvpRecoveryInput) {
    const externalReference = input.externalReference?.trim() || null;
    const hasControlCharacter = [...(externalReference ?? '')].some(
      (character) =>
        character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127,
    );
    if (
      Boolean(input.externalSource) !== Boolean(externalReference) ||
      hasControlCharacter ||
      input.description?.includes('\u0000')
    ) {
      throw new BadRequestException(
        'Provide a valid source and genuine external reference together',
      );
    }
    const [seconds, fraction = ''] =
      input.occurredAt?.slice(0, -1).split('.') ?? [];
    return {
      accountId: input.accountId.toLowerCase(),
      checkId: input.checkId.toLowerCase(),
      amountMinor: input.amountMinor,
      day: input.day,
      occurredAt: seconds ? `${seconds}.${fraction.padEnd(6, '0')}Z` : null,
      description: input.description?.trim() || null,
      externalSource: input.externalSource ?? null,
      externalReference,
    };
  }

  private conflict(code: string, message: string): never {
    throw new ConflictException({ statusCode: 409, code, message });
  }
}
