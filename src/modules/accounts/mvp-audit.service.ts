import { beginAuthorizedTransaction } from '../../common/database/recovery-epoch-context';
import { lookupMvpReceipt } from './mvp-receipt-lookup';
import {
  authorizeFinancialWrite,
  commitFinancialWrite,
  sessionAuthority,
} from '../auth/session-authority';
import type { AuthPrincipal } from '../auth/auth.types';
import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import { isUUID } from 'class-validator';
import {
  createHash,
  createHmac,
  randomUUID,
  timingSafeEqual,
} from 'node:crypto';
import {
  DatabaseService,
  ProofIssuerDatabaseService,
} from '../../common/database/database.service';
import { AuthConfig } from '../auth/auth.config';
import type {
  MvpAuditConfirmation,
  MvpAuditInput,
  MvpContextualProofInput,
} from './mvp-audit.dto';
import {
  MvpWriteIntentService,
  type MvpIntentReservation,
} from './mvp-write-intent.service';
import { AuthService } from '../auth/auth.service';
import { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';

import {
  auditTimestamp as timestamp,
  basePreviewSql,
  baseVersionFields,
} from './mvp-base-projection';

const isBaseAction = (action: MvpAuditInput['action']) =>
  action === 'correct_base' || action === 'suspend_base';

const isAttributionAction = (action: MvpAuditInput['action']) =>
  action === 'withdraw_attribution' || action === 'restore_attribution';

const requiresExplicitConfirmation = (action: MvpAuditInput['action']) =>
  isBaseAction(action) ||
  action === 'refine_occurrence' ||
  isAttributionAction(action);

const isContextualAction = (action: MvpAuditInput['action']) =>
  !isAttributionAction(action) && action !== 'refine_occurrence';

const attributionPreviewSql = `
  SELECT a.revision::pg_catalog.text,
    ($4::pg_catalog.bool IS DISTINCT FROM COALESCE(last.action = 'withdraw_attribution', false)) AS blocked,
    (NOT $4 OR (public.mvp_recovery_can_link_at_cut(c.id, r.transaction_id)
      AND r.evidence <> $5 AND NOT EXISTS (SELECT 1 FROM public.mvp_attribution_versions e
        WHERE e.recovery_id = r.id AND e.evidence = $5))) AS covered,
    true AS changed,
    b.balance::pg_catalog.text AS "balanceMinor", b.balance::pg_catalog.text AS "projectedBalanceMinor",
    jsonb_build_array(jsonb_build_object('id', c.id, 'referenceAt', ${timestamp('c.reference_at')},
      'originalDifferenceMinor', c.original_difference_minor::pg_catalog.text,
      'beforeMinor', b.remaining::pg_catalog.text, 'afterMinor', b.remaining::pg_catalog.text)) AS checks
  FROM public.mvp_expense_recoveries r
  JOIN public.mvp_accounts a ON (a.user_id, a.account_id) = (r.user_id, r.account_id)
  JOIN public.mvp_balance_checks c ON c.id = r.check_id
  LEFT JOIN LATERAL (
    SELECT e.action FROM public.mvp_attribution_versions e
    WHERE e.recovery_id = r.id ORDER BY e.revision DESC LIMIT 1
  ) last ON true
  CROSS JOIN LATERAL (
    SELECT CASE WHEN NOT a.base_suspended THEN public.mvp_balance_at(a.user_id, a.account_id, a.base_minor, a.coverage_start, statement_timestamp()) END AS balance,
      CASE WHEN NOT a.base_suspended THEN public.mvp_balance_at(a.user_id, a.account_id, a.base_minor, a.coverage_start, c.reference_at)
        - c.observed_minor END AS remaining
  ) b
  WHERE r.user_id = $1 AND r.account_id = $2 AND r.id = $3
`;

const movementPreviewSql = `
  WITH current AS (
    SELECT t.*, a.revision, a.coverage_start, a.base_minor, a.base_suspended,
      COALESCE($4::pg_catalog.int4, t.amount_minor) AS next_amount,
      CASE WHEN $5::pg_catalog.bool THEN $6::pg_catalog.text ELSE t.description END AS next_description,
      COALESCE($7::pg_catalog.timestamptz, t.occurred_at) AS next_time,
      CASE WHEN $7 IS NULL THEN t.latest_occurrence_at END AS next_last
    FROM public.mvp_accounts a JOIN public.mvp_effective_movements t ON (t.user_id, t.account_id) = (a.user_id, a.account_id)
    WHERE a.user_id = $1 AND a.account_id = $2 AND t.id = $3
  ), impacts AS (
    SELECT t.*,
      CASE WHEN NOT t.base_suspended THEN public.mvp_balance_at(t.user_id, t.account_id, t.base_minor, t.coverage_start, statement_timestamp()) END AS balance,
      public.mvp_movement_effect(t.type, t.next_amount, t.next_time, t.next_last, t.coverage_start, statement_timestamp(), $8::pg_catalog.bool)
      - public.mvp_movement_effect(t.type, t.amount_minor, t.occurred_at, t.latest_occurrence_at,
          t.coverage_start, statement_timestamp(), t.invalidated) AS delta
    FROM current t
  )
  SELECT t.revision::pg_catalog.text, t.invalidated AS blocked, t.base_suspended AND NOT $9 AS suspended,
    CASE WHEN $9 THEN t.latest_occurrence_at IS NOT NULL AND t.next_time BETWEEN t.occurred_at AND t.latest_occurrence_at
      ELSE $8 OR $7 IS NULL OR t.next_time BETWEEN t.coverage_start AND statement_timestamp() END AS covered,
    ($8 OR ROW(t.next_amount, t.next_description, t.next_time, t.next_last)
      IS DISTINCT FROM ROW(t.amount_minor, t.description, t.occurred_at, t.latest_occurrence_at)) AS changed,
    t.balance::pg_catalog.text AS "balanceMinor", (t.balance + t.delta)::pg_catalog.text AS "projectedBalanceMinor",
    COALESCE((
      SELECT jsonb_agg(jsonb_build_object('id', c.id, 'referenceAt', ${timestamp('c.reference_at')},
        'originalDifferenceMinor', c.original_difference_minor::pg_catalog.text, 'beforeMinor', d.before::pg_catalog.text,
        'afterMinor', (d.before + d.delta)::pg_catalog.text) ORDER BY c.reference_at DESC, c.id)
      FROM public.mvp_balance_checks c
      CROSS JOIN LATERAL (
        SELECT CASE WHEN NOT t.base_suspended THEN public.mvp_balance_at(t.user_id, t.account_id, t.base_minor, t.coverage_start, c.reference_at)
          - c.observed_minor END AS before,
          public.mvp_movement_effect(t.type, t.next_amount, t.next_time, t.next_last, t.coverage_start, c.reference_at, $8)
          - public.mvp_movement_effect(t.type, t.amount_minor, t.occurred_at, t.latest_occurrence_at,
              t.coverage_start, c.reference_at, t.invalidated) AS delta
      ) d
      WHERE (c.user_id, c.account_id) = (t.user_id, t.account_id) AND d.delta <> 0
    ), '[]'::pg_catalog.jsonb) AS checks
  FROM impacts t
`;

const replacementPreviewSql = `
  SELECT a.revision::pg_catalog.text, a.base_suspended AS suspended,
    EXISTS (SELECT 1 FROM public.mvp_check_replacements x WHERE x.original_id = c.id) AS blocked,
    $4::pg_catalog.timestamptz BETWEEN a.coverage_start AND statement_timestamp() AS covered,
    ($4 <> c.reference_at OR $5::pg_catalog.int8 <> c.observed_minor) AS changed,
    public.mvp_cut_needs_occurrence_time(a.user_id, a.account_id, $4) AS ambiguous,
    b.current::pg_catalog.text AS "balanceMinor", b.current::pg_catalog.text AS "projectedBalanceMinor",
    jsonb_build_array(jsonb_build_object('id', c.id, 'referenceAt', ${timestamp('$4::pg_catalog.timestamptz')},
      'originalDifferenceMinor', c.original_difference_minor::pg_catalog.text,
      'beforeMinor', (b.previous - c.observed_minor)::pg_catalog.text, 'afterMinor', (b.proposed - $5::pg_catalog.int8)::pg_catalog.text)) AS checks
  FROM public.mvp_accounts a
  JOIN public.mvp_balance_checks c ON (c.user_id, c.account_id) = (a.user_id, a.account_id) AND c.id = $3
  CROSS JOIN LATERAL (
    SELECT public.mvp_balance_at(a.user_id, a.account_id, a.base_minor, a.coverage_start, statement_timestamp()) AS current,
      public.mvp_balance_at(a.user_id, a.account_id, a.base_minor, a.coverage_start, c.reference_at) AS previous,
      public.mvp_balance_at(a.user_id, a.account_id, a.base_minor, a.coverage_start, $4) AS proposed
  ) b
  WHERE a.user_id = $1 AND a.account_id = $2
`;

interface AuditProjection {
  revision: string;
  blocked: boolean;
  covered: boolean;
  changed: boolean;
  ambiguous?: boolean;
  suspended?: boolean;
  balanceMinor: string | null;
  projectedBalanceMinor: string | null;
  previousBaseMinor?: string;
  previousCoverageStart?: string;
  proposedBaseMinor?: string;
  proposedCoverageStart?: string;
  ambiguousMovementIds?: string[];
  coverageChanges?: {
    id: string;
    description: string | null;
    occurrenceDay: string | null;
    occurredAt: string | null;
    before: 'covered' | 'before_base';
    after: 'covered' | 'before_base' | 'ambiguous';
  }[];
  checks: {
    id: string;
    referenceAt: string;
    originalDifferenceMinor: string;
    beforeMinor: string | null;
    afterMinor: string | null;
  }[];
}

export interface AuditReceipt {
  id: string;
  accountId: string;
  authorId: string;
  action: MvpAuditInput['action'];
  reason: string;
  revision: string;
  createdAt: string;
  transactionId?: string;
  replacesCheckId?: string;
  recoveryId?: string;
}

@Injectable()
export class MvpAuditService {
  private readonly previewKey: Buffer;

  constructor(
    private readonly db: DatabaseService,
    config: AuthConfig,
    private readonly auth: AuthService,
    private readonly issuer: ProofIssuerDatabaseService,
    private readonly writeIntents: MvpWriteIntentService = new MvpWriteIntentService(
      db,
    ),
    private readonly recoveryEvidence: RecoveryWriterEvidenceService = new RecoveryWriterEvidenceService(),
  ) {
    this.previewKey = createHmac('sha256', config.jwtSecret)
      .update('mvp.audit.preview.v1')
      .digest();
  }

  async preview(userId: string, dto: MvpAuditInput) {
    const input = this.normalize(dto);
    const projection = await this.project(this.db, userId, input);
    const { revision, balanceMinor, projectedBalanceMinor, checks } =
      projection;
    return {
      accountId: input.accountId,
      targetId: input.targetId,
      revision,
      balanceMinor,
      projectedBalanceMinor,
      checks,
      ...(isBaseAction(input.action) && {
        previousBaseMinor: projection.previousBaseMinor,
        previousCoverageStart: projection.previousCoverageStart,
        proposedBaseMinor: projection.proposedBaseMinor,
        proposedCoverageStart: projection.proposedCoverageStart,
        ambiguousMovementIds: projection.ambiguousMovementIds,
        coverageChanges: projection.coverageChanges,
      }),
      previewToken: projection.ambiguousMovementIds?.length
        ? null
        : this.token(userId, input, revision),
    };
  }

  async baseVersions(userId: string, accountId: string) {
    const { rows } = await this.db.query(
      `SELECT ${baseVersionFields} FROM public.mvp_base_versions
       WHERE user_id = $1 AND account_id = $2 ORDER BY mvp_base_versions.revision DESC`,
      [userId, accountId],
    );
    if (!rows.length)
      throw new NotFoundException('Confirmed account not found');
    return rows;
  }

  async versions(userId: string, accountId: string, targetId: string) {
    const { rows } = await this.db.query(
      `WITH versions AS (
         SELECT t.id, 'original' AS action, t.user_id AS "authorId", NULL AS reason,
           t.amount_minor::pg_catalog.text AS "amountMinor", t.description, t.occurrence_day::pg_catalog.text AS "occurrenceDay",
           ${timestamp('t.occurred_at')} AS "occurredAt", ${timestamp('t.created_at')} AS "createdAt",
           t.mvp_revision
         FROM public.transactions t JOIN public.mvp_accounts a USING (user_id, account_id)
         WHERE t.user_id = $1 AND t.account_id = $2 AND t.id = $3
         UNION ALL
         SELECT v.id, v.action, v.user_id, v.reason, v.amount_minor::pg_catalog.text, v.description, v.occurrence_day::pg_catalog.text,
           ${timestamp('v.occurred_at')}, ${timestamp('v.created_at')}, v.mvp_revision
         FROM public.mvp_movement_versions v WHERE v.user_id = $1 AND v.account_id = $2 AND v.transaction_id = $3
       )
       SELECT id, action, "authorId", reason, "amountMinor", description, "occurrenceDay", "occurredAt", "createdAt",
         mvp_revision::pg_catalog.text AS revision
       FROM versions ORDER BY mvp_revision NULLS FIRST`,
      [userId, accountId, targetId],
    );
    if (rows.length === 0) throw new NotFoundException('Movement not found');
    return rows;
  }

  async issueProof(
    principal: AuthPrincipal,
    key: string,
    dto: MvpContextualProofInput,
  ) {
    if (dto.confirmed !== true)
      throw new BadRequestException('Confirm the reviewed change explicitly');
    const terms = this.contextualTerms(principal, key, dto);
    this.assertPreview(principal.userId, terms.input, dto);
    key = key.toLowerCase();
    // shortcut: same-key issuance cannot refresh its five-minute proof; add persisted issuance generations before supporting that.
    const id = this.authorizationId(principal.userId, key);
    await this.reserve(principal.userId, key, dto, principal);
    await this.auth.contextualProofWork(
      this.issuer,
      principal,
      dto,
      async (client) => {
        const receipt = await this.db.query(
          `SELECT 1 FROM public.idempotency_keys
           WHERE user_id = $1 AND idempotency_key = $2`,
          [principal.userId, key],
        );
        if (receipt.rowCount)
          throw new ConflictException({ code: 'AUDIT_AUTHORIZATION_CONSUMED' });
        await this.recoveryEvidence
          .issueContextualProof(client, {
            operationRef: `mvp.audit.confirm:${key}`,
            id,
            holderId: principal.userId,
            familyId: principal.familyId!,
            method: principal.authMethod!,
            intentId: key,
            revision: dto.expectedRevision,
            requestHash: this.requestHash(principal.userId, terms.input, dto),
            terms: terms.input,
            deadline: principal.expiresAt!,
          })
          .catch((error: unknown) => {
            if (
              (error as { constraint?: string })?.constraint ===
              'mvp_intent_expired'
            )
              throw new ConflictException({
                code: 'INTENT_RESUBMISSION_EXPIRED',
              });
            throw error;
          });
      },
    );
    return { proofId: id };
  }

  async recoverContextual(
    principal: AuthPrincipal,
    key: string,
    dto: MvpAuditConfirmation,
  ) {
    return { receipt: await this.contextualCommand(principal, key, dto) };
  }

  async lookupReceipt(
    principal: AuthPrincipal,
    key: string,
    dto: MvpAuditConfirmation,
  ) {
    if (!isUUID(key))
      throw new BadRequestException('Idempotency-Key must be a UUID');
    const input = this.normalize(dto);
    if (isContextualAction(input.action))
      return this.recoverContextual(principal, key, dto);
    if (dto.confirmed !== true)
      throw new BadRequestException('Supply the original confirmation');
    return {
      receipt: await lookupMvpReceipt<AuditReceipt>(
        this.db,
        principal,
        principal.userId,
        key,
        [this.requestHash(principal.userId, input, dto)],
      ),
    };
  }

  private async contextualCommand(
    principal: AuthPrincipal,
    key: string,
    dto: MvpAuditConfirmation,
    confirmation?: { proofId?: string },
  ): Promise<AuditReceipt | null> {
    key = key.toLowerCase();
    const { input, params } = this.contextualTerms(principal, key, dto);
    const requestHash = this.requestHash(principal.userId, input, dto);
    const operationRef = `mvp.audit.confirm:${key}`;
    const client = await this.db.getClient();
    let discard = false;
    let committed = false;
    try {
      await beginAuthorizedTransaction(
        client,
        'BEGIN ISOLATION LEVEL READ COMMITTED',
      );
      await client.query("SET LOCAL lock_timeout = '3s'");
      await authorizeFinancialWrite(client, principal.userId, principal);
      let {
        rows: [{ receipt }],
      } = await client.query<{ receipt: AuditReceipt | null }>(
        'SELECT public.recover_mvp_contextual_receipt($1,$2,$3,$4,$5,$6,$7) AS receipt',
        params,
      );
      const evidenceCovered =
        receipt !== null || confirmation !== undefined
          ? await this.recoveryEvidence.reserve(
              operationRef,
              principal.userId,
              requestHash,
              Boolean(receipt),
              client,
            )
          : false;
      const commitAndConfirm = async (result: AuditReceipt | null) => {
        await commitFinancialWrite(client, principal);
        committed = true;
        if (!result || !evidenceCovered) return result;
        const previousRevision = (BigInt(result.revision) - 1n).toString();
        await this.recoveryEvidence.confirm(
          operationRef,
          principal.userId,
          requestHash,
          {
            id: result.id,
            accountId: result.accountId,
            targetId: input.targetId,
            action: result.action,
            previousRevision,
            revision: result.revision,
          },
          result,
          { previousRevision, revision: result.revision },
        );
        return result;
      };
      if (!receipt && confirmation) {
        if (dto.confirmed !== true)
          throw new BadRequestException(
            'Confirm the reviewed change explicitly',
          );
        const occupied = await client.query(
          'SELECT 1 FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $2',
          [principal.userId, key],
        );
        if (occupied.rowCount)
          this.conflict(
            'IDEMPOTENCY_CONFLICT',
            'The audited outcome could not be confirmed',
          );
        const completed = await this.writeIntents.claim<AuditReceipt>(
          client,
          principal,
          key,
          {
            operation: 'mvp.audit.confirm',
            targetId: input.targetId,
            requestHash,
            terms: this.writeIntentTerms(input, dto),
          },
        );
        if (completed) {
          return await commitAndConfirm(completed);
        }
        const {
          rows: [active],
        } = await client.query<{ revision: string }>(
          'SELECT revision::pg_catalog.text FROM public.mvp_accounts WHERE user_id = $1 AND account_id = $2 ',
          [principal.userId, input.accountId],
        );
        if (!active) throw new NotFoundException('Account not found');
        if (active.revision !== dto.expectedRevision)
          this.conflict(
            'STALE_REVISION',
            'Account changed; request a new preview',
          );
        this.assertPreview(principal.userId, input, dto);
        if (!confirmation.proofId || !isUUID(confirmation.proofId)) {
          this.conflict(
            'CONTEXTUAL_REAUTHENTICATION_REQUIRED',
            'A valid contextual authorization is required',
          );
        }
        const projection = await this.project(client, principal.userId, input);
        if (projection.ambiguousMovementIds?.length)
          this.conflict(
            'OCCURRENCE_TIME_REQUIRED',
            'Resolve the ambiguous movements before changing the base',
          );
        const proofId = confirmation.proofId.toLowerCase();
        const attestation =
          await this.recoveryEvidence.authorizeFinancialMutation(
            client,
            operationRef,
            principal.userId,
            requestHash,
            [proofId, dto.expectedRevision, input],
            principal.familyId,
            principal.authMethod,
          );
        ({
          rows: [{ receipt }],
        } = await client.query<{ receipt: AuditReceipt }>(
          'SELECT public.apply_mvp_contextual_authorization($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) AS receipt',
          [
            proofId,
            ...params,
            attestation.termsDigest,
            attestation.expires,
            attestation.mac,
          ],
        ));
      }
      return await commitAndConfirm(receipt);
    } catch (error) {
      if (!committed)
        await client.query('ROLLBACK').catch(() => {
          discard = true;
        });
      const { code, constraint } = error as {
        code?: string;
        constraint?: string;
      };
      if (constraint === 'mvp_contextual_authorization_required')
        this.conflict(
          'CONTEXTUAL_REAUTHENTICATION_REQUIRED',
          'A valid contextual authorization is required',
        );
      if (constraint === 'mvp_contextual_stale')
        this.conflict(
          'STALE_REVISION',
          'Account changed; request a new preview',
        );
      if (code === '42501') {
        await sessionAuthority(this.db, principal, true);
        throw error;
      }
      if (code === '55P03')
        throw new ServiceUnavailableException(
          'Audited change temporarily unavailable',
        );
      throw error;
    } finally {
      client.release(discard || undefined);
    }
  }

  private contextualTerms(
    principal: AuthPrincipal,
    key: string,
    dto: MvpAuditConfirmation,
  ) {
    if (!principal.familyId || !principal.authMethod || !principal.expiresAt)
      throw new UnauthorizedException();
    if (!isUUID(key))
      throw new BadRequestException('Idempotency-Key must be a UUID');
    const input = this.normalize(dto);
    if (!isContextualAction(input.action))
      throw new BadRequestException(
        'The audited action does not use contextual authorization',
      );
    if (BigInt(dto.expectedRevision) >= (1n << 63n) - 1n)
      throw new BadRequestException('Revision is outside the supported range');
    const hash = this.requestHash(principal.userId, input, dto);
    return {
      input,
      params: [
        principal.userId,
        principal.familyId,
        principal.authMethod,
        key.toLowerCase(),
        dto.expectedRevision,
        hash,
        JSON.stringify(input),
      ],
    };
  }

  private requestHash(
    userId: string,
    input: MvpAuditInput,
    dto: MvpAuditConfirmation,
  ) {
    const terms = ['mvp.audit.confirm', 1, userId, input, dto.expectedRevision];
    if (requiresExplicitConfirmation(input.action))
      terms.push(dto.previewToken);
    return createHash('sha256').update(JSON.stringify(terms)).digest('hex');
  }

  private authorizationId(userId: string, key: string) {
    const bytes = createHash('sha256')
      .update(`lenver:mvp.audit.authorization:v1:${userId}:${key}`)
      .digest()
      .subarray(0, 16);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = bytes.toString('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  private assertPreview(
    userId: string,
    input: MvpAuditInput,
    dto: MvpAuditConfirmation,
  ) {
    const expected = this.token(userId, input, dto.expectedRevision);
    if (
      !/^[0-9a-f]{64}$/.test(dto.previewToken) ||
      !timingSafeEqual(
        Buffer.from(expected, 'hex'),
        Buffer.from(dto.previewToken, 'hex'),
      )
    ) {
      this.conflict(
        'AUDIT_PREVIEW_REQUIRED',
        'Request a preview of this change',
      );
    }
  }

  async confirm(
    userId: string,
    key: string,
    dto: MvpAuditConfirmation,
    principal?: AuthPrincipal,
    proofId?: string,
  ): Promise<AuditReceipt> {
    if (!isUUID(key))
      throw new BadRequestException('Idempotency-Key must be a UUID');
    key = key.toLowerCase();
    const input = this.normalize(dto);
    if (
      dto.confirmed === false ||
      (dto.confirmed !== true &&
        (!principal || !isContextualAction(input.action)))
    )
      throw new BadRequestException('Confirm the reviewed change explicitly');
    if (isContextualAction(input.action)) {
      if (!principal || principal.userId !== userId)
        throw new UnauthorizedException();
      const receipt = await this.contextualCommand(principal, key, dto, {
        proofId,
      });
      if (!receipt) throw new ServiceUnavailableException();
      return receipt;
    }
    const revision = dto.expectedRevision;
    const hash = this.requestHash(userId, input, dto);
    const operationRef = `mvp.audit.confirm:${key}`;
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
        rows: [previous],
      } = await client.query<{ request_hash: string; response: AuditReceipt }>(
        'SELECT request_hash, response FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $2',
        [userId, key],
      );
      if (previous) {
        if (previous.request_hash !== hash)
          this.conflict('IDEMPOTENCY_CONFLICT', 'Idempotency key already used');
      }
      const evidenceCovered = await this.recoveryEvidence.reserve(
        operationRef,
        userId,
        previous?.request_hash ?? hash,
        Boolean(previous),
        client,
      );
      const commitAndConfirm = async (response: AuditReceipt) => {
        await commitFinancialWrite(client, principal);
        committed = true;
        if (!evidenceCovered) return response;
        const previousRevision = (BigInt(response.revision) - 1n).toString();
        await this.recoveryEvidence.confirm(
          operationRef,
          userId,
          previous?.request_hash ?? hash,
          {
            id: response.id,
            accountId: response.accountId,
            targetId: input.targetId,
            action: response.action,
            previousRevision,
            revision: response.revision,
          },
          response,
          { previousRevision, revision: response.revision },
        );
        return response;
      };
      if (previous) return await commitAndConfirm(previous.response);
      const completed = await this.writeIntents.claim<AuditReceipt>(
        client,
        principal,
        key,
        {
          operation: 'mvp.audit.confirm',
          targetId: input.targetId,
          requestHash: hash,
          terms: this.writeIntentTerms(input, dto),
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
      if (!active) throw new NotFoundException('Account not found');
      if (active.revision !== revision)
        this.conflict(
          'STALE_REVISION',
          'Account changed; request a new preview',
        );
      this.assertPreview(userId, input, dto);
      await this.project(client, userId, input);
      const id = randomUUID();
      const params = [
        id,
        input.accountId,
        input.targetId,
        revision,
        input.reason,
      ] as const;
      let receipt: AuditReceipt;
      if (isAttributionAction(input.action)) {
        const {
          rows: [version],
        } = await this.recoveryEvidence.applyFinanceCommand<AuditReceipt>(
          client,
          principal,
          operationRef,
          userId,
          hash,
          'attribution',
          [...params, input.action, input.evidence ?? null],
        );
        receipt = version;
      } else {
        const {
          rows: [version],
        } = await this.recoveryEvidence.applyFinanceCommand<AuditReceipt>(
          client,
          principal,
          operationRef,
          userId,
          hash,
          'refine_occurrence',
          [...params, input.occurredAt ?? null],
        );
        receipt = version;
      }
      await this.recoveryEvidence.applyFinanceCommand(
        client,
        principal,
        operationRef,
        userId,
        hash,
        'receipt',
        [randomUUID(), receipt],
      );
      return await commitAndConfirm(receipt);
    } catch (error) {
      if (!committed) await client.query('ROLLBACK');
      const { code, constraint } = error as {
        code?: string;
        constraint?: string;
      };
      if (constraint === 'mvp_attribution_state_changed')
        this.conflict(
          'STALE_REVISION',
          'Attribution changed; request a new preview',
        );
      if (constraint === 'mvp_attribution_ineligible')
        this.conflict(
          'AUDIT_TARGET_INACTIVE',
          'Attribution requires current eligibility and fresh evidence',
        );
      if (code === '55P03')
        throw new ServiceUnavailableException(
          'Retry the same audited confirmation',
        );
      throw error;
    } finally {
      client.release();
    }
  }

  async reserve(
    userId: string,
    key: string,
    dto: MvpAuditConfirmation,
    principal: AuthPrincipal,
  ): Promise<MvpIntentReservation> {
    if (!isUUID(key))
      throw new BadRequestException('Idempotency-Key must be a UUID');
    if (dto.confirmed !== true)
      throw new BadRequestException('Confirm the reviewed change explicitly');
    const input = this.normalize(dto);
    this.assertPreview(userId, input, dto);
    key = key.toLowerCase();
    const requestHash = this.requestHash(userId, input, dto);
    const operationRef = `mvp.audit.confirm:${key}`;
    return this.writeIntents.reserve(
      principal,
      key,
      {
        operation: 'mvp.audit.confirm',
        targetId: input.targetId,
        requestHash,
        terms: this.writeIntentTerms(input, dto),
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

  private writeIntentTerms(input: MvpAuditInput, dto: MvpAuditConfirmation) {
    return {
      ...input,
      expectedRevision: dto.expectedRevision,
      previewToken: dto.previewToken,
      confirmed: dto.confirmed === true,
    };
  }

  private async project(
    db: Pick<DatabaseService, 'query'>,
    userId: string,
    input: MvpAuditInput,
  ) {
    const scope = [userId, input.accountId, input.targetId];
    const result = isAttributionAction(input.action)
      ? await db.query<AuditProjection>(attributionPreviewSql, [
          ...scope,
          input.action === 'restore_attribution',
          input.evidence ?? null,
        ])
      : isBaseAction(input.action)
        ? await db.query<AuditProjection>(basePreviewSql, [
            userId,
            input.accountId,
            input.baseMinor ?? null,
            input.coverageStart ?? null,
            input.action === 'suspend_base',
          ])
        : input.action === 'replace_check'
          ? await db.query<AuditProjection>(replacementPreviewSql, [
              ...scope,
              input.referenceAt,
              input.observedMinor,
            ])
          : await db.query<AuditProjection>(movementPreviewSql, [
              ...scope,
              input.amountMinor ?? null,
              input.description !== undefined,
              input.description?.trim() || null,
              input.occurredAt ?? null,
              input.action === 'invalidate',
              input.action === 'refine_occurrence',
            ]);
    const [projection] = result.rows;
    if (!projection) throw new NotFoundException('Audited target not found');
    if (projection.suspended)
      this.conflict('BASE_SUSPENDED', 'The opening balance is under review');
    if (projection.blocked)
      this.conflict(
        'AUDIT_TARGET_INACTIVE',
        'The target has already been invalidated or replaced',
      );
    if (projection.ambiguous)
      this.conflict(
        'OCCURRENCE_TIME_REQUIRED',
        'A date-only movement is ambiguous at this cut',
      );
    if (!projection.covered || !projection.changed)
      throw new BadRequestException(
        'Provide a change within the account coverage',
      );
    return projection;
  }

  private token(userId: string, input: MvpAuditInput, revision: string) {
    return createHmac('sha256', this.previewKey)
      .update(JSON.stringify([userId, input, revision]))
      .digest('hex');
  }

  private normalize(dto: MvpAuditInput): MvpAuditInput {
    const reason = dto.reason.trim();
    const change =
      dto.amountMinor != null ||
      dto.description != null ||
      dto.occurredAt != null;
    const observation = dto.observedMinor != null || dto.referenceAt != null;
    const baseAction = isBaseAction(dto.action);
    const baseTerms = dto.baseMinor != null || dto.coverageStart != null;
    const evidence = dto.evidence?.trim();
    if (
      !reason ||
      reason.includes('\u0000') ||
      dto.description?.includes('\u0000') ||
      evidence?.includes('\u0000') ||
      (dto.action === 'restore_attribution') !== Boolean(evidence) ||
      (isAttributionAction(dto.action) && (change || observation)) ||
      (!baseAction && baseTerms) ||
      (baseAction &&
        (change ||
          observation ||
          dto.targetId.toLowerCase() !== dto.accountId.toLowerCase())) ||
      (dto.action === 'correct_base' && dto.baseMinor == null) ||
      (dto.action === 'suspend_base' && baseTerms) ||
      (dto.action === 'refine_occurrence' &&
        (!dto.occurredAt ||
          dto.amountMinor != null ||
          dto.description != null ||
          observation)) ||
      (dto.action === 'correct' && (!change || observation)) ||
      (dto.action === 'invalidate' && (change || observation)) ||
      (dto.action === 'replace_check' &&
        (change || dto.observedMinor == null || !dto.referenceAt))
    ) {
      throw new BadRequestException(
        'Provide a reason and only the fields allowed for this operation',
      );
    }
    const signedMinor = dto.baseMinor ?? dto.observedMinor;
    if (
      signedMinor != null &&
      (BigInt(signedMinor) < -(1n << 63n) || BigInt(signedMinor) >= 1n << 63n)
    ) {
      throw new BadRequestException('Balance is outside the supported range');
    }
    const utc = (input?: string) => {
      if (!input) return undefined;
      const [seconds, fraction = ''] = input.slice(0, -1).split('.');
      return `${seconds}.${fraction.padEnd(6, '0')}Z`;
    };
    return {
      accountId: dto.accountId.toLowerCase(),
      targetId: dto.targetId.toLowerCase(),
      action: dto.action,
      reason,
      evidence,
      amountMinor: dto.amountMinor ?? undefined,
      description: dto.description?.trim(),
      occurredAt: utc(dto.occurredAt),
      observedMinor: dto.observedMinor ?? undefined,
      referenceAt: utc(dto.referenceAt),
      baseMinor: dto.baseMinor ?? undefined,
      coverageStart: utc(dto.coverageStart),
    };
  }

  private conflict(code: string, message: string): never {
    throw new ConflictException({ statusCode: 409, code, message });
  }
}
