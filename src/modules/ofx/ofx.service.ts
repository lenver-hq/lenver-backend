import {
  BadRequestException,
  ConflictException,
  HttpException,
  Injectable,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { createHash } from 'node:crypto';
import { isUUID } from 'class-validator';
import type { PoolClient } from 'pg';
import { DatabaseService } from '../../common/database/database.service';
import { beginAuthorizedTransaction } from '../../common/database/recovery-epoch-context';
import {
  authorizeFinancialWrite,
  commitFinancialWrite,
} from '../auth/session-authority';
import type { AuthPrincipal } from '../auth/auth.types';
import { canonicalJson } from '../recovery/recovery-evidence';
import { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';
import { MvpWriteIntentService } from '../accounts/mvp-write-intent.service';
import { ofxPlanSql } from './ofx-plan';
import { parseOfx } from './ofx-parser';
import type {
  OfxAccountDto,
  OfxConfirmationDto,
  OfxDecisionDto,
  OfxPreviewDto,
} from './ofx.dto';

const operation = 'mvp.ofx.confirm';
type Reason =
  | 'identity_conflict'
  | 'already_registered'
  | 'unsupported_movement'
  | 'insufficient_precision'
  | 'before_coverage'
  | 'future_occurrence'
  | 'too_many_candidates';
type Candidate = {
  id: string;
  description: string | null;
  amountMinor: string;
  occurredAt: string | null;
  day: string | null;
};
type PlanRow = {
  row: number;
  type: 'income' | 'expense' | null;
  amountMinor: string;
  description: string | null;
  day: string | null;
  instant: string | null;
  reason: Reason | null;
  candidates: Candidate[];
};
type ResultItem = {
  row: number;
  status: 'imported' | 'linked' | 'ignored' | 'ineligible';
  movementId?: string;
  revision?: string;
  reason?: Reason | 'user_ignored';
};
type Receipt = {
  id: string;
  accountId: string;
  previousRevision: string;
  revision: string;
  confirmedAt: string;
  items: ResultItem[];
};
type StoredReceipt = { receipt: Receipt; proof: unknown };
type StoredResult = { request_hash: string; response: StoredReceipt };
type NormalizedDecision = {
  row: number;
  action: OfxDecisionDto['action'];
  movementId: string | null;
};
type PreparedIntent = {
  accountId: string;
  requestHash: string;
  decisions: NormalizedDecision[];
  terms: {
    version: 1;
    accountId: string;
    documentHash: string;
    previewToken: string;
    decisions: NormalizedDecision[];
    previousRevision: string;
  };
};

function hash(value: unknown) {
  return createHash('sha256').update(canonicalJson(value)).digest('hex');
}

function conflict(code: string) {
  return new ConflictException({
    statusCode: 409,
    code,
    message: 'The OFX import could not be confirmed with the supplied review',
  });
}

function importKey(key: string) {
  if (!isUUID(key))
    throw new BadRequestException('Idempotency-Key must be a UUID');
  return key.toLowerCase();
}

@Injectable()
export class OfxService {
  constructor(
    private readonly db: DatabaseService,
    private readonly evidence: RecoveryWriterEvidenceService,
    private readonly writeIntents: MvpWriteIntentService,
  ) {}

  preview(principal: AuthPrincipal, dto: OfxPreviewDto) {
    const document = this.document(principal, dto);
    return this.transaction(principal, async (client) => {
      const { revision, referenceZone, rows, previewToken } = await this.plan(
        client,
        principal,
        document,
      );
      return {
        accountId: document.accountId,
        revision,
        referenceZone,
        previewToken,
        source: 'user_provided_ofx',
        items: rows.map(({ candidates, ...row }) => ({
          ...row,
          candidates: row.reason ? [] : candidates,
          status:
            row.reason === 'already_registered'
              ? 'already_registered'
              : row.reason
                ? 'ineligible'
                : candidates.length
                  ? 'review_required'
                  : 'eligible',
        })),
      };
    });
  }

  async reserve(
    principal: AuthPrincipal,
    dto: OfxConfirmationDto,
    key: string,
  ) {
    key = importKey(key);
    const prepared = this.prepareIntent(principal, dto);
    const previousRevision = await this.transaction(principal, async (client) => {
      const document = this.document(principal, dto);
      const plan = await this.plan(client, principal, document);
      if (dto.previewToken !== plan.previewToken)
        throw conflict('OFX_PREVIEW_STALE');
      this.review(plan.rows, document.rows, prepared.decisions);
      return plan.revision;
    });
    const intent = this.prepareIntent(principal, dto, previousRevision);
    return this.reserveIntent(principal, key, intent);
  }

  pendingIntents(principal: AuthPrincipal) {
    return this.writeIntents.listForOperation(principal, operation);
  }

  async confirm(
    principal: AuthPrincipal,
    dto: OfxConfirmationDto,
    key: string,
  ) {
    key = importKey(key);
    const prepared = this.prepareIntent(principal, dto);
    const operationRef = `${operation}:${key}`;
    const preflight = await this.transaction(principal, async (client) => {
      const prior = await this.original(
        client,
        principal,
        prepared.accountId,
        key,
      );
      if (prior) {
        if (prior.request_hash !== prepared.requestHash)
          throw conflict('IDEMPOTENCY_CONFLICT');
        return { kind: 'receipt' as const, stored: prior.response };
      }

      const document = this.document(principal, dto);
      const plan = await this.plan(client, principal, document);
      if (dto.previewToken !== plan.previewToken)
        throw conflict('OFX_PREVIEW_STALE');
      this.review(plan.rows, document.rows, prepared.decisions);
      return {
        kind: 'ready' as const,
        document,
        previousRevision: plan.revision,
      };
    });
    if (preflight.kind === 'receipt') {
      await this.evidence.confirm(
        operationRef,
        principal.userId,
        prepared.requestHash,
        preflight.stored.proof,
        preflight.stored.receipt,
      );
      return preflight.stored.receipt;
    }

    const intent = this.prepareIntent(
      principal,
      dto,
      preflight.previousRevision,
    );
    await this.reserveIntent(principal, key, intent);
    const stored = await this.transaction(principal, async (client) => {
      const prior = await this.original(
        client,
        principal,
        prepared.accountId,
        key,
      );
      if (prior) {
        if (prior.request_hash !== prepared.requestHash)
          throw conflict('IDEMPOTENCY_CONFLICT');
        return prior.response;
      }

      const completed = await this.writeIntents.claim<StoredReceipt>(
        client,
        principal,
        key,
        {
          operation,
          targetId: intent.accountId,
          requestHash: intent.requestHash,
          terms: intent.terms,
        },
      );
      if (completed) return completed;

      const document = preflight.document;
      const plan = await this.plan(client, principal, document);
      if (dto.previewToken !== plan.previewToken)
        throw conflict('OFX_PREVIEW_STALE');
      const order = this.review(plan.rows, document.rows, prepared.decisions);
      const args = [
        plan.revision,
        document.sourceDigest,
        order,
        intent.terms,
      ];
      const attestation = await this.evidence.authorizeFinancialMutation(
        client,
        operationRef,
        principal.userId,
        intent.requestHash,
        ['ofx.confirm', prepared.accountId, args],
        principal.familyId,
        principal.authMethod,
      );
      const result = await client.query<{ result: StoredReceipt }>(
        'SELECT public.confirm_attested_ofx_import($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS result',
        [
          operationRef,
          principal.userId,
          prepared.accountId,
          intent.requestHash,
          JSON.stringify(args),
          principal.familyId,
          principal.authMethod,
          attestation.termsDigest,
          attestation.expires,
          attestation.mac,
        ],
      );
      return result.rows[0].result;
    });
    await this.evidence.confirm(
      operationRef,
      principal.userId,
      intent.requestHash,
      stored.proof,
      stored.receipt,
    );
    return stored.receipt;
  }

  private prepareIntent(
    principal: AuthPrincipal,
    dto: OfxConfirmationDto,
    previousRevision = '0',
  ): PreparedIntent {
    const accountId = dto.accountId.toLowerCase();
    const documentHash = hash(dto.ofx);
    const decisions = dto.decisions
      .map(({ row, action, movementId }) => ({
        row,
        action,
        movementId: movementId?.toLowerCase() ?? null,
      }))
      .sort((a, b) => a.row - b.row);
    const terms = {
      version: 1 as const,
      accountId,
      documentHash,
      previewToken: dto.previewToken,
      decisions,
      previousRevision,
    };
    return {
      accountId,
      decisions,
      terms,
      // Keep the v1 hash stable for already committed OFX receipts.
      requestHash: hash([
        operation,
        1,
        principal.userId,
        accountId,
        documentHash,
        dto.previewToken,
        decisions,
      ]),
    };
  }

  private reserveIntent(
    principal: AuthPrincipal,
    key: string,
    prepared: PreparedIntent,
  ) {
    return this.writeIntents.reserve(
      principal,
      key,
      {
        operation,
        targetId: prepared.accountId,
        requestHash: prepared.requestHash,
        terms: prepared.terms,
      },
      (client, existingReceipt) =>
        this.evidence.reserve(
          `${operation}:${key}`,
          principal.userId,
          prepared.requestHash,
          existingReceipt,
          client,
        ),
    );
  }

  async receipt(principal: AuthPrincipal, dto: OfxAccountDto, key: string) {
    key = importKey(key);
    const original = await this.transaction(principal, (client) =>
      this.original(client, principal, dto.accountId.toLowerCase(), key),
    );
    if (!original) return { receipt: null };
    const { proof, receipt } = original.response;
    await this.evidence.confirm(
      `${operation}:${key}`,
      principal.userId,
      original.request_hash,
      proof,
      receipt,
    );
    return { receipt };
  }

  private document(principal: AuthPrincipal, dto: OfxPreviewDto) {
    const accountId = dto.accountId.toLowerCase();
    const { institution, account, rows } = parseOfx(dto.ofx);
    const reference = (name: string, terms: string[]) =>
      this.evidence.operationReference(name, terms).split(':')[1];
    return {
      accountId,
      documentHash: hash(dto.ofx),
      sourceDigest: reference('ofx.source', [
        principal.userId,
        institution,
        account,
      ]),
      rows: rows.map(({ fitid, posted, ...row }, index) => ({
        ...row,
        row: index + 1,
        identity: reference('ofx.fitid', [
          principal.userId,
          institution,
          account,
          fitid,
        ]),
        fingerprint: hash([posted, row.type, row.amountMinor, row.description]),
      })),
    };
  }

  private async plan(
    client: PoolClient,
    principal: AuthPrincipal,
    document: ReturnType<OfxService['document']>,
  ) {
    const { accountId, rows: input, sourceDigest, documentHash } = document;
    const {
      rows: [account],
    } = await client.query<{
      revision: string;
      zone: string;
      base_suspended: boolean;
      source_digest: string | null;
    }>(
      `SELECT a.revision::text, a.reference_zone AS zone, a.base_suspended, s.source_digest
        FROM public.mvp_accounts a LEFT JOIN public.mvp_ofx_sources s
        ON s.user_id = a.user_id AND s.account_id = a.account_id
        WHERE a.user_id = $1 AND a.account_id = $2`,
      [principal.userId, accountId],
    );
    if (!account) throw new NotFoundException('Account not found');
    if (account.base_suspended) throw conflict('OFX_BASE_UNAVAILABLE');
    if (account.source_digest && account.source_digest !== sourceDigest)
      throw conflict('OFX_SOURCE_CONFLICT');
    const { rows } = await client.query<PlanRow>(ofxPlanSql, [
      principal.userId,
      accountId,
      JSON.stringify(input),
    ]);
    if (rows.some((row) => row.reason === 'identity_conflict'))
      throw conflict('OFX_FITID_CONFLICT');
    const previewToken = this.evidence.operationReference('ofx.preview', [
      1,
      principal.userId,
      accountId,
      account.revision,
      documentHash,
      rows,
    ]);
    return {
      revision: account.revision,
      referenceZone: account.zone,
      rows,
      previewToken,
    };
  }

  private review(
    plan: PlanRow[],
    input: ReturnType<OfxService['document']>['rows'],
    decisions: Array<
      Pick<OfxDecisionDto, 'row' | 'action'> & { movementId: string | null }
    >,
  ) {
    const byRow = new Map(
      decisions.map((decision) => [decision.row, decision]),
    );
    const linked = new Set<string>();
    if (byRow.size !== decisions.length) throw conflict('OFX_REVIEW_INVALID');
    const result = plan.map(({ row, reason, candidates }) => {
      const decision = byRow.get(row);
      byRow.delete(row);
      if (reason) {
        if (decision) throw conflict('OFX_REVIEW_INVALID');
        return {
          row,
          reason,
          status: reason === 'already_registered' ? 'ignored' : 'ineligible',
        };
      }
      if (!decision) throw conflict('OFX_REVIEW_REQUIRED');
      const movementId = decision.movementId;
      if (decision.action === 'link') {
        if (
          !movementId ||
          linked.has(movementId) ||
          !candidates.some((candidate) => candidate.id === movementId)
        ) {
          throw conflict('OFX_REVIEW_INVALID');
        }
        linked.add(movementId);
      } else if (movementId) {
        throw conflict('OFX_REVIEW_INVALID');
      }
      if (decision.action === 'ignore')
        return { row, reason: 'user_ignored', status: 'ignored' };
      return {
        ...input[row - 1],
        status: decision.action === 'link' ? 'linked' : 'imported',
        movementId,
      };
    });
    if (byRow.size) throw conflict('OFX_REVIEW_INVALID');
    return result;
  }

  private async original(
    client: PoolClient,
    principal: AuthPrincipal,
    accountId: string,
    key: string,
  ) {
    const {
      rows: [row],
    } = await client.query<
      StoredResult & { operation: string | null; target_id: string | null }
    >(
      `SELECT r.request_hash, r.response, i.operation, i.target_id
       FROM public.idempotency_keys r
       LEFT JOIN public.ofx_import_receipt_scope($1, $2, $3, $4) i ON true
       WHERE r.user_id = $1 AND r.idempotency_key = $2`,
      [principal.userId, key, principal.familyId, principal.authMethod],
    );
    if (row && (row.operation !== operation || row.target_id !== accountId))
      throw conflict('IDEMPOTENCY_CONFLICT');
    return row;
  }

  private async transaction<T>(
    principal: AuthPrincipal,
    action: (client: PoolClient) => Promise<T>,
  ) {
    const client = await this.db.getClient();
    let discard = false;
    try {
      await beginAuthorizedTransaction(
        client,
        'BEGIN ISOLATION LEVEL READ COMMITTED',
      );
      await client.query("SET LOCAL lock_timeout = '3s'");
      await authorizeFinancialWrite(client, principal.userId, principal);
      const result = await action(client);
      await commitFinancialWrite(client, principal);
      return result;
    } catch (error: unknown) {
      try {
        await client.query('ROLLBACK');
      } catch {
        discard = true;
      }
      if (error instanceof ConflictException) {
        const response = error.getResponse();
        if (
          typeof response === 'object' &&
          'code' in response &&
          typeof response.code === 'string'
        ) {
          throw conflict(response.code);
        }
      }
      if (error instanceof HttpException) throw error;
      if (
        typeof error === 'object' &&
        error !== null &&
        'constraint' in error
      ) {
        if (error.constraint === 'ofx_preview_stale')
          throw conflict('OFX_PREVIEW_STALE');
        if (error.constraint === 'mvp_intent_key_conflict')
          throw conflict('IDEMPOTENCY_CONFLICT');
      }
      throw new ServiceUnavailableException({
        statusCode: 503,
        message: 'OFX persistence or recovery is temporarily unavailable',
        code: 'OFX_TEMPORARILY_UNAVAILABLE',
      });
    } finally {
      client.release(discard);
    }
  }
}
