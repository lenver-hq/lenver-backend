import {
  beginAuthorizedTransaction,
  releaseTransactionClient,
  rollbackTransaction,
} from '../../common/database/recovery-epoch-context';
import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import type { PoolClient, QueryResult } from 'pg';
import { isUUID } from 'class-validator';
import { DatabaseService } from '../../common/database/database.service';
import {
  authorizeFinancialWrite,
  commitFinancialWrite,
} from '../auth/session-authority';
import type { AuthPrincipal } from '../auth/auth.types';
import { createHash } from 'node:crypto';
import { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';

export type MvpIntentOperation =
  | 'mvp.account.open'
  | 'mvp.transactions.register'
  | 'mvp.check.confirm'
  | 'mvp.recovery.confirm'
  | 'mvp.audit.confirm'
  | 'mvp.ofx.confirm'
  | 'mvp.ofx.movement'
  | 'transactions.create';

export interface MvpIntentTerms {
  operation: MvpIntentOperation;
  targetId: string | null;
  requestHash: string;
  compatibleHashes?: string[];
  terms: object;
}

export interface MvpIntentReservation {
  intentKey: string;
  operation: MvpIntentOperation;
  targetId: string | null;
  terms: object;
  status: 'reserved' | 'committed' | 'closed_no_effect';
  reservedAt: string;
  expiresAt: string;
  terminalAt: string | null;
}

interface MvpIntentReservationRow {
  intent_key: string;
  operation: MvpIntentOperation;
  target_id: string | null;
  terms: object;
  status: MvpIntentReservation['status'];
  reserved_at: string;
  expires_at: string;
  terminal_at: string | null;
  request_hash: string;
}

export interface MvpPendingIntent {
  intentKey: string;
  operation: MvpIntentOperation;
  targetId: string | null;
  terms: object;
  status: 'reserved' | 'committed' | 'closed_no_effect';
  reservedAt: string;
  expiresAt: string;
  terminalAt: string | null;
}

@Injectable()
export class MvpWriteIntentService {
  constructor(
    private readonly db: DatabaseService,
    private readonly recoveryEvidence: RecoveryWriterEvidenceService = new RecoveryWriterEvidenceService(),
  ) {}

  async reserve(
    principal: AuthPrincipal,
    key: string,
    intent: MvpIntentTerms,
    reserveEvidence: (
      client: PoolClient,
      existingReceipt: boolean,
    ) => Promise<unknown>,
  ): Promise<MvpIntentReservation> {
    this.validateKey(key);
    const client = await this.db.getClient();
    try {
      await beginAuthorizedTransaction(
        client,
        'BEGIN ISOLATION LEVEL READ COMMITTED',
      );
      await client.query("SET LOCAL lock_timeout = '3s'");
      await authorizeFinancialWrite(client, principal.userId, principal);
      const compatibleHashes = intent.compatibleHashes ?? [intent.requestHash];
      const args = [
        principal.userId,
        this.family(principal),
        this.method(principal),
        key.toLowerCase(),
        intent.operation,
        intent.targetId,
        intent.requestHash,
        compatibleHashes,
        JSON.stringify(intent.terms),
      ];
      const {
        rows: [{ inspected }],
      } = await client.query<{
        inspected: {
          intent?: MvpIntentReservationRow;
          legacyReceiptHash?: string;
        };
      }>(
        'SELECT public.inspect_mvp_intent_reservation($1,$2,$3,$4,$5,$6,$7,$8,$9) AS inspected',
        args,
      );
      const legacyReceiptHash = inspected.legacyReceiptHash ?? null;
      await reserveEvidence(
        client,
        inspected.intent?.status === 'committed' || legacyReceiptHash !== null,
      );
      let row = inspected.intent;
      if (!row) {
        const operationRef = `${intent.operation}:${key.toLowerCase()}`;
        const terms = [
          'intent.reserve',
          intent.targetId,
          compatibleHashes,
          intent.terms,
        ] as const;
        const attestation =
          legacyReceiptHash === null
            ? await this.recoveryEvidence.authorizeFinancialMutation(
                client,
                operationRef,
                principal.userId,
                intent.requestHash,
                [...terms, legacyReceiptHash],
                this.family(principal),
                this.method(principal),
              )
            : await this.recoveryEvidence.authorizeHistoricalIntentBinding(
                client,
                operationRef,
                principal.userId,
                intent.requestHash,
                [...terms, legacyReceiptHash],
                this.family(principal),
                this.method(principal),
              );
        const written = await client.query<{ intent: MvpIntentReservationRow }>(
          'SELECT public.reserve_attested_mvp_write_intent($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) AS intent',
          [
            ...args,
            legacyReceiptHash,
            attestation.termsDigest,
            attestation.expires,
            attestation.mac,
          ],
        );
        row = written.rows[0].intent;
      }
      await commitFinancialWrite(client, principal);
      return {
        intentKey: row.intent_key,
        operation: row.operation,
        targetId: row.target_id,
        terms: row.terms,
        status: row.status,
        reservedAt: row.reserved_at,
        expiresAt: row.expires_at,
        terminalAt: row.terminal_at,
      };
    } catch (error) {
      await rollbackTransaction(client);
      throw this.mapError(error);
    } finally {
      releaseTransactionClient(client);
    }
  }

  async claim<T>(
    client: PoolClient,
    principal: AuthPrincipal | undefined,
    key: string,
    intent: MvpIntentTerms,
  ): Promise<T | null> {
    if (!principal) return null;
    this.validateKey(key);
    const compatibleHashes = intent.compatibleHashes ?? [intent.requestHash];
    let result: QueryResult<{ status: string }>;
    try {
      result = await client.query<{ status: string }>(
        `SELECT public.claim_mvp_write_intent($1,$2,$3,$4,$5,$6,$7,$8::pg_catalog.text[],$9::pg_catalog.jsonb) AS status`,
        [
          principal.userId,
          this.family(principal),
          this.method(principal),
          key.toLowerCase(),
          intent.operation,
          intent.targetId,
          intent.requestHash,
          compatibleHashes,
          JSON.stringify(intent.terms),
        ],
      );
    } catch (error) {
      throw this.mapError(error);
    }
    if (result.rows[0]?.status !== 'committed') return null;

    const receipt = await client.query<{ request_hash: string; response: T }>(
      `SELECT request_hash, response FROM public.idempotency_keys
       WHERE user_id = $1 AND idempotency_key = $2`,
      [principal.userId, key.toLowerCase()],
    );
    const row = receipt.rows[0];
    if (row && compatibleHashes.includes(row.request_hash)) return row.response;
    throw new ServiceUnavailableException({
      code: 'INTENT_RECEIPT_INCONCLUSIVE',
      message:
        'The intent is committed but its canonical receipt is unavailable',
    });
  }

  async list(principal: AuthPrincipal): Promise<MvpPendingIntent[]> {
    const intents = await this.listAll(principal);
    // Existing clients can only restore their known single-operation intents.
    return intents.filter(
      (intent) =>
        intent.operation !== 'mvp.ofx.confirm' &&
        intent.operation !== 'mvp.ofx.movement',
    );
  }

  async listForOperation(
    principal: AuthPrincipal,
    operation: MvpIntentOperation,
  ): Promise<MvpPendingIntent[]> {
    return (await this.listAll(principal)).filter(
      (intent) => intent.operation === operation,
    );
  }

  private async listAll(principal: AuthPrincipal): Promise<MvpPendingIntent[]> {
    try {
      const result = await this.db.query<{
        intent: MvpPendingIntent;
      }>(`SELECT public.list_mvp_write_intents($1,$2,$3) AS intent`, [
        principal.userId,
        this.family(principal),
        this.method(principal),
      ]);
      return result.rows.map(({ intent }) => intent);
    } catch (error) {
      throw this.mapError(error);
    }
  }

  async close(principal: AuthPrincipal, key: string) {
    const outcome = await this.terminalCommand(principal, key, 'close');
    if (outcome.status === 'closed_no_effect')
      await this.recoveryEvidence.closeNoEffectForKey(principal.userId, key);
    return outcome;
  }

  async acknowledge(principal: AuthPrincipal, key: string) {
    await this.terminalCommand(principal, key, 'acknowledge');
    return { acknowledged: true };
  }

  private async terminalCommand(
    principal: AuthPrincipal,
    key: string,
    command: 'close' | 'acknowledge',
  ) {
    this.validateKey(key);
    key = key.toLowerCase();
    const args = [
      principal.userId,
      this.family(principal),
      this.method(principal),
      key,
      command,
    ];
    const client = await this.db.getClient();
    let operationRef: string;
    let requestHash: string;
    let outcome: {
      status: string;
      intentKey: string;
      receipt: unknown;
      terminalAt: string | null;
    };
    try {
      await beginAuthorizedTransaction(
        client,
        'BEGIN ISOLATION LEVEL READ COMMITTED',
      );
      await client.query("SET LOCAL lock_timeout = '3s'");
      await authorizeFinancialWrite(client, principal.userId, principal);
      const {
        rows: [{ inspected }],
      } = await client.query<{
        inspected: typeof outcome & {
          needsWrite: boolean;
          operationRef: string;
          requestHash: string;
        };
      }>(
        'SELECT public.inspect_mvp_intent_terminal($1,$2,$3,$4,$5) AS inspected',
        args,
      );
      const {
        needsWrite,
        operationRef: intentRef,
        requestHash: intentHash,
        ...current
      } = inspected;
      outcome = current;
      operationRef =
        command === 'close' ? intentRef : `mvp.intent.acknowledge:${key}`;
      requestHash =
        command === 'close'
          ? intentHash
          : createHash('sha256')
              .update(
                JSON.stringify([
                  'mvp.intent.acknowledge',
                  1,
                  principal.userId,
                  key,
                ]),
              )
              .digest('hex');
      if (command === 'acknowledge') {
        await this.recoveryEvidence.reserveWithoutReceipt(
          operationRef,
          principal.userId,
          requestHash,
          client,
        );
      }
      if (needsWrite) {
        const attestation =
          await this.recoveryEvidence.authorizeFinancialMutation(
            client,
            operationRef,
            principal.userId,
            requestHash,
            ['intent.terminal', command, key],
            this.family(principal),
            this.method(principal),
          );
        const result = await client.query<{ outcome: typeof outcome }>(
          'SELECT public.apply_attested_mvp_intent_terminal($1,$2,$3,$4,$5,$6,$7,$8,$9) AS outcome',
          [
            ...args,
            requestHash,
            attestation.termsDigest,
            attestation.expires,
            attestation.mac,
          ],
        );
        if (command === 'close') outcome = result.rows[0].outcome;
      }
      await commitFinancialWrite(client, principal);
    } catch (error) {
      await rollbackTransaction(client);
      throw this.mapError(error);
    } finally {
      releaseTransactionClient(client);
    }
    if (
      command === 'close' &&
      operationRef.startsWith('mvp.ofx.confirm:') &&
      outcome.status === 'committed'
    ) {
      const stored = outcome.receipt as {
        proof?: object;
        receipt?: object;
      } | null;
      if (!stored?.receipt || !stored.proof) {
        throw new ServiceUnavailableException(
          'The canonical OFX receipt is unavailable',
        );
      }
      await this.recoveryEvidence.confirm(
        operationRef,
        principal.userId,
        requestHash,
        stored.proof,
        stored.receipt,
      );
      return { ...outcome, receipt: stored.receipt };
    }
    if (command === 'acknowledge') {
      await this.recoveryEvidence.confirm(
        operationRef,
        principal.userId,
        requestHash,
        { intentKey: key, acknowledged: true },
        { acknowledged: true },
      );
    }
    return outcome;
  }

  private family(principal: AuthPrincipal): string {
    if (!principal.familyId) throw new UnauthorizedException();
    return principal.familyId;
  }

  private method(principal: AuthPrincipal): string {
    if (!principal.authMethod) throw new UnauthorizedException();
    return principal.authMethod;
  }

  private validateKey(key: string) {
    if (!isUUID(key))
      throw new BadRequestException('Idempotency-Key must be a UUID');
  }

  private mapError(error: unknown): unknown {
    const { constraint, code } = error as {
      constraint?: string;
      code?: string;
    };
    switch (constraint) {
      case 'mvp_intent_reconciliation_required':
        return new ServiceUnavailableException({
          code: 'RESTORE_RECONCILIATION_REQUIRED',
          message:
            'Financial actions remain blocked until restore reconciliation is complete',
        });
      case 'mvp_intent_reservation_required':
        return new ConflictException({ code: 'INTENT_RESERVATION_REQUIRED' });
      case 'mvp_intent_expired':
        return new ConflictException({ code: 'INTENT_RESUBMISSION_EXPIRED' });
      case 'mvp_intent_closed_no_effect':
        return new ConflictException({ code: 'INTENT_CLOSED_NO_EFFECT' });
      case 'mvp_intent_receipt_inconclusive':
        return new ServiceUnavailableException({
          code: 'INTENT_RECEIPT_INCONCLUSIVE',
        });
      case 'mvp_intent_equivalent_pending':
        return new ConflictException({ code: 'EQUIVALENT_INTENT_PENDING' });
      case 'mvp_intent_key_conflict':
      case 'mvp_intent_terms_conflict':
        return new ConflictException({ code: 'IDEMPOTENCY_CONFLICT' });
      default:
        if (code === 'P0002') return new NotFoundException('Intent not found');
        return error;
    }
  }
}
