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

export type MvpIntentOperation =
  | 'mvp.account.open'
  | 'mvp.transactions.register'
  | 'mvp.check.confirm'
  | 'mvp.recovery.confirm'
  | 'mvp.audit.confirm'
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
  constructor(private readonly db: DatabaseService) {}

  async reserve(
    principal: AuthPrincipal,
    key: string,
    intent: MvpIntentTerms,
  ): Promise<MvpIntentReservation> {
    this.validateKey(key);
    const client = await this.db.getClient();
    try {
      await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      await client.query("SET LOCAL lock_timeout = '3s'");
      await authorizeFinancialWrite(client, principal.userId, principal);
      const result = await client.query<{ intent: MvpIntentReservationRow }>(
        `SELECT public.reserve_mvp_write_intent($1,$2,$3,$4,$5,$6,$7,$8::pg_catalog.text[],$9::pg_catalog.jsonb) AS intent`,
        [
          principal.userId,
          this.family(principal),
          this.method(principal),
          key.toLowerCase(),
          intent.operation,
          intent.targetId,
          intent.requestHash,
          intent.compatibleHashes ?? [intent.requestHash],
          JSON.stringify(intent.terms),
        ],
      );
      await commitFinancialWrite(client, principal);
      const row = result.rows[0].intent;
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
      await client.query('ROLLBACK').catch(() => undefined);
      throw this.mapError(error);
    } finally {
      client.release();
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
       WHERE user_id = $1 AND idempotency_key = $2 FOR UPDATE`,
      [principal.userId, key.toLowerCase()],
    );
    const row = receipt.rows[0];
    if (row && compatibleHashes.includes(row.request_hash)) return row.response;
    throw new ServiceUnavailableException({
      code: 'INTENT_RECEIPT_INCONCLUSIVE',
      message: 'The intent is committed but its canonical receipt is unavailable',
    });
  }

  async list(principal: AuthPrincipal): Promise<MvpPendingIntent[]> {
    try {
      const result = await this.db.query<{ intent: MvpPendingIntent }>(
        `SELECT public.list_mvp_write_intents($1,$2,$3) AS intent`,
        [principal.userId, this.family(principal), this.method(principal)],
      );
      return result.rows.map(({ intent }) => intent);
    } catch (error) {
      throw this.mapError(error);
    }
  }

  async close(principal: AuthPrincipal, key: string) {
    return this.terminalCommand(
      principal,
      key,
      'SELECT public.close_mvp_write_intent($1,$2,$3,$4) AS outcome',
    );
  }

  async acknowledge(principal: AuthPrincipal, key: string) {
    this.validateKey(key);
    const client = await this.db.getClient();
    try {
      await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      await client.query("SET LOCAL lock_timeout = '3s'");
      await authorizeFinancialWrite(client, principal.userId, principal);
      await client.query(
        'SELECT public.acknowledge_mvp_write_intent($1,$2,$3,$4)',
        [principal.userId, this.family(principal), this.method(principal), key.toLowerCase()],
      );
      await commitFinancialWrite(client, principal);
      return { acknowledged: true };
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw this.mapError(error);
    } finally {
      client.release();
    }
  }

  private async terminalCommand(principal: AuthPrincipal, key: string, sql: string) {
    this.validateKey(key);
    const client = await this.db.getClient();
    try {
      await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      await client.query("SET LOCAL lock_timeout = '3s'");
      await authorizeFinancialWrite(client, principal.userId, principal);
      const result = await client.query<{ outcome: { status: string } }>(sql, [
        principal.userId,
        this.family(principal),
        this.method(principal),
        key.toLowerCase(),
      ]);
      await commitFinancialWrite(client, principal);
      return result.rows[0].outcome;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw this.mapError(error);
    } finally {
      client.release();
    }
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
    if (!isUUID(key)) throw new BadRequestException('Idempotency-Key must be a UUID');
  }

  private mapError(error: unknown): unknown {
    const { constraint, code } = error as { constraint?: string; code?: string };
    switch (constraint) {
      case 'mvp_intent_reconciliation_required':
        return new ServiceUnavailableException({
          code: 'RESTORE_RECONCILIATION_REQUIRED',
          message: 'Financial actions remain blocked until restore reconciliation is complete',
        });
      case 'mvp_intent_reservation_required':
        return new ConflictException({ code: 'INTENT_RESERVATION_REQUIRED' });
      case 'mvp_intent_expired':
        return new ConflictException({ code: 'INTENT_RESUBMISSION_EXPIRED' });
      case 'mvp_intent_closed_no_effect':
        return new ConflictException({ code: 'INTENT_CLOSED_NO_EFFECT' });
      case 'mvp_intent_receipt_inconclusive':
        return new ServiceUnavailableException({ code: 'INTENT_RECEIPT_INCONCLUSIVE' });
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
