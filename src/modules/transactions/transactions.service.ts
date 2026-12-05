import { lookupMvpReceipt } from '../accounts/mvp-receipt-lookup';
import {
  authorizeFinancialWrite,
  commitFinancialWrite,
} from '../auth/session-authority';
import type { AuthPrincipal } from '../auth/auth.types';
import {
  BadRequestException,
  ConflictException,
  HttpException,
  Injectable,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { createHash, randomUUID } from 'crypto';
import { isUUID } from 'class-validator';
import { DatabaseService } from '../../common/database/database.service';
import {
  MvpWriteIntentService,
  type MvpIntentReservation,
} from '../accounts/mvp-write-intent.service';
import {
  MvpTransactionDto,
  MvpTransactionReceipt,
} from './dto/mvp-transaction.dto';
import {
  CreateTransactionDto,
  TransactionType,
} from './dto/create-transaction.dto';
import {
  TransactionPersistenceRecord,
  TransactionResponseDto,
} from './dto/transaction-response.dto';

interface IdempotencyKeyRow {
  response: TransactionPersistenceRecord | TransactionResponseDto;
  request_hash: string;
}

interface AccountRow {
  currency: string;
}

@Injectable()
export class TransactionsService {
  constructor(
    private readonly db: DatabaseService,
    private readonly writeIntents: MvpWriteIntentService =
      new MvpWriteIntentService(db),
  ) {}

  async registerMvp(
    dto: MvpTransactionDto,
    key: string,
    userId: string,
    principal?: AuthPrincipal,
  ): Promise<MvpTransactionReceipt>;
  async registerMvp(
    dto: MvpTransactionDto,
    key: string,
    userId: string,
    principal: AuthPrincipal,
    receiptOnly: true,
  ): Promise<MvpTransactionReceipt | null>;
  async registerMvp(
    dto: MvpTransactionDto,
    key: string,
    userId: string,
    principal?: AuthPrincipal,
    receiptOnly = false,
  ): Promise<MvpTransactionReceipt | null> {
    if (!isUUID(key)) {
      throw new BadRequestException('Idempotency-Key must be a UUID');
    }
    const revision = BigInt(dto.expectedRevision);
    if (revision >= (1n << 63n) - 1n) {
      throw new BadRequestException('Invalid expected revision');
    }
    key = key.toLowerCase();
    const { accountId, hash, legacyHash } = this.mvpHashes(dto, userId);

    if (receiptOnly) {
      return lookupMvpReceipt<MvpTransactionReceipt>(
        this.db,
        principal,
        userId,
        key,
        [hash, legacyHash],
      );
    }
    const client = await this.db.getClient();
    try {
      await client.query('BEGIN');
      await client.query("SET LOCAL lock_timeout = '3s'");
      await authorizeFinancialWrite(client, userId, principal);
      await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [
        `${userId}:${key}`,
      ]);
      const {
        rows: [receipt],
      } = await client.query<{
        request_hash: string;
        response: MvpTransactionReceipt;
      }>(
        'SELECT request_hash, response FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $2 FOR UPDATE',
        [userId, key],
      );
      if (receipt) {
        if (
          receipt.request_hash !== hash &&
          receipt.request_hash !== legacyHash
        ) {
          throw new ConflictException({
            statusCode: 409,
            code: 'IDEMPOTENCY_CONFLICT',
            message: 'Idempotency key already used for another request',
          });
        }
        await commitFinancialWrite(client, principal);
        return receipt.response;
      }

      const completed = await this.writeIntents.claim<MvpTransactionReceipt>(
        client,
        principal,
        key,
        {
          operation: 'mvp.transactions.register',
          targetId: accountId,
          requestHash: hash,
          compatibleHashes: [hash, legacyHash],
          terms: dto,
        },
      );
      if (completed) {
        await commitFinancialWrite(client, principal);
        return completed;
      }

      const { rowCount } = await client.query(
        "SELECT 1 FROM public.accounts WHERE user_id = $1 AND id = $2 AND currency = 'BRL' FOR NO KEY UPDATE",
        [userId, accountId],
      );
      if (!rowCount) throw new NotFoundException('Account not found');

      // The trigger checks coverage and expected revision under lock, and advances
      // the account revision. The deferred constraint requires this receipt at commit.
      const {
        rows: [response],
      } = await client.query<MvpTransactionReceipt>(
        `INSERT INTO public.transactions (id, user_id, account_id, type, amount_minor,
            currency, description, occurred_at, mvp_write_key, mvp_revision)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id, account_id AS "accountId", type, amount_minor::pg_catalog.text AS "amountMinor",
           currency, description, mvp_revision::pg_catalog.text AS revision,
           to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "occurredAt",
           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "createdAt"`,
        [
          randomUUID(),
          userId,
          accountId,
          dto.type,
          dto.amountMinor,
          dto.currency,
          dto.description ?? null,
          dto.occurredAt,
          key,
          (revision + 1n).toString(),
        ],
      );
      await client.query(
        `INSERT INTO public.idempotency_keys (id, user_id, idempotency_key, request_hash, response)
         VALUES ($1, $2, $3, $4, $5::pg_catalog.jsonb)`,
        [randomUUID(), userId, key, hash, JSON.stringify(response)],
      );
      await commitFinancialWrite(client, principal);
      return response;
    } catch (error) {
      await client.query('ROLLBACK');
      const { code, constraint } = error as {
        code?: string;
        constraint?: string;
      };
      if (constraint === 'mvp_transaction_stale_revision') {
        throw new ConflictException({
          statusCode: 409,
          code: 'STALE_REVISION',
          message: 'Account revision changed',
        });
      }
      if (constraint === 'mvp_base_suspended') {
        throw new ConflictException({
          statusCode: 409,
          code: 'BASE_SUSPENDED',
          message: 'The opening balance is under review',
        });
      }
      if (constraint === 'mvp_transaction_base_required') {
        throw new ConflictException({
          statusCode: 409,
          code: 'BASE_REQUIRED',
          message: 'A confirmed base is required',
        });
      }
      if (
        constraint === 'mvp_transaction_coverage' ||
        code === '22008' ||
        code === '22007' ||
        code === '22009'
      ) {
        throw new BadRequestException(
          'Occurrence must be within the confirmed coverage and in the past or present',
        );
      }
      if (code === '55P03') {
        throw new ServiceUnavailableException(
          'Registration temporarily unavailable',
        );
      }
      throw error;
    } finally {
      client.release();
    }
  }

  async createTransaction(
    dto: CreateTransactionDto,
    idempotencyKey: string,
    userId: string,
    principal?: AuthPrincipal,
  ): Promise<TransactionResponseDto> {
    if (!idempotencyKey) {
      throw new BadRequestException('Idempotency key required');
    }

    if (!isUUID(idempotencyKey)) {
      throw new BadRequestException('Idempotency key must be a UUID');
    }
    idempotencyKey = idempotencyKey.toLowerCase();

    const requestHashes = this.getCompatibleRequestHashes(dto);

    const client = await this.db.getClient();

    try {
      await client.query('BEGIN');
      await authorizeFinancialWrite(client, userId, principal);

      await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [
        `${userId}:${idempotencyKey.toLowerCase()}`,
      ]);

      const idempotencyResult = await client.query<IdempotencyKeyRow>(
        `
            SELECT response, request_hash
            FROM public.idempotency_keys
            WHERE user_id = $1 AND idempotency_key = $2
            FOR UPDATE
          `,
        [userId, idempotencyKey],
      );

      const existingIdempotencyKey = idempotencyResult.rows[0];

      if (existingIdempotencyKey) {
        if (!requestHashes.includes(existingIdempotencyKey.request_hash)) {
          throw new ConflictException(
            'Idempotency key was already used with a different request',
          );
        }

        await commitFinancialWrite(client, principal);

        return TransactionResponseDto.fromStoredResponse(
          existingIdempotencyKey.response,
        );
      }

      const completed = await this.writeIntents.claim<TransactionResponseDto>(
        client,
        principal,
        idempotencyKey,
        {
          operation: 'transactions.create',
          targetId: dto.accountId.toLowerCase(),
          requestHash: requestHashes[0],
          compatibleHashes: requestHashes,
          terms: dto,
        },
      );
      if (completed) {
        await commitFinancialWrite(client, principal);
        return completed;
      }

      const accountResult = await client.query<AccountRow>(
        `
          SELECT currency
          FROM public.accounts
          WHERE user_id = $1 AND id = $2
          FOR KEY SHARE
        `,
        [userId, dto.accountId],
      );
      const account = accountResult.rows[0];
      if (!account) {
        throw new NotFoundException('Account not found');
      }
      if (account.currency !== dto.currency) {
        throw new BadRequestException(
          'Transaction currency must match account currency',
        );
      }

      if (dto.categoryId) {
        const categoryResult = await client.query(
          `
            SELECT 1
            FROM public.categories
            WHERE user_id = $1 AND id = $2
            FOR KEY SHARE
          `,
          [userId, dto.categoryId],
        );
        if (!categoryResult.rows[0]) {
          throw new NotFoundException('Category not found');
        }
      }

      const transactionResult =
        await client.query<TransactionPersistenceRecord>(
          `
            INSERT INTO public.transactions (
              id,
              user_id,
              account_id,
              category_id,
              type,
              amount_minor,
              currency,
              description,
              occurred_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            RETURNING id, account_id, category_id, type, amount_minor::pg_catalog.text AS amount_minor,
              currency, description,
              to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS occurred_at,
              to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
          `,
          [
            randomUUID(),
            userId,
            dto.accountId,
            dto.categoryId ?? null,
            dto.type,
            dto.amountMinor,
            dto.currency,
            dto.description ?? null,
            dto.occurredAt,
          ],
        );

      const response = TransactionResponseDto.fromPersistence(
        transactionResult.rows[0],
      );

      await client.query(
        `
            INSERT INTO public.idempotency_keys (
              id,
              user_id,
              idempotency_key,
              request_hash,
              response
            )
            VALUES ($1, $2, $3, $4, $5::pg_catalog.jsonb)
          `,
        [
          randomUUID(),
          userId,
          idempotencyKey,
          requestHashes[0],
          JSON.stringify(response),
        ],
      );

      await commitFinancialWrite(client, principal);

      return response;
    } catch (error) {
      await client.query('ROLLBACK');

      if (error instanceof HttpException) {
        throw error;
      }

      const databaseError = error as { code?: string };

      if (databaseError.code === '23505') {
        throw new ConflictException();
      }

      if (databaseError.code === '23514' || databaseError.code === '22P02') {
        throw new BadRequestException();
      }

      throw error;
    } finally {
      client.release();
    }
  }

  async lookupLegacyReceipt(
    dto: CreateTransactionDto,
    key: string,
    userId: string,
    principal: AuthPrincipal,
  ): Promise<TransactionResponseDto | null> {
    if (!isUUID(key)) throw new BadRequestException('Idempotency key must be a UUID');
    const response = await lookupMvpReceipt<
      TransactionPersistenceRecord | TransactionResponseDto
    >(this.db, principal, userId, key.toLowerCase(), this.getCompatibleRequestHashes(dto));
    return response ? TransactionResponseDto.fromStoredResponse(response) : null;
  }

  private getRequestHash(
    dto: CreateTransactionDto,
    type: string = dto.type,
    amountMinor: string | number = dto.amountMinor,
  ): string {
    return createHash('sha256')
      .update(
        JSON.stringify({
          accountId: dto.accountId,
          categoryId: dto.categoryId ?? null,
          type,
          amountMinor,
          currency: dto.currency,
          description: dto.description ?? null,
          occurredAt: dto.occurredAt,
          clientMutationId: dto.clientMutationId,
        }),
      )
      .digest('hex');
  }

  async reserveMvp(
    dto: MvpTransactionDto,
    key: string,
    userId: string,
    principal: AuthPrincipal,
  ): Promise<MvpIntentReservation> {
    if (!isUUID(key))
      throw new BadRequestException('Idempotency-Key must be a UUID');
    if (BigInt(dto.expectedRevision) >= (1n << 63n) - 1n)
      throw new BadRequestException('Invalid expected revision');
    const { accountId, hash, legacyHash } = this.mvpHashes(dto, userId);
    return this.writeIntents.reserve(principal, key.toLowerCase(), {
      operation: 'mvp.transactions.register',
      targetId: accountId,
      requestHash: hash,
      compatibleHashes: [hash, legacyHash],
      terms: dto,
    });
  }

  async reserveLegacy(
    dto: CreateTransactionDto,
    idempotencyKey: string,
    principal: AuthPrincipal,
  ): Promise<MvpIntentReservation> {
    if (!isUUID(idempotencyKey))
      throw new BadRequestException('Idempotency key must be a UUID');
    const compatibleHashes = this.getCompatibleRequestHashes(dto);
    return this.writeIntents.reserve(principal, idempotencyKey.toLowerCase(), {
      operation: 'transactions.create',
      targetId: dto.accountId.toLowerCase(),
      requestHash: compatibleHashes[0],
      compatibleHashes,
      terms: dto,
    });
  }

  private mvpHashes(dto: MvpTransactionDto, userId: string) {
    const accountId = dto.accountId.toLowerCase();
    const hash = createHash('sha256')
      .update(JSON.stringify([
        'mvp.transactions.register', 1, userId, accountId, dto.expectedRevision,
        dto.type, dto.amountMinor, dto.currency, dto.description ?? null,
        dto.occurredAt, dto.clientMutationId.toLowerCase(),
      ]))
      .digest('hex');
    const legacyHash = createHash('sha256')
      .update(JSON.stringify([
        'mvp.transactions.register', 1, userId, accountId, dto.expectedRevision,
        dto.type, Number(dto.amountMinor), dto.currency, dto.description ?? null,
        dto.occurredAt, dto.clientMutationId.toLowerCase(),
      ]))
      .digest('hex');
    return { accountId, hash, legacyHash };
  }

  private getCompatibleRequestHashes(dto: CreateTransactionDto): string[] {
    const hashes = [this.getRequestHash(dto)];
    const legacyType =
      dto.type === TransactionType.EXPENSE
        ? 'debit'
        : dto.type === TransactionType.INCOME
          ? 'credit'
          : undefined;

    if (legacyType) hashes.push(this.getRequestHash(dto, legacyType));

    const numericMinor = Number(dto.amountMinor);
    if (Number.isSafeInteger(numericMinor)) {
      hashes.push(this.getRequestHash(dto, dto.type, numericMinor));
      if (legacyType)
        hashes.push(this.getRequestHash(dto, legacyType, numericMinor));
    }
    return hashes;
  }
}
