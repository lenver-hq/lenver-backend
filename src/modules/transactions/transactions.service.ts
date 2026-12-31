import {
  beginAuthorizedTransaction,
  releaseTransactionClient,
  rollbackTransaction,
  transactionStateIsUncertain,
} from '../../common/database/recovery-epoch-context';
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
import { retryDeadlockedOperation } from '../../common/database/deadlock-retry';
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
import { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';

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
    private readonly writeIntents: MvpWriteIntentService = new MvpWriteIntentService(
      db,
    ),
    private readonly recoveryEvidence: RecoveryWriterEvidenceService = new RecoveryWriterEvidenceService(),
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
    const operationRef = `mvp.transactions.register:${key}`;

    if (receiptOnly) {
      return lookupMvpReceipt<MvpTransactionReceipt>(
        this.db,
        principal,
        userId,
        key,
        [hash, legacyHash],
      );
    }
    const evidenceCovered = await this.reserveMvpEvidence(
      operationRef,
      userId,
      key,
      hash,
      [hash, legacyHash],
    );
    return retryDeadlockedOperation(async (stopRetrying) => {
      const client = await this.db.getClient();
      let committed = false;
      let commitAttempted = false;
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
          response: MvpTransactionReceipt;
        }>(
          'SELECT request_hash, response FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $2',
          [userId, key],
        );
        const commitAndConfirm = async (response: MvpTransactionReceipt) => {
          commitAttempted = true;
          await commitFinancialWrite(client, principal);
          committed = true;
          stopRetrying();
          if (!evidenceCovered) return response;
          const previousRevision = (BigInt(response.revision) - 1n).toString();
          await this.recoveryEvidence.confirm(
            operationRef,
            userId,
            hash,
            {
              id: response.id,
              accountId: response.accountId,
              type: response.type,
              amountMinor: response.amountMinor,
              currency: response.currency,
              description: response.description,
              occurredAt: response.occurredAt,
              previousRevision,
              revision: response.revision,
            },
            response,
            { previousRevision, revision: response.revision },
          );
          return response;
        };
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
          return await commitAndConfirm(receipt.response);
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
          return await commitAndConfirm(completed);
        }

        const { rowCount } = await client.query(
          "SELECT 1 FROM public.accounts WHERE user_id = $1 AND id = $2 AND currency = 'BRL'",
          [userId, accountId],
        );
        if (!rowCount) throw new NotFoundException('Account not found');

        // The trigger checks coverage and expected revision under lock, and advances
        // the account revision. The deferred constraint requires this receipt at commit.
        const transactionId = randomUUID();
        const transactionRow = {
          id: transactionId,
          user_id: userId,
          account_id: accountId,
          category_id: null,
          type: dto.type,
          amount_minor: dto.amountMinor,
          currency: dto.currency,
          description: dto.description ?? null,
          occurred_at: dto.occurredAt,
          mvp_write_key: key,
          mvp_revision: (revision + 1n).toString(),
        };
        const attestation =
          await this.recoveryEvidence.authorizeFinancialMutation(
            client,
            operationRef,
            userId,
            hash,
            transactionRow,
            principal?.familyId,
            principal?.authMethod,
          );
        const {
          rows: [response],
        } = await client.query<MvpTransactionReceipt>(
          `SELECT id, account_id AS "accountId", type, amount_minor::pg_catalog.text AS "amountMinor",
           currency, description, mvp_revision::pg_catalog.text AS revision,
           to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "occurredAt",
           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "createdAt"
           FROM public.insert_authorized_transaction($1,$2,$3,$4::pg_catalog.jsonb,$5,$6,$7,$8,$9)`,
          [
            operationRef,
            userId,
            hash,
            JSON.stringify(transactionRow),
            principal?.familyId ?? null,
            principal?.authMethod ?? null,
            attestation.termsDigest,
            attestation.expires,
            attestation.mac,
          ],
        );
        await this.recoveryEvidence.applyFinanceCommand(
          client,
          principal,
          operationRef,
          userId,
          hash,
          'receipt',
          [randomUUID(), response],
        );
        return await commitAndConfirm(response);
      } catch (error) {
        if (!committed) await rollbackTransaction(client);
        if (commitAttempted && transactionStateIsUncertain(client))
          stopRetrying();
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
        releaseTransactionClient(client);
      }
    });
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
    const operationRef = `transactions.create:${idempotencyKey}`;

    return retryDeadlockedOperation(async (stopRetrying) => {
      const client = await this.db.getClient();
      let committed = false;
      let commitAttempted = false;

      try {
        await beginAuthorizedTransaction(client);
        await authorizeFinancialWrite(client, userId, principal);

        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [
          `${userId}:${idempotencyKey.toLowerCase()}`,
        ]);

        const idempotencyResult = await client.query<IdempotencyKeyRow>(
          `
            SELECT response, request_hash
            FROM public.idempotency_keys
            WHERE user_id = $1 AND idempotency_key = $2
          `,
          [userId, idempotencyKey],
        );

        const existingIdempotencyKey = idempotencyResult.rows[0];
        if (
          existingIdempotencyKey &&
          !requestHashes.includes(existingIdempotencyKey.request_hash)
        ) {
          throw new ConflictException(
            'Idempotency key was already used with a different request',
          );
        }
        const requestHash =
          existingIdempotencyKey?.request_hash ?? requestHashes[0];
        const evidenceCovered = await this.recoveryEvidence.reserve(
          operationRef,
          userId,
          requestHash,
          Boolean(existingIdempotencyKey),
        );
        const commitAndConfirm = async (response: TransactionResponseDto) => {
          commitAttempted = true;
          await commitFinancialWrite(client, principal);
          committed = true;
          stopRetrying();
          if (!evidenceCovered) return response;
          await this.recoveryEvidence.confirm(
            operationRef,
            userId,
            requestHash,
            {
              id: response.id,
              accountId: response.accountId,
              categoryId: response.categoryId ?? null,
              type: response.type,
              amountMinor: response.amountMinor,
              currency: response.currency,
              description: response.description ?? null,
              occurredAt: response.occurredAt,
            },
            response,
          );
          return response;
        };

        if (existingIdempotencyKey) {
          return await commitAndConfirm(
            TransactionResponseDto.fromStoredResponse(
              existingIdempotencyKey.response,
            ),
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
          return await commitAndConfirm(completed);
        }

        const accountResult = await client.query<AccountRow>(
          `
          SELECT currency
          FROM public.accounts
          WHERE user_id = $1 AND id = $2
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
          // Composite foreign keys recheck ownership and currency; the finance role remains read-only.
          const categoryResult = await client.query(
            `
            SELECT 1
            FROM public.categories
            WHERE user_id = $1 AND id = $2
            `,
            [userId, dto.categoryId],
          );
          if (!categoryResult.rows[0]) {
            throw new NotFoundException('Category not found');
          }
        }

        const transactionRow = {
          id: randomUUID(),
          user_id: userId,
          account_id: dto.accountId,
          category_id: dto.categoryId ?? null,
          type: dto.type,
          amount_minor: dto.amountMinor,
          currency: dto.currency,
          description: dto.description ?? null,
          occurred_at: dto.occurredAt,
          mvp_write_key: null,
          mvp_revision: null,
        };
        const attestation =
          await this.recoveryEvidence.authorizeFinancialMutation(
            client,
            operationRef,
            userId,
            requestHash,
            transactionRow,
            principal?.familyId,
            principal?.authMethod,
          );
        const transactionResult =
          await client.query<TransactionPersistenceRecord>(
            `SELECT id, account_id, category_id, type,
             amount_minor::pg_catalog.text AS amount_minor, currency, description,
             to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS occurred_at,
             to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
           FROM public.insert_authorized_transaction($1,$2,$3,$4::pg_catalog.jsonb,$5,$6,$7,$8,$9)`,
            [
              operationRef,
              userId,
              requestHash,
              JSON.stringify(transactionRow),
              principal?.familyId ?? null,
              principal?.authMethod ?? null,
              attestation.termsDigest,
              attestation.expires,
              attestation.mac,
            ],
          );

        const response = TransactionResponseDto.fromPersistence(
          transactionResult.rows[0],
        );

        return await commitAndConfirm(response);
      } catch (error) {
        if (!committed) await rollbackTransaction(client);
        if (commitAttempted && transactionStateIsUncertain(client))
          stopRetrying();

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
        releaseTransactionClient(client);
      }
    });
  }

  async lookupLegacyReceipt(
    dto: CreateTransactionDto,
    key: string,
    userId: string,
    principal: AuthPrincipal,
  ): Promise<TransactionResponseDto | null> {
    if (!isUUID(key))
      throw new BadRequestException('Idempotency key must be a UUID');
    const response = await lookupMvpReceipt<
      TransactionPersistenceRecord | TransactionResponseDto
    >(
      this.db,
      principal,
      userId,
      key.toLowerCase(),
      this.getCompatibleRequestHashes(dto),
    );
    return response
      ? TransactionResponseDto.fromStoredResponse(response)
      : null;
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
    key = key.toLowerCase();
    return this.writeIntents.reserve(
      principal,
      key,
      {
        operation: 'mvp.transactions.register',
        targetId: accountId,
        requestHash: hash,
        compatibleHashes: [hash, legacyHash],
        terms: dto,
      },
      (client, existingReceipt) =>
        this.recoveryEvidence.reserve(
          `mvp.transactions.register:${key}`,
          userId,
          hash,
          existingReceipt,
          client,
        ),
    );
  }

  private async reserveMvpEvidence(
    operationRef: string,
    userId: string,
    key: string,
    requestHash: string,
    compatibleHashes: string[],
  ): Promise<boolean> {
    const existing = await this.db.query<{ request_hash: string }>(
      `SELECT request_hash FROM public.idempotency_keys
       WHERE user_id = $1 AND idempotency_key = $2`,
      [userId, key],
    );
    if (
      existing.rows[0] &&
      !compatibleHashes.includes(existing.rows[0].request_hash)
    ) {
      throw new ConflictException({ code: 'IDEMPOTENCY_CONFLICT' });
    }
    return this.recoveryEvidence.reserve(
      operationRef,
      userId,
      requestHash,
      Boolean(existing.rowCount),
    );
  }

  async reserveLegacy(
    dto: CreateTransactionDto,
    idempotencyKey: string,
    principal: AuthPrincipal,
  ): Promise<MvpIntentReservation> {
    if (!isUUID(idempotencyKey))
      throw new BadRequestException('Idempotency key must be a UUID');
    const compatibleHashes = this.getCompatibleRequestHashes(dto);
    const key = idempotencyKey.toLowerCase();
    return this.writeIntents.reserve(
      principal,
      key,
      {
        operation: 'transactions.create',
        targetId: dto.accountId.toLowerCase(),
        requestHash: compatibleHashes[0],
        compatibleHashes,
        terms: dto,
      },
      (client, existingReceipt) =>
        this.recoveryEvidence.reserve(
          `transactions.create:${key}`,
          principal.userId,
          compatibleHashes[0],
          existingReceipt,
          client,
        ),
    );
  }

  private mvpHashes(dto: MvpTransactionDto, userId: string) {
    const accountId = dto.accountId.toLowerCase();
    const hash = createHash('sha256')
      .update(
        JSON.stringify([
          'mvp.transactions.register',
          1,
          userId,
          accountId,
          dto.expectedRevision,
          dto.type,
          dto.amountMinor,
          dto.currency,
          dto.description ?? null,
          dto.occurredAt,
          dto.clientMutationId.toLowerCase(),
        ]),
      )
      .digest('hex');
    const legacyHash = createHash('sha256')
      .update(
        JSON.stringify([
          'mvp.transactions.register',
          1,
          userId,
          accountId,
          dto.expectedRevision,
          dto.type,
          Number(dto.amountMinor),
          dto.currency,
          dto.description ?? null,
          dto.occurredAt,
          dto.clientMutationId.toLowerCase(),
        ]),
      )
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
