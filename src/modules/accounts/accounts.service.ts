import {
  beginAuthorizedTransaction,
  releaseTransactionClient,
  rollbackTransaction,
  transactionStateIsUncertain,
} from '../../common/database/recovery-epoch-context';
import {
  authorizeFinancialWrite,
  commitFinancialWrite,
} from '../auth/session-authority';
import type { AuthPrincipal } from '../auth/auth.types';
import {
  BadRequestException,
  ConflictException,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';
import { isUUID } from 'class-validator';
import { createHash, randomUUID } from 'crypto';
import { DatabaseService } from '../../common/database/database.service';
import { retryDeadlockedOperation } from '../../common/database/deadlock-retry';
import { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';
import { CreateAccountDto } from './dto/create-account.dto';
import { AccountResponseDto } from './dto/account-response.dto';

interface AccountPersistenceRecord {
  id: string;
  name: string;
  currency: string;
  created_at: string;
}

@Injectable()
export class AccountsService {
  constructor(
    private readonly db: DatabaseService,
    private readonly recoveryEvidence: RecoveryWriterEvidenceService = new RecoveryWriterEvidenceService(),
  ) {}

  async listAccounts(userId: string): Promise<AccountResponseDto[]> {
    const result = await this.db.query<AccountPersistenceRecord>(
      `
        SELECT id, name, currency,
          to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
        FROM public.accounts
        WHERE user_id = $1
        ORDER BY created_at ASC, id ASC
      `,
      [userId],
    );

    return result.rows.map((account) =>
      AccountResponseDto.fromPersistence(account),
    );
  }

  async createAccount(
    dto: CreateAccountDto,
    idempotencyKey: string | undefined,
    userId: string,
    principal?: AuthPrincipal,
  ): Promise<AccountResponseDto> {
    if (!idempotencyKey || !isUUID(idempotencyKey)) {
      throw new BadRequestException({
        code: 'IDEMPOTENCY_KEY_REQUIRED',
        message: 'Idempotency-Key must be a UUID',
      });
    }
    const key = idempotencyKey.toLowerCase();
    const operationRef = `accounts.create.v2:${key}`;
    const requestHash = createHash('sha256')
      .update(
        JSON.stringify([
          'accounts.create',
          1,
          userId,
          { name: dto.name, currency: dto.currency },
        ]),
      )
      .digest('hex');
    const response = await retryDeadlockedOperation(async (stopRetrying) => {
      const client = await this.db.getClient();
      let commitAttempted = false;
      try {
        await beginAuthorizedTransaction(client);
        await authorizeFinancialWrite(client, userId, principal);
        const {
          rows: [receipt],
        } = await client.query<{
          request_hash: string;
          response: AccountResponseDto;
        }>(
          `SELECT request_hash, response FROM public.account_creation_receipts
           WHERE user_id = $1 AND idempotency_key = $2`,
          [userId, key],
        );
        if (receipt && receipt.request_hash !== requestHash) {
          throw new ConflictException({
            code: 'IDEMPOTENCY_CONFLICT',
            message:
              'Idempotency-Key was already used with different account terms',
          });
        }

        const covered = await this.recoveryEvidence.reserve(
          operationRef,
          userId,
          requestHash,
          Boolean(receipt),
          client,
        );
        if (!covered) {
          throw new ServiceUnavailableException({
            status: 'recovery_evidence_inconclusive',
            code: 'RECOVERY_EVIDENCE_INCONCLUSIVE',
          });
        }
        let result = receipt?.response;
        if (!result) {
          const {
            rows: [account],
          } =
            await this.recoveryEvidence.applyFinanceCommand<AccountResponseDto>(
              client,
              principal,
              operationRef,
              userId,
              requestHash,
              'account',
              [randomUUID(), dto.name, dto.currency],
            );
          result = account;
        }
        commitAttempted = true;
        await commitFinancialWrite(client, principal);
        return result;
      } catch (error) {
        await rollbackTransaction(client);
        if (commitAttempted && transactionStateIsUncertain(client))
          stopRetrying();
        throw error;
      } finally {
        releaseTransactionClient(client);
      }
    });
    await this.recoveryEvidence.confirm(
      operationRef,
      userId,
      requestHash,
      response,
      response,
    );
    return response;
  }
}
