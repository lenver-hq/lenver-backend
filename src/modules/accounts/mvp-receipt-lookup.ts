import {
  beginAuthorizedTransaction,
  commitTransaction,
  releaseTransactionClient,
  rollbackTransaction,
} from '../../common/database/recovery-epoch-context';
import {
  ConflictException,
  HttpException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import type { DatabaseService } from '../../common/database/database.service';
import type { AuthPrincipal } from '../auth/auth.types';
import { lockHolder, sessionAuthority } from '../auth/session-authority';

export async function lookupMvpReceipt<Receipt>(
  db: DatabaseService,
  principal: AuthPrincipal | undefined,
  holder: string,
  key: string,
  hashes: readonly string[],
): Promise<Receipt | null> {
  if (!principal || principal.userId !== holder)
    throw new UnauthorizedException();
  const client = await db.getClient();
  try {
    await beginAuthorizedTransaction(
      client,
      'BEGIN ISOLATION LEVEL READ COMMITTED',
    );
    await client.query("SET LOCAL lock_timeout = '3s'");
    await lockHolder(client, holder);
    await sessionAuthority(client, principal, true);
    const {
      rows: [row],
    } = await client.query<{ request_hash: string; response: Receipt }>(
      'SELECT request_hash, response FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $2',
      [holder, key],
    );
    if (row && !hashes.includes(row.request_hash)) {
      throw new ConflictException({
        code: 'IDEMPOTENCY_CONFLICT',
        message: 'The original outcome could not be confirmed',
      });
    }
    await sessionAuthority(client, principal, true);
    await commitTransaction(client);
    return row?.response ?? null;
  } catch (error) {
    await rollbackTransaction(client);
    if (error instanceof HttpException) throw error;
    throw new ServiceUnavailableException(
      'Receipt lookup temporarily unavailable',
    );
  } finally {
    releaseTransactionClient(client);
  }
}
