import {
  assertRecoveryFenceActive,
  commitTransaction,
  recoveryEpochContext,
} from '../../common/database/recovery-epoch-context';
import {
  ForbiddenException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import type { PoolClient } from 'pg';
import type { DatabaseService } from '../../common/database/database.service';
import type { AuthPrincipal } from './auth.types';

export function lockHolder(client: PoolClient, userId: string) {
  return client.query('SELECT public.lenver_lock_holder($1)', [userId]);
}

export async function sessionAuthority(
  db: Pick<DatabaseService, 'query'>,
  principal: AuthPrincipal,
  financial = false,
) {
  const epoch = recoveryEpochContext.getStore()?.epoch;
  if (
    (epoch !== undefined && epoch !== principal.authorityEpoch) ||
    !principal.familyId ||
    !principal.expiresAt ||
    principal.expiresAt <= Date.now()
  ) {
    throw new UnauthorizedException();
  }

  const result = await db
    .query<{
      email: string | null;
      passwordVerified: boolean;
      hasPassword: boolean;
      hasApple: boolean;
      financialAccess: boolean;
    }>(
      `SELECT email, password_verified AS "passwordVerified", has_password AS "hasPassword",
            has_apple AS "hasApple", financial_access AS "financialAccess"
         FROM public.lenver_session_authority($1, $2, $3)`,
      [principal.userId, principal.familyId, principal.authMethod],
    )
    .catch(() => {
      throw new ServiceUnavailableException(
        'Session authority temporarily unavailable',
      );
    });
  const authority = result.rows[0];
  if (!authority) throw new UnauthorizedException();
  if (financial && !authority.financialAccess) {
    throw new ForbiddenException({ code: 'EMAIL_VERIFICATION_REQUIRED' });
  }
  return { ...authority, authMethod: principal.authMethod };
}

export async function authorizeFinancialWrite(
  client: PoolClient,
  userId: string,
  principal?: AuthPrincipal,
): Promise<void> {
  if (principal && principal.userId !== userId) throw new ForbiddenException();
  await lockHolder(client, userId);
  if (principal) await sessionAuthority(client, principal, true);
}

export async function commitFinancialWrite(
  client: PoolClient,
  principal?: AuthPrincipal,
) {
  if (principal) await sessionAuthority(client, principal, true);
  assertRecoveryFenceActive();
  await commitTransaction(client);
}
