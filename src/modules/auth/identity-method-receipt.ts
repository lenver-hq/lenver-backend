import { ConflictException } from '@nestjs/common';
import type { DatabaseService } from '../../common/database/database.service';
import type { IdentityWrite } from './identity-sql-writer';
import type { AuthPrincipal } from './auth.types';

export type IdentityMethodAction =
  'apple_link' | 'apple_unlink' | 'password_link' | 'password_unlink';

type StoredMethodReceipt = {
  action: IdentityMethodAction;
  recovery_request_ref: string | null;
};

export class IdentityMethodReceipt {
  constructor(
    readonly principal: AuthPrincipal,
    readonly operationId: string,
    readonly action: IdentityMethodAction,
    readonly requestRef: string,
  ) {}

  static async read(
    db: Pick<DatabaseService, 'query'>,
    principal: AuthPrincipal,
    operationId: string,
  ): Promise<StoredMethodReceipt | undefined> {
    const {
      rows: [receipt],
    } = await db.query<StoredMethodReceipt>(
      `SELECT action, recovery_request_ref FROM public.identity_method_receipts
       WHERE user_id = $1 AND family_id = $2 AND operation_id = $3`,
      [principal.userId, principal.familyId, operationId],
    );
    return receipt;
  }

  async exists(db: Pick<DatabaseService, 'query'>): Promise<boolean> {
    const receipt = await IdentityMethodReceipt.read(
      db,
      this.principal,
      this.operationId,
    );
    if (!receipt) return false;
    if (!receipt.recovery_request_ref && receipt.action === this.action)
      return true;
    if (
      receipt.action !== this.action ||
      receipt.recovery_request_ref !== this.requestRef
    )
      throw new ConflictException({ code: 'IDEMPOTENCY_CONFLICT' });
    return true;
  }

  async record(write: IdentityWrite): Promise<void> {
    await write(['record_method', this.principal.familyId!, this.operationId, this.action]);
  }
}
