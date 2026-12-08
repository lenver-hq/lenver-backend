import { ConflictException, ServiceUnavailableException } from '@nestjs/common';
import type { PoolClient } from 'pg';
import type { IdentityDatabaseService } from '../../common/database/database.service';
import type { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';
import type { AuthPrincipal } from './auth.types';
import { identitySqlWriter, type IdentityWrite } from './identity-sql-writer';

type Query = Pick<IdentityDatabaseService, 'query'>;
export type IdentityWitnessRow = {
  user_id: string;
  operation_ref: string;
  request_ref: string;
  effect_ref: string;
};

export class IdentityRecoveryWitness {
  readonly operationRef: string;
  private readonly requestRef: string;

  constructor(
    private readonly evidence: RecoveryWriterEvidenceService,
    operation: string,
    key: unknown,
    terms: unknown,
    private readonly principal?: AuthPrincipal,
  ) {
    this.operationRef = evidence.operationReference(operation, key);
    this.requestRef = evidence.operationReference('auth.authority_request', terms);
  }

  async read(db: Query, userId?: string): Promise<IdentityWitnessRow | undefined> {
    const { rows: [row] } = await db.query<IdentityWitnessRow>(
      `SELECT user_id, operation_ref, request_ref, effect_ref FROM public.identity_recovery_receipts
       WHERE operation_ref = $1 AND ($2::uuid IS NULL OR user_id = $2)`,
      [this.operationRef, userId ?? null],
    );
    if (row && row.request_ref !== this.requestRef)
      throw new ConflictException({ code: 'IDEMPOTENCY_CONFLICT' });
    return row;
  }

  async reserve(client: PoolClient, userId: string, existing?: IdentityWitnessRow): Promise<IdentityWrite> {
    const covered = await this.evidence.reserve(
      this.operationRef, userId, this.requestRef, Boolean(existing), client,
    );
    if (!covered)
      throw new ServiceUnavailableException({ code: 'RECOVERY_EVIDENCE_INCONCLUSIVE' });
    return identitySqlWriter(this.evidence, client, this.operationRef, userId, this.requestRef, this.principal);
  }

  async record(client: PoolClient, userId: string, effect: unknown): Promise<IdentityWitnessRow> {
    const effectRef = this.evidence.operationReference('auth.authority_effect', effect);
    await identitySqlWriter(this.evidence, client, this.operationRef, userId, this.requestRef, this.principal)(
      ['record_witness', effectRef],
    );
    return { user_id: userId, operation_ref: this.operationRef, request_ref: this.requestRef, effect_ref: effectRef };
  }

  isConfirmed(row: IdentityWitnessRow): Promise<boolean> {
    return this.evidence.hasEffect(row.operation_ref, row.user_id, row.request_ref);
  }

  matchesEffect(row: IdentityWitnessRow, effect: unknown): boolean {
    return row.effect_ref === this.evidence.operationReference(
      'auth.authority_effect',
      effect,
    );
  }

  async confirm(row?: IdentityWitnessRow): Promise<void> {
    if (row) await this.evidence.confirm(
      row.operation_ref,
      row.user_id,
      row.request_ref,
      row.effect_ref,
      { operationRef: row.operation_ref, effectRef: row.effect_ref },
    );
  }
}
