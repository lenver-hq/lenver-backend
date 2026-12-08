import { ConflictException, Module } from '@nestjs/common';
import { DatabaseService } from '../../common/database/database.service';
import { DatabaseModule } from '../../common/database/database.module';
import {
  RecoveryAdmissionService,
  createDefaultRecoveryAdmission,
} from './recovery-admission';
import { RecoveryAdmissionGuard } from './recovery-admission.guard';
import { PostgresRecoveryProvenanceObserver } from './recovery-postgres-observer';
import {
  RecoveryWriterEvidenceService,
  createDefaultRecoveryWriterEvidence,
} from './recovery-writer-evidence';

@Module({
  imports: [DatabaseModule],
  providers: [
    PostgresRecoveryProvenanceObserver,
    {
      provide: RecoveryAdmissionService,
      useFactory: (
        observer: PostgresRecoveryProvenanceObserver,
      ): Promise<RecoveryAdmissionService> =>
        createDefaultRecoveryAdmission(() => observer.observe()),
      inject: [PostgresRecoveryProvenanceObserver],
    },
    {
      provide: RecoveryWriterEvidenceService,
      useFactory: (
        observer: PostgresRecoveryProvenanceObserver,
        database: DatabaseService,
      ): Promise<RecoveryWriterEvidenceService> =>
        createDefaultRecoveryWriterEvidence(
          (client) => observer.observe(client),
          async (holderId, key, requestHash, client, operation) => {
            if (operation === 'auth.logout') {
              if (!client) return false;
              const result = await client.query(
                `SELECT 1 FROM public.refresh_sessions
                 WHERE user_id = $1 AND token_hash = $2 AND revoked_at IS NOT NULL`,
                [holderId, requestHash],
              );
              return result.rowCount === 1;
            }
            if (operation === 'auth.password_change') {
              if (!client) return false;
              let request: unknown;
              try {
                request = JSON.parse(requestHash);
              } catch {
                return false;
              }
              if (
                !Array.isArray(request) ||
                request.length !== 4 ||
                request.some((part) => typeof part !== 'string')
              )
                return false;
              const [familyId, operationId, proofHash] = request as string[];
              const result = await client.query(
                `SELECT 1 FROM public.identity_password_changes
                 WHERE user_id = $1 AND family_id = $2 AND operation_id = $3
                   AND proof_hash = $4 AND committed_at IS NOT NULL`,
                [holderId, familyId, operationId, proofHash],
              );
              return result.rowCount === 1;
            }
            const query = `SELECT request_hash FROM public.idempotency_keys
              WHERE user_id = $1 AND idempotency_key = $2`;
            const values = [holderId, key];
            const result = client
              ? await client.query<{ request_hash: string }>(query, values)
              : await database.query<{ request_hash: string }>(query, values);
            const receipt = result.rows[0];
            if (receipt && receipt.request_hash !== requestHash)
              throw new ConflictException({ code: 'IDEMPOTENCY_CONFLICT' });
            return Boolean(receipt);
          },
        ),
      inject: [PostgresRecoveryProvenanceObserver, DatabaseService],
    },
    RecoveryAdmissionGuard,
  ],
  exports: [
    RecoveryAdmissionService,
    RecoveryAdmissionGuard,
    RecoveryWriterEvidenceService,
  ],
})
export class RecoveryModule {}
