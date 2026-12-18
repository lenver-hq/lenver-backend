import { recoveryReleaseParameters } from './recovery-reopen';
import { createPublicKey } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { RECOVERY_CUSTODY, VerifiedRecoveryCustody } from './recovery-custody';
import {
  CustodyRecoveryEpochAuthority,
  RECOVERY_FENCE,
  type RecoveryFenceReader,
} from './recovery-custody-authority';
import {
  RECOVERY_EPOCH_AUTHORITY,
  RecoveryEpochService,
} from './recovery-epoch';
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
    { provide: RECOVERY_CUSTODY, useValue: null },
    { provide: RECOVERY_FENCE, useValue: null },
    {
      provide: RECOVERY_EPOCH_AUTHORITY,
      inject: [
        RECOVERY_CUSTODY,
        RECOVERY_FENCE,
        PostgresRecoveryProvenanceObserver,
        DatabaseService,
      ],
      useFactory: async (
        custody: VerifiedRecoveryCustody | null,
        fence: RecoveryFenceReader | null,
        observer: PostgresRecoveryProvenanceObserver,
        database: DatabaseService,
      ) => {
        const environmentId = process.env.LENVER_RECOVERY_ENVIRONMENT_ID;
        const keyPath = process.env.LENVER_RECOVERY_FENCE_PUBLIC_KEY_PATH;
        const expectedDestinationId =
          process.env.LENVER_RECOVERY_DATABASE_TARGET_ID;
        if (
          !custody ||
          !fence ||
          !environmentId ||
          !keyPath ||
          !expectedDestinationId
        )
          return null;
        try {
          const pem = (await readFile(keyPath, 'utf8')).trim();
          if (!pem.startsWith('-----BEGIN PUBLIC KEY-----')) return null;
          const authorityPublicKey = createPublicKey(pem);
          return new CustodyRecoveryEpochAuthority(fence, custody, {
            environmentId,
            authorityPublicKey,
            expectedDestinationId,
            currentDestination: () => observer.observe(),
            readReleasedProjection: async (grant) => {
              const { rows } = await database.query<{ released: boolean }>(
                'SELECT public.recovery_marker_released($1,$2,$3,$4,$5) AS released',
                recoveryReleaseParameters(grant),
              );
              return rows[0]?.released === true;
            },
          });
        } catch {
          return null;
        }
      },
    },
    RecoveryEpochService,
    PostgresRecoveryProvenanceObserver,
    {
      provide: RecoveryAdmissionService,
      useFactory: (
        observer: PostgresRecoveryProvenanceObserver,
        custody: VerifiedRecoveryCustody | null,
        epochs: RecoveryEpochService,
      ): Promise<RecoveryAdmissionService> =>
        createDefaultRecoveryAdmission(
          () => observer.observe(),
          custody,
          epochs,
        ),
      inject: [
        PostgresRecoveryProvenanceObserver,
        RECOVERY_CUSTODY,
        RecoveryEpochService,
      ],
    },
    {
      provide: RecoveryWriterEvidenceService,
      useFactory: (
        observer: PostgresRecoveryProvenanceObserver,
        database: DatabaseService,
        custody: VerifiedRecoveryCustody | null,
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
          custody,
        ),
      inject: [
        PostgresRecoveryProvenanceObserver,
        DatabaseService,
        RECOVERY_CUSTODY,
      ],
    },
    RecoveryAdmissionGuard,
  ],
  exports: [
    RecoveryEpochService,
    RecoveryAdmissionService,
    RecoveryAdmissionGuard,
    RecoveryWriterEvidenceService,
  ],
})
export class RecoveryModule {}
