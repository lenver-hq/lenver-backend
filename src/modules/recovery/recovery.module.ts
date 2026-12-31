import {
  createRemoteRecoveryProviders,
  RECOVERY_REMOTE_PROVIDERS,
} from './recovery-remote-config';
import { recoveryReleaseParameters } from './recovery-reopen';
import { constants } from 'node:fs';
import { createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import { open, readFile } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import { RECOVERY_CUSTODY, VerifiedRecoveryCustody } from './recovery-custody';
import {
  LocalRecoveryEvidenceStore,
  keyIdFor,
  type RecoveryEvidenceStore,
} from './recovery-evidence';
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
  createDefaultSyntheticLaneAdmission,
} from './recovery-admission';
import { RecoveryAdmissionGuard } from './recovery-admission.guard';
import { PostgresRecoveryProvenanceObserver } from './recovery-postgres-observer';
import type { PostgresRecoveryProvenance } from './recovery-postgres-observer';
import {
  RecoveryWriterEvidenceService,
  createDefaultRecoveryWriterEvidence,
} from './recovery-writer-evidence';
import { REQUIRED_RECOVERY_WRITER_DIGEST } from './recovery-writers';
import { portfolioStagingRequested, assertPortfolioConfiguration } from './portfolio-staging-config';
import { PortfolioStagingJournal } from './portfolio-staging-journal';
import { PortfolioStagingAuthority } from './portfolio-staging-authority';
import { PortfolioStagingAdmission } from './portfolio-staging-admission';

export const RECOVERY_EVIDENCE_STORE = Symbol('RECOVERY_EVIDENCE_STORE');

@Module({
  imports: [DatabaseModule],
  providers: [
    {
      provide: RECOVERY_REMOTE_PROVIDERS,
      useFactory: () => portfolioStagingRequested() ? null : createRemoteRecoveryProviders(),
    },
    {
      provide: RECOVERY_CUSTODY,
      inject: [RECOVERY_REMOTE_PROVIDERS],
      useFactory: (
        providers: Awaited<ReturnType<typeof createRemoteRecoveryProviders>>,
      ) => providers?.custody ?? null,
    },
    {
      provide: RECOVERY_FENCE,
      inject: [RECOVERY_REMOTE_PROVIDERS],
      useFactory: (
        providers: Awaited<ReturnType<typeof createRemoteRecoveryProviders>>,
      ) => providers?.fence ?? null,
    },
    // The portfolio journal and independent custody are mutually exclusive.
    {
      provide: RECOVERY_EVIDENCE_STORE,
      inject: [PostgresRecoveryProvenanceObserver, RECOVERY_CUSTODY],
      useFactory: async (
        observer: PostgresRecoveryProvenanceObserver,
        custody: VerifiedRecoveryCustody | null,
      ) => {
        if (portfolioStagingRequested()) {
          assertPortfolioConfiguration();
          return new PortfolioStagingJournal(
            new DatabaseService(),
            process.env.LENVER_PORTFOLIO_ENVIRONMENT_ID!,
            Buffer.from(process.env.LENVER_PORTFOLIO_JOURNAL_KEY!, 'base64url'),
          );
        }
        return process.env.LENVER_SYNTHETIC_STAGING === undefined
          ? custody
          : createDefaultSyntheticRecoveryEvidenceStore(() =>
              observer.observe(),
            );
      },
    },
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
        if (portfolioStagingRequested()) {
          assertPortfolioConfiguration();
          return new PortfolioStagingAuthority(database, () => observer.observe());
        }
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
        store: RecoveryEvidenceStore | null,
      ): Promise<RecoveryAdmissionService> | RecoveryAdmissionService => {
        if (portfolioStagingRequested()) {
          if (!store) throw new Error('Portfolio journal is required');
          return new PortfolioStagingAdmission(epochs, store);
        }
        return createDefaultRecoveryAdmission(
          () => observer.observe(),
          custody,
          epochs,
        );
      },
      inject: [
        PostgresRecoveryProvenanceObserver,
        RECOVERY_CUSTODY,
        RecoveryEpochService,
        RECOVERY_EVIDENCE_STORE,
      ],
    },
    {
      provide: RecoveryWriterEvidenceService,
      useFactory: (
        observer: PostgresRecoveryProvenanceObserver,
        database: DatabaseService,
        store: RecoveryEvidenceStore | null,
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
          store,
        ),
      inject: [
        PostgresRecoveryProvenanceObserver,
        DatabaseService,
        RECOVERY_EVIDENCE_STORE,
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

export async function createDefaultSyntheticRecoveryEvidenceStore(
  provenance: () => Promise<PostgresRecoveryProvenance>,
): Promise<RecoveryEvidenceStore | null> {
  if (process.env.LENVER_SYNTHETIC_STAGING === undefined) return null;

  try {
    const admission = await createDefaultSyntheticLaneAdmission(provenance);
    if (!admission) return null;
    const activeEpoch = await admission.currentSyntheticEpoch();
    if (!activeEpoch) return null;

    const environmentId = process.env.LENVER_SYNTHETIC_STAGING_ENVIRONMENT_ID;
    const evidencePath = process.env.LENVER_SYNTHETIC_STAGING_EVIDENCE_PATH;
    const trustedHeadPath =
      process.env.LENVER_SYNTHETIC_STAGING_TRUSTED_HEAD_PATH;
    const pinnedHeadPath =
      process.env.LENVER_SYNTHETIC_STAGING_PINNED_HEAD_PATH;
    const evidencePublicKeyPath =
      process.env.LENVER_SYNTHETIC_STAGING_EVIDENCE_PUBLIC_KEY_PATH;
    const evidencePrivateKeyPath =
      process.env.LENVER_SYNTHETIC_STAGING_EVIDENCE_PRIVATE_KEY_PATH;
    const pinnedHeadPublicKeyPath =
      process.env.LENVER_SYNTHETIC_STAGING_PIN_PUBLIC_KEY_PATH;
    const pinnedHeadPrivateKeyPath =
      process.env.LENVER_SYNTHETIC_STAGING_PIN_PRIVATE_KEY_PATH;
    if (
      !environmentId ||
      !evidencePath ||
      !trustedHeadPath ||
      !pinnedHeadPath ||
      !evidencePublicKeyPath ||
      !evidencePrivateKeyPath ||
      !pinnedHeadPublicKeyPath ||
      !pinnedHeadPrivateKeyPath
    )
      return null;
    const paths = [
      evidencePath,
      trustedHeadPath,
      pinnedHeadPath,
      evidencePublicKeyPath,
      evidencePrivateKeyPath,
      pinnedHeadPublicKeyPath,
      pinnedHeadPrivateKeyPath,
    ];
    if (paths.some((path) => !isAbsolute(path))) return null;

    const [publicKey, privateKey, pinnedHeadPublicKey, pinnedHeadPrivateKey] =
      await Promise.all([
        readConfiguredRecoveryKey(evidencePublicKeyPath, false),
        readConfiguredRecoveryKey(evidencePrivateKeyPath, true),
        readConfiguredRecoveryKey(pinnedHeadPublicKeyPath, false),
        readConfiguredRecoveryKey(pinnedHeadPrivateKeyPath, true),
      ]);
    const store = new LocalRecoveryEvidenceStore({
      evidencePath,
      trustedHeadPath,
      pinnedHeadPath,
      environmentId,
      publicKey,
      privateKey,
      pinnedHeadPublicKey,
      pinnedHeadPrivateKey,
    });
    const records = await store.readVerifiedRecords();
    return records.some(
      (record) =>
        record.digest === activeEpoch.evidenceDigest &&
        record.eventType === 'COVERAGE_SEAL' &&
        record.writerCoverageDigest === REQUIRED_RECOVERY_WRITER_DIGEST &&
        record.sourceGeneration === activeEpoch.sourceGeneration &&
        record.schemaMarker === activeEpoch.schemaMarker,
    )
      ? store
      : null;
  } catch {
    return null;
  }
}

async function readConfiguredRecoveryKey(
  path: string,
  privateKey: boolean,
): Promise<KeyObject> {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const info = await file.stat();
    if (
      !info.isFile() ||
      info.size > 16 * 1024 ||
      (privateKey && (info.mode & 0o077) !== 0)
    )
      throw new Error('Recovery key file is invalid');
    const pem = await file.readFile({ encoding: 'utf8' });
    const key = privateKey ? createPrivateKey(pem) : createPublicKey(pem);
    keyIdFor(privateKey ? createPublicKey(key) : key);
    return key;
  } finally {
    await file.close();
  }
}
