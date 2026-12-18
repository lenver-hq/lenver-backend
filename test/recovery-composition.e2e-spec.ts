import { type INestApplication, ValidationPipe } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import request from 'supertest';
import type { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import {
  DatabaseService,
  DeletionWorkerDatabaseService,
  IdentityDatabaseService,
  ProofIssuerDatabaseService,
} from '../src/common/database/database.service';
import { recoveryEpochContext } from '../src/common/database/recovery-epoch-context';
import { AuthService } from '../src/modules/auth/auth.service';
import { RecoveryAdmissionGuard } from '../src/modules/recovery/recovery-admission.guard';
import { RecoveryAdmissionService } from '../src/modules/recovery/recovery-admission';
import { PostgresRecoveryProvenanceObserver } from '../src/modules/recovery/recovery-postgres-observer';
import { RecoveryWriterEvidenceService } from '../src/modules/recovery/recovery-writer-evidence';
import { recoveryWriterEvidenceStub } from '../src/modules/recovery/recovery-writer-evidence.spec-helper';
import {
  digestDocument,
  keyIdFor,
  signDocument,
} from '../src/modules/recovery/recovery-evidence';
import {
  REQUIRED_RECOVERY_WRITER_DIGEST,
  SYNTHETIC_STAGING_QUERY_DIGEST,
  SYNTHETIC_STAGING_WRITER_DIGEST,
} from '../src/modules/recovery/recovery-writers';
import type { SignedDisposableSyntheticAdmission } from '../src/modules/recovery/recovery-admission';

const environmentNames = [
  'NODE_ENV',
  'DATABASE_URL',
  'IDENTITY_DATABASE_URL',
  'PROOF_ISSUER_DATABASE_URL',
  'DELETION_WORKER_DATABASE_URL',
  'JWT_ACCESS_SECRET',
  'JWT_ISSUER',
  'JWT_AUDIENCE',
  'APPLE_REFRESH_TOKEN_ENCRYPTION_KEY',
  'LENVER_SYNTHETIC_STAGING',
  'LENVER_SYNTHETIC_STAGING_ADMISSION_PATH',
  'LENVER_SYNTHETIC_STAGING_ADMISSION_PUBLIC_KEY_PATH',
  'LENVER_SYNTHETIC_STAGING_ENVIRONMENT_ID',
  'LENVER_SYNTHETIC_STAGING_PRODUCTION_SERVICE_ID',
  'LENVER_SYNTHETIC_STAGING_PRODUCTION_HOST',
  'LENVER_SYNTHETIC_STAGING_IOS_COMMIT',
  'LENVER_SYNTHETIC_STAGING_DATABASE_ID',
  'LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_ID',
  'LENVER_SYNTHETIC_STAGING_DATABASE_TARGET',
  'LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_TARGET',
  'LENVER_SYNTHETIC_STAGING_EMAILS',
  'RENDER_SERVICE_ID',
  'RENDER_EXTERNAL_HOSTNAME',
  'RENDER_GIT_COMMIT',
] as const;

const disposableRuntimeDatabase = {
  query: jest.fn().mockResolvedValue({ rows: [] }),
  queryWithTimeout: jest.fn().mockResolvedValue({ rows: [] }),
  getClient: jest.fn(),
};

describe('recovery HTTP runtime composition', () => {
  let originalEnvironment: Map<string, string | undefined>;

  beforeEach(() => {
    originalEnvironment = new Map(
      environmentNames.map((name) => [name, process.env[name]]),
    );
    for (const name of environmentNames) delete process.env[name];
    process.env.NODE_ENV = 'test';
    process.env.JWT_ACCESS_SECRET = 'composition-test-signing-secret-32-bytes';
    process.env.JWT_ISSUER = 'lenver-composition-test';
    process.env.JWT_AUDIENCE = 'lenver-composition-test';
    disposableRuntimeDatabase.query.mockClear();
    disposableRuntimeDatabase.queryWithTimeout.mockClear();
    disposableRuntimeDatabase.getClient.mockClear();
  });

  afterEach(() => {
    for (const [name, value] of originalEnvironment) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  it('keeps the public readiness response when runtime epoch authority is absent', async () => {
    const module = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(DatabaseService)
      .useValue(disposableRuntimeDatabase)
      .compile();
    const app: INestApplication<App> = module.createNestApplication({
      logger: false,
    });
    app.useGlobalGuards(app.get(RecoveryAdmissionGuard));
    app.useGlobalPipes(
      new ValidationPipe({ transform: true, whitelist: true }),
    );
    await app.init();

    try {
      await request(app.getHttpServer())
        .get('/ready')
        .expect(503, { status: 'not_ready' });
      await request(app.getHttpServer())
        .get('/auth/session')
        .expect(503, { status: 'recovery_fenced' });
    } finally {
      await app.close();
    }
  });

  it('runs a signed synthetic route through the runtime guard and interceptor while fencing operational routes', async () => {
    const directory = await mkdtemp(
      join(tmpdir(), 'lenver-recovery-composition-'),
    );
    const authorizationPath = join(directory, 'admission.json');
    const publicKeyPath = join(directory, 'admission-public.pem');
    const keys = generateKeyPairSync('ed25519');
    const publicKey = keys.publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString();
    const authorization = signedAuthorization(keys.privateKey, keys.publicKey);
    await Promise.all([
      writeFile(authorizationPath, JSON.stringify(authorization), {
        mode: 0o600,
      }),
      writeFile(publicKeyPath, publicKey, { mode: 0o600 }),
    ]);
    Object.assign(process.env, {
      NODE_ENV: 'production',
      LENVER_SYNTHETIC_STAGING: '1',
      LENVER_SYNTHETIC_STAGING_ADMISSION_PATH: authorizationPath,
      LENVER_SYNTHETIC_STAGING_ADMISSION_PUBLIC_KEY_PATH: publicKeyPath,
      LENVER_SYNTHETIC_STAGING_ENVIRONMENT_ID: 'lenver-testflight-01',
      LENVER_SYNTHETIC_STAGING_PRODUCTION_SERVICE_ID: 'srv-production-01',
      LENVER_SYNTHETIC_STAGING_PRODUCTION_HOST:
        'fintech-api-production.onrender.com',
      LENVER_SYNTHETIC_STAGING_IOS_COMMIT: 'b'.repeat(40),
      LENVER_SYNTHETIC_STAGING_DATABASE_ID:
        'synthetic-project/staging/database',
      LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_ID:
        'production-project/main/database',
      LENVER_SYNTHETIC_STAGING_DATABASE_TARGET:
        'postgresql://ep-staging.neon.tech:5432/lenver?sslmode=verify-full',
      LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_TARGET:
        'postgresql://ep-production.neon.tech:5432/lenver?sslmode=verify-full',
      LENVER_SYNTHETIC_STAGING_EMAILS: 'tester@example.test',
      RENDER_SERVICE_ID: 'srv-staging-01',
      RENDER_EXTERNAL_HOSTNAME: 'fintech-api-staging.onrender.com',
      RENDER_GIT_COMMIT: 'a'.repeat(40),
      APPLE_REFRESH_TOKEN_ENCRYPTION_KEY: Buffer.alloc(32, 9).toString(
        'base64url',
      ),
    });
    const provenance = {
      sourceGeneration: '123456789:1',
      schemaMarker: 'schema-v6b-staging',
      sourcePosition: '0/10',
    };
    const login = jest.fn(() => {
      expect(recoveryEpochContext.getStore()).toMatchObject({ epoch: '42' });
      return Promise.resolve({ accessToken: 'synthetic-access-token' });
    });
    const module = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(DatabaseService)
      .useValue(disposableRuntimeDatabase)
      .overrideProvider(IdentityDatabaseService)
      .useValue(disposableRuntimeDatabase)
      .overrideProvider(ProofIssuerDatabaseService)
      .useValue(disposableRuntimeDatabase)
      .overrideProvider(DeletionWorkerDatabaseService)
      .useValue(disposableRuntimeDatabase)
      .overrideProvider(PostgresRecoveryProvenanceObserver)
      .useValue({ observe: jest.fn().mockResolvedValue(provenance) })
      .overrideProvider(RecoveryWriterEvidenceService)
      .useValue(recoveryWriterEvidenceStub())
      .overrideProvider(AuthService)
      .useValue({ login })
      .compile();
    const app: INestApplication<App> = module.createNestApplication({
      logger: false,
    });
    app.useGlobalGuards(app.get(RecoveryAdmissionGuard));
    app.useGlobalPipes(
      new ValidationPipe({ transform: true, whitelist: true }),
    );
    await app.init();

    try {
      await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'tester@example.test', password: 'synthetic-password' })
        .expect(200, { accessToken: 'synthetic-access-token' });
      expect(login).toHaveBeenCalledTimes(1);
      await request(app.getHttpServer())
        .post('/auth/apple')
        .send({
          identityToken: 'synthetic-token',
          authorizationCode: 'synthetic-code',
        })
        .expect(503, { status: 'recovery_fenced' });
      await request(app.getHttpServer())
        .post('/v1/deletions')
        .send({})
        .expect(503, { status: 'recovery_fenced' });
      await expect(
        app
          .get(RecoveryAdmissionService)
          .isRouteAdmitted('authorized direct SQL/job writers'),
      ).resolves.toBe(false);
    } finally {
      await app.close();
      await rm(directory, { recursive: true, force: true });
    }
  });
});

function signedAuthorization(
  privateKey: KeyObject,
  publicKey: KeyObject,
): SignedDisposableSyntheticAdmission {
  const now = Date.now();
  const body: SignedDisposableSyntheticAdmission = {
    documentVersion: 1,
    profile: 'DISPOSABLE_SYNTHETIC',
    decision: 'OPEN',
    environmentId: 'lenver-testflight-01',
    serviceId: 'srv-staging-01',
    productionServiceId: 'srv-production-01',
    serviceHostname: 'fintech-api-staging.onrender.com',
    productionHostname: 'fintech-api-production.onrender.com',
    backendCommit: 'a'.repeat(40),
    iosCommit: 'b'.repeat(40),
    databaseId: 'synthetic-project/staging/database',
    productionDatabaseId: 'production-project/main/database',
    databaseTargetDigest: digestDocument({
      protocol: 'postgresql:',
      host: 'ep-staging.neon.tech',
      port: '5432',
      database: '/lenver',
      sslmode: 'verify-full',
    }),
    productionDatabaseTargetDigest: digestDocument({
      protocol: 'postgresql:',
      host: 'ep-production.neon.tech',
      port: '5432',
      database: '/lenver',
      sslmode: 'verify-full',
    }),
    sourceGeneration: '123456789:1',
    schemaMarker: 'schema-v6b-staging',
    recoveryEpoch: '42',
    recoveryReplayDigest: '2'.repeat(64),
    recoveryEvidenceDigest: '3'.repeat(64),
    syntheticIdentityDigest: digestDocument(['tester@example.test']),
    requiredWritersDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
    syntheticWritersDigest: SYNTHETIC_STAGING_WRITER_DIGEST,
    syntheticQueriesDigest: SYNTHETIC_STAGING_QUERY_DIGEST,
    recoveryDeferrals: {
      independentJKCustody: 'DEFERRED_FOR_DISPOSABLE_LANE',
      d09RestoreDrills: 'DEFERRED_FOR_DISPOSABLE_LANE',
    },
    class39: {
      inventoryComplete: true,
      inventorySources: ['application', 'platform', 'database', 'ci', 'manual'],
      inventoryCount: 0,
      disposition: 'NO_ACTIVE_WRITERS',
      inventoryDigest: '4'.repeat(64),
      evidenceDigest: '5'.repeat(64),
    },
    databaseGrants: {
      directDmlGrantCount: 0,
      evidenceDigest: '6'.repeat(64),
    },
    evidence: {
      isolationDigest: '7'.repeat(64),
      syntheticDataDigest: '8'.repeat(64),
      providerConfigurationDigest: '9'.repeat(64),
      disposalProcedureDigest: 'a'.repeat(64),
    },
    issuedAt: new Date(now - 5_000).toISOString(),
    expiresAt: new Date(now + 3_600_000).toISOString(),
    keyId: keyIdFor(publicKey),
    signature: '',
  };
  const { signature, ...unsigned } = body;
  void signature;
  return signDocument(unsigned, privateKey);
}
