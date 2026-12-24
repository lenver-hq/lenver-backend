import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  LocalRecoveryEvidenceStore,
  digestDocument,
  keyIdFor,
  signDocument,
} from './recovery-evidence';
import { createDefaultSyntheticRecoveryEvidenceStore } from './recovery.module';
import {
  createDefaultSyntheticLaneAdmission,
  type SignedDisposableSyntheticAdmission,
} from './recovery-admission';
import {
  REQUIRED_RECOVERY_WRITER_DIGEST,
  SYNTHETIC_STAGING_QUERY_DIGEST,
  SYNTHETIC_STAGING_WRITER_DIGEST,
} from './recovery-writers';

const environmentNames = [
  'NODE_ENV',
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
  'LENVER_SYNTHETIC_STAGING_EVIDENCE_PATH',
  'LENVER_SYNTHETIC_STAGING_TRUSTED_HEAD_PATH',
  'LENVER_SYNTHETIC_STAGING_PINNED_HEAD_PATH',
  'LENVER_SYNTHETIC_STAGING_EVIDENCE_PUBLIC_KEY_PATH',
  'LENVER_SYNTHETIC_STAGING_EVIDENCE_PRIVATE_KEY_PATH',
  'LENVER_SYNTHETIC_STAGING_PIN_PUBLIC_KEY_PATH',
  'LENVER_SYNTHETIC_STAGING_PIN_PRIVATE_KEY_PATH',
  'RENDER_SERVICE_ID',
  'RENDER_EXTERNAL_HOSTNAME',
  'RENDER_GIT_COMMIT',
] as const;

describe('default synthetic recovery evidence composition', () => {
  let directory: string;
  let originalEnvironment: Map<string, string | undefined>;

  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), 'lenver-runtime-evidence-'));
    originalEnvironment = new Map(
      environmentNames.map((name) => [name, process.env[name]]),
    );
    for (const name of environmentNames) delete process.env[name];
    process.env.NODE_ENV = 'production';
    configureLane();
  });

  afterEach(async () => {
    for (const [name, value] of originalEnvironment) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    await rm(directory, { recursive: true, force: true });
  });

  it('composes the local store only for a current signed admission and matching coverage seal', async () => {
    await prepareStoreAndAuthorization();
    const admission =
      await createDefaultSyntheticLaneAdmission(currentProvenance);
    expect(await admission?.isOpen()).toBe(true);

    const store =
      await createDefaultSyntheticRecoveryEvidenceStore(currentProvenance);

    expect(store).toBeInstanceOf(LocalRecoveryEvidenceStore);
    if (!store) throw new Error('Expected an authorized synthetic store');
    await expect(store.readVerifiedRecords()).resolves.toHaveLength(1);
  });

  it('stays closed outside the synthetic lane', async () => {
    await prepareStoreAndAuthorization();
    delete process.env.LENVER_SYNTHETIC_STAGING;

    await expect(
      createDefaultSyntheticRecoveryEvidenceStore(currentProvenance),
    ).resolves.toBeNull();
  });

  it('stays closed when the synthetic lane is explicitly disabled', async () => {
    await prepareStoreAndAuthorization();
    process.env.LENVER_SYNTHETIC_STAGING = '0';

    await expect(
      createDefaultSyntheticRecoveryEvidenceStore(currentProvenance),
    ).resolves.toBeNull();
  });

  it.each([
    [
      'incomplete store paths',
      async () => {
        delete process.env.LENVER_SYNTHETIC_STAGING_PIN_PRIVATE_KEY_PATH;
      },
    ],
    [
      'a mismatched signing key',
      async () => {
        const keys = generateKeyPairSync('ed25519');
        await writeKey('wrong-private.pem', keys.privateKey, true);
        process.env.LENVER_SYNTHETIC_STAGING_EVIDENCE_PRIVATE_KEY_PATH = join(
          directory,
          'wrong-private.pem',
        );
      },
    ],
    [
      'an invalid signed admission',
      async () => {
        const authorization = JSON.parse(
          await readFile(
            process.env.LENVER_SYNTHETIC_STAGING_ADMISSION_PATH!,
            'utf8',
          ),
        ) as SignedDisposableSyntheticAdmission;
        authorization.signature = 'invalid';
        await writeFile(
          process.env.LENVER_SYNTHETIC_STAGING_ADMISSION_PATH!,
          JSON.stringify(authorization),
          { mode: 0o600 },
        );
      },
    ],
    [
      'an expired signed admission',
      async () => {
        await prepareStoreAndAuthorization({
          expiresAt: new Date(Date.now() - 1).toISOString(),
        });
      },
    ],
    [
      'a signed digest without a matching coverage seal',
      async () => {
        await prepareStoreAndAuthorization({
          recoveryEvidenceDigest: 'f'.repeat(64),
        });
      },
    ],
  ])('stays closed for %s', async (_case, changeConfiguration) => {
    if (
      _case === 'incomplete store paths' ||
      _case === 'a mismatched signing key'
    )
      await prepareStoreAndAuthorization();
    else if (_case === 'an invalid signed admission')
      await prepareStoreAndAuthorization();
    await changeConfiguration();

    await expect(
      createDefaultSyntheticRecoveryEvidenceStore(currentProvenance),
    ).resolves.toBeNull();
  });

  async function prepareStoreAndAuthorization(
    changes: Partial<SignedDisposableSyntheticAdmission> = {},
  ) {
    const evidenceKeys = generateKeyPairSync('ed25519');
    const pinKeys = generateKeyPairSync('ed25519');
    const authorizationKeys = generateKeyPairSync('ed25519');
    const evidencePath = join(directory, 'events', 'records.jsonl');
    const trustedHeadPath = join(directory, 'trust', 'head.json');
    const pinnedHeadPath = join(directory, 'pin', 'head.json');
    await Promise.all([
      writeKey('evidence-public.pem', evidenceKeys.publicKey, false),
      writeKey('evidence-private.pem', evidenceKeys.privateKey, true),
      writeKey('pin-public.pem', pinKeys.publicKey, false),
      writeKey('pin-private.pem', pinKeys.privateKey, true),
      writeKey('admission-public.pem', authorizationKeys.publicKey, false),
    ]);
    const store = new LocalRecoveryEvidenceStore({
      evidencePath,
      trustedHeadPath,
      pinnedHeadPath,
      environmentId: 'lenver-testflight-01',
      publicKey: evidenceKeys.publicKey,
      privateKey: evidenceKeys.privateKey,
      pinnedHeadPublicKey: pinKeys.publicKey,
      pinnedHeadPrivateKey: pinKeys.privateKey,
    });
    const seal = await store.append({
      eventId: 'runtime-coverage-seal',
      eventType: 'COVERAGE_SEAL',
      sourceGeneration: currentProvenanceValue.sourceGeneration,
      schemaMarker: currentProvenanceValue.schemaMarker,
      sourcePosition: currentProvenanceValue.sourcePosition,
      occurredAt: new Date().toISOString(),
      writerCoverageDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
    });

    process.env.LENVER_SYNTHETIC_STAGING_EVIDENCE_PATH = evidencePath;
    process.env.LENVER_SYNTHETIC_STAGING_TRUSTED_HEAD_PATH = trustedHeadPath;
    process.env.LENVER_SYNTHETIC_STAGING_PINNED_HEAD_PATH = pinnedHeadPath;
    process.env.LENVER_SYNTHETIC_STAGING_EVIDENCE_PUBLIC_KEY_PATH = join(
      directory,
      'evidence-public.pem',
    );
    process.env.LENVER_SYNTHETIC_STAGING_EVIDENCE_PRIVATE_KEY_PATH = join(
      directory,
      'evidence-private.pem',
    );
    process.env.LENVER_SYNTHETIC_STAGING_PIN_PUBLIC_KEY_PATH = join(
      directory,
      'pin-public.pem',
    );
    process.env.LENVER_SYNTHETIC_STAGING_PIN_PRIVATE_KEY_PATH = join(
      directory,
      'pin-private.pem',
    );

    const unsigned: Omit<SignedDisposableSyntheticAdmission, 'signature'> = {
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
      databaseTargetDigest: digestDatabaseTarget(
        process.env.LENVER_SYNTHETIC_STAGING_DATABASE_TARGET!,
      ),
      productionDatabaseTargetDigest: digestDatabaseTarget(
        process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_TARGET!,
      ),
      sourceGeneration: currentProvenanceValue.sourceGeneration,
      schemaMarker: currentProvenanceValue.schemaMarker,
      recoveryEpoch: '42',
      recoveryReplayDigest: '2'.repeat(64),
      recoveryEvidenceDigest: seal.digest,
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
        inventorySources: [
          'application',
          'platform',
          'database',
          'ci',
          'manual',
        ],
        inventoryCount: 0,
        disposition: 'NO_ACTIVE_WRITERS',
        inventoryDigest: '3'.repeat(64),
        evidenceDigest: '4'.repeat(64),
      },
      databaseGrants: {
        directDmlGrantCount: 0,
        evidenceDigest: '5'.repeat(64),
      },
      evidence: {
        isolationDigest: '6'.repeat(64),
        syntheticDataDigest: '7'.repeat(64),
        providerConfigurationDigest: '8'.repeat(64),
        disposalProcedureDigest: '9'.repeat(64),
      },
      issuedAt: new Date(Date.now() - 1_000).toISOString(),
      expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
      keyId: keyIdFor(authorizationKeys.publicKey),
    };
    const authorization = signDocument(
      { ...unsigned, ...changes },
      authorizationKeys.privateKey,
    );
    await Promise.all([
      writeFile(
        join(directory, 'admission.json'),
        JSON.stringify(authorization),
        { mode: 0o600 },
      ),
      writeFile(
        join(directory, 'admission-public.pem'),
        authorizationKeys.publicKey.export({ format: 'pem', type: 'spki' }),
        { mode: 0o600 },
      ),
    ]);
    process.env.LENVER_SYNTHETIC_STAGING_ADMISSION_PATH = join(
      directory,
      'admission.json',
    );
    process.env.LENVER_SYNTHETIC_STAGING_ADMISSION_PUBLIC_KEY_PATH = join(
      directory,
      'admission-public.pem',
    );
  }

  async function writeKey(name: string, key: KeyObject, privateKey: boolean) {
    const pem = key.export({
      format: 'pem',
      type: privateKey ? 'pkcs8' : 'spki',
    });
    await writeFile(join(directory, name), pem, { mode: 0o600 });
  }
});

const currentProvenanceValue = {
  sourceGeneration: '123456789:1',
  schemaMarker: 'schema-v6b-staging',
  sourcePosition: '0/10',
};

function currentProvenance() {
  return Promise.resolve(currentProvenanceValue);
}

function configureLane() {
  Object.assign(process.env, {
    LENVER_SYNTHETIC_STAGING: '1',
    LENVER_SYNTHETIC_STAGING_ENVIRONMENT_ID: 'lenver-testflight-01',
    LENVER_SYNTHETIC_STAGING_PRODUCTION_SERVICE_ID: 'srv-production-01',
    LENVER_SYNTHETIC_STAGING_PRODUCTION_HOST:
      'fintech-api-production.onrender.com',
    LENVER_SYNTHETIC_STAGING_IOS_COMMIT: 'b'.repeat(40),
    LENVER_SYNTHETIC_STAGING_DATABASE_ID: 'synthetic-project/staging/database',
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
  });
}

function digestDatabaseTarget(value: string) {
  const target = new URL(value);
  return digestDocument({
    protocol: target.protocol,
    host: target.hostname.toLowerCase(),
    port: target.port,
    database: target.pathname,
    sslmode: target.searchParams.get('sslmode'),
  });
}
