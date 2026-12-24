import {
  assertAppleAuthenticationAllowed,
  assertSyntheticIdentityEmail,
  assertSyntheticStagingConfiguration,
  assertSyntheticStagingDatabaseConnection,
  isAuthorizedSyntheticEmail,
} from './synthetic-staging';
import {
  DatabaseService,
  DeletionWorkerDatabaseService,
} from './database/database.service';

const names = [
  'LENVER_SYNTHETIC_STAGING',
  'LENVER_SYNTHETIC_STAGING_DATABASE_TARGET',
  'LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_TARGET',
  'LENVER_SYNTHETIC_STAGING_DATABASE_ID',
  'LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_ID',
  'LENVER_SYNTHETIC_STAGING_PRODUCTION_HOST',
  'LENVER_SYNTHETIC_STAGING_PRODUCTION_SERVICE_ID',
  'LENVER_SYNTHETIC_STAGING_EMAILS',
  'LENVER_DEVICE_DEVELOPMENT',
  'DATABASE_URL',
  'IDENTITY_DATABASE_URL',
  'PROOF_ISSUER_DATABASE_URL',
  'DELETION_WORKER_DATABASE_URL',
] as const;
const original = new Map(names.map((name) => [name, process.env[name]]));

describe('synthetic staging policy', () => {
  beforeEach(() => {
    for (const name of names) delete process.env[name];
  });

  afterAll(() => {
    for (const [name, value] of original) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  it('keeps normal identity and Apple behavior when the lane is unset', () => {
    expect(() =>
      assertSyntheticIdentityEmail('person@example.com'),
    ).not.toThrow();
    expect(() => assertAppleAuthenticationAllowed()).not.toThrow();
    expect(assertSyntheticStagingConfiguration()).toBe(false);
  });

  it('allows only the explicitly configured synthetic identities', () => {
    enableLane();
    expect(isAuthorizedSyntheticEmail('test.one@example.test')).toBe(true);
    expect(() =>
      assertSyntheticIdentityEmail('TEST.ONE@example.test'),
    ).not.toThrow();
    expect(isAuthorizedSyntheticEmail('other@example.test')).toBe(false);
    expect(() => assertSyntheticIdentityEmail('person@example.com')).toThrow();
    expect(() => assertSyntheticIdentityEmail('other@example.test')).toThrow();
  });

  it('rejects all Apple operations in the synthetic lane', () => {
    enableLane();
    expect(() => assertAppleAuthenticationAllowed()).toThrow();
  });

  it('requires a staging target and separate role credentials for every database', () => {
    enableLane();
    setRuntimeUrls();
    expect(assertSyntheticStagingConfiguration()).toBe(true);
    process.env.IDENTITY_DATABASE_URL = process.env.DATABASE_URL;
    expect(() => assertSyntheticStagingConfiguration()).toThrow(
      'Runtime database authorities must use separate roles and secrets',
    );
    process.env.IDENTITY_DATABASE_URL =
      'postgresql://identity:synthetic@staging.example.test:5432/lenver?sslmode=verify-full';
    process.env.PROOF_ISSUER_DATABASE_URL =
      'postgresql://proof:synthetic@staging.example.test:5432/lenver?sslmode=verify-full';
    expect(() => assertSyntheticStagingConfiguration()).toThrow(
      'Runtime database authorities must use separate roles and secrets',
    );
  });

  it('rejects connections outside the explicitly authorized PostgreSQL target', () => {
    enableLane();
    setRuntimeUrls();
    expect(() =>
      assertSyntheticStagingDatabaseConnection(
        'DATABASE_URL',
        'postgresql://finance:synthetic@wrong.example.test:5432/lenver?sslmode=verify-full',
      ),
    ).toThrow('does not match the authorized staging database');
    expect(() =>
      assertSyntheticStagingDatabaseConnection(
        'DATABASE_URL',
        'postgresql://finance:synthetic@staging.example.test:5432/production?sslmode=verify-full',
      ),
    ).toThrow('does not match the authorized staging database');
    expect(() =>
      assertSyntheticStagingDatabaseConnection(
        'DATABASE_URL',
        'postgresql://finance:synthetic@staging.example.test:5432/lenver?sslmode=require&uselibpqcompat=true',
      ),
    ).toThrow('has an invalid or incomplete PostgreSQL destination');
  });

  it('rejects the production database or Render service before opening the app', () => {
    enableLane();
    setRuntimeUrls();
    process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_TARGET =
      process.env.LENVER_SYNTHETIC_STAGING_DATABASE_TARGET;
    expect(() => assertSyntheticStagingConfiguration()).toThrow(
      'Synthetic staging database must be separate from production',
    );

    enableLane();
    process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_TARGET =
      'postgresql://production.example.test:5432/lenver?sslmode=verify-full';
    const originalNodeEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    process.env.RENDER_SERVICE_ID = 'srv-production';
    process.env.RENDER_EXTERNAL_HOSTNAME = 'fintech-api-staging.onrender.com';
    process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_SERVICE_ID = 'srv-production';
    process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_HOST =
      'fintech-api-87yw.onrender.com';
    try {
      expect(() => assertSyntheticStagingConfiguration()).toThrow(
        'Synthetic staging service must be separate from production',
      );
    } finally {
      if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = originalNodeEnv;
      delete process.env.RENDER_SERVICE_ID;
      delete process.env.RENDER_EXTERNAL_HOSTNAME;
    }
  });

  it('enforces the destination in the actual database pool constructors', async () => {
    enableLane();
    setRuntimeUrls();
    const database = new DatabaseService();
    await database.onModuleDestroy();

    process.env.DATABASE_URL =
      'postgresql://finance:synthetic@production.example.test:5432/lenver?sslmode=verify-full';
    expect(() => new DatabaseService()).toThrow(
      'does not match the authorized staging database',
    );
  });

  it('maps the authorized SSL mode to explicit node-postgres TLS options', async () => {
    enableLane();
    setRuntimeUrls();
    const verified = new DatabaseService();
    const verifiedPool = verified as unknown as {
      pool: {
        options: {
          ssl?: {
            rejectUnauthorized?: boolean;
            checkServerIdentity?: (
              servername: string,
              certificate: { subjectaltname: string },
            ) => Error | undefined;
          };
        };
      };
    };
    const verifiedSsl = verifiedPool.pool.options.ssl;
    expect(verifiedSsl).toEqual(
      expect.objectContaining({
        rejectUnauthorized: true,
        checkServerIdentity: expect.any(Function),
      }),
    );
    expect(
      verifiedSsl?.checkServerIdentity?.('staging.example.test', {
        subjectaltname: 'DNS:staging.example.test',
      }),
    ).toBeUndefined();
    expect(
      verifiedSsl?.checkServerIdentity?.('staging.example.test', {
        subjectaltname: 'DNS:incompatible.example.test',
      }),
    ).toEqual(
      expect.objectContaining({ code: 'ERR_TLS_CERT_ALTNAME_INVALID' }),
    );
    await verified.onModuleDestroy();

    process.env.LENVER_SYNTHETIC_STAGING_DATABASE_TARGET =
      'postgresql://staging.example.test:5432/lenver?sslmode=require';
    process.env.DATABASE_URL =
      'postgresql://finance:finance-test@staging.example.test:5432/lenver?sslmode=require';
    process.env.IDENTITY_DATABASE_URL =
      'postgresql://identity:identity-test@staging.example.test:5432/lenver?sslmode=require';
    process.env.PROOF_ISSUER_DATABASE_URL =
      'postgresql://proof:proof-test@staging.example.test:5432/lenver?sslmode=require';
    const encrypted = new DatabaseService();
    const encryptedPool = encrypted as unknown as {
      pool: { options: { ssl?: { rejectUnauthorized?: boolean } } };
    };
    expect(encryptedPool.pool.options.ssl).toEqual({
      rejectUnauthorized: false,
    });
    await encrypted.onModuleDestroy();
  });

  it('does not create a default PostgreSQL pool for the disabled deletion worker', async () => {
    enableLane();
    setRuntimeUrls();
    const worker = new DeletionWorkerDatabaseService();
    await expect(worker.getClient()).rejects.toThrow(
      'Database connection is not configured',
    );
    await worker.onModuleDestroy();
  });

  it('fails closed when the lane flag is malformed or the allowlist is not synthetic', () => {
    process.env.LENVER_SYNTHETIC_STAGING = 'true';
    expect(() => assertSyntheticStagingConfiguration()).toThrow(
      'LENVER_SYNTHETIC_STAGING must be exactly 1',
    );
    process.env.LENVER_SYNTHETIC_STAGING = '1';
    process.env.LENVER_SYNTHETIC_STAGING_EMAILS = 'person@example.com';
    expect(() => assertSyntheticStagingConfiguration()).toThrow(
      'LENVER_SYNTHETIC_STAGING_EMAILS must contain unique @example.test addresses',
    );
  });

  it('retains the existing DeviceDevelopment synthetic-domain restriction', () => {
    process.env.LENVER_DEVICE_DEVELOPMENT = '1';
    expect(() => assertSyntheticIdentityEmail('person@example.com')).toThrow();
    expect(() =>
      assertSyntheticIdentityEmail('person@example.test'),
    ).not.toThrow();
  });
});

function enableLane(): void {
  process.env.LENVER_SYNTHETIC_STAGING = '1';
  process.env.LENVER_SYNTHETIC_STAGING_DATABASE_TARGET =
    'postgresql://staging.example.test:5432/lenver?sslmode=verify-full';
  process.env.LENVER_SYNTHETIC_STAGING_EMAILS =
    'test.one@example.test,test.two@example.test';
  process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_TARGET =
    'postgresql://production.example.test:5432/lenver?sslmode=verify-full';
  process.env.LENVER_SYNTHETIC_STAGING_DATABASE_ID = 'staging-project/branch/database';
  process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_ID =
    'production-project/branch/database';
  process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_HOST =
    'fintech-api-87yw.onrender.com';
  process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_SERVICE_ID = 'srv-production';
}

function setRuntimeUrls(): void {
  process.env.DATABASE_URL =
    'postgresql://finance:finance-test@staging.example.test:5432/lenver?sslmode=verify-full';
  process.env.IDENTITY_DATABASE_URL =
    'postgresql://identity:identity-test@staging.example.test:5432/lenver?sslmode=verify-full';
  process.env.PROOF_ISSUER_DATABASE_URL =
    'postgresql://proof:proof-test@staging.example.test:5432/lenver?sslmode=verify-full';
}
