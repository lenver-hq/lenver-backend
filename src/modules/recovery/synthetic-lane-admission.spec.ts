import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ServiceUnavailableException } from '@nestjs/common';
import type { ExecutionContext } from '@nestjs/common';
import { RecoveryAdmissionGuard } from './recovery-admission.guard';
import {
  digestDocument,
  keyIdFor,
  signDocument,
} from './recovery-evidence';
import {
  RecoveryAdmissionService,
  type SignedDisposableSyntheticAdmission,
} from './recovery-admission';
import {
  INTEGRATED_RECOVERY_WRITERS,
  REQUIRED_RECOVERY_WRITERS,
  REQUIRED_RECOVERY_WRITER_DIGEST,
  SYNTHETIC_STAGING_QUERY_DIGEST,
  SYNTHETIC_STAGING_QUERY_ROUTES,
  SYNTHETIC_STAGING_WRITERS,
  SYNTHETIC_STAGING_WRITER_DIGEST,
} from './recovery-writers';

describe('disposable synthetic lane admission', () => {
  let directory: string;
  let now = Date.parse('2026-12-08T12:00:00.000Z');
  let privateKey: KeyObject;
  let publicKey: KeyObject;

  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), 'lenver-synthetic-admission-'));
    now = Date.parse('2026-12-08T12:00:00.000Z');
    const keys = generateKeyPairSync('ed25519');
    privateKey = keys.privateKey;
    publicKey = keys.publicKey;
  });

  afterEach(async () => {
    await rm(directory, { recursive: true, force: true });
  });

  it('opens only signed, environment-bound synthetic writers and records the recovery deferrals', async () => {
    const service = await configuredService();
    await writeAuthorization(service.authorizationPath, signedAuthorization());

    await expect(service.admission.isOpen()).resolves.toBe(true);
    expect(service.currentProvenance).toHaveBeenCalledTimes(1);
    await expect(
      service.admission.isWriterCovered('POST /mvp/transactions'),
    ).resolves.toBe(true);
    await expect(
      service.admission.isRouteAdmitted('POST /mvp/transactions'),
    ).resolves.toBe(true);
    await expect(
      service.admission.isWriterCovered('authorized direct SQL/job writers'),
    ).resolves.toBe(false);
    await expect(
      service.admission.isWriterCovered('deletions.worker'),
    ).resolves.toBe(false);
    await expect(
      service.admission.isWriterCovered('POST /auth/apple'),
    ).resolves.toBe(false);
  });

  it('admits iOS queries, previews, and integrated writers through the guard only under an open profile', async () => {
    const service = await configuredService();
    await writeAuthorization(service.authorizationPath, signedAuthorization());
    const guard = new RecoveryAdmissionGuard(service.admission);

    await expect(
      Promise.all(
        SYNTHETIC_STAGING_QUERY_ROUTES.map((route) =>
          service.admission.isRouteAdmitted(route),
        ),
      ),
    ).resolves.toEqual(SYNTHETIC_STAGING_QUERY_ROUTES.map(() => true));
    expect(SYNTHETIC_STAGING_QUERY_ROUTES).not.toContain(
      'POST /mvp/audited-changes/receipt',
    );
    expect(SYNTHETIC_STAGING_QUERY_ROUTES).not.toContain(
      'GET /auth/method-operations/:operationId',
    );
    expect(SYNTHETIC_STAGING_WRITERS).toContain(
      'GET /auth/method-operations/:operationId',
    );
    expect(
      SYNTHETIC_STAGING_QUERY_ROUTES.some((route) =>
        SYNTHETIC_STAGING_WRITERS.includes(route),
      ),
    ).toBe(false);
    expect(SYNTHETIC_STAGING_WRITERS).toContain(
      'POST /mvp/audited-changes/receipt',
    );
    expect(INTEGRATED_RECOVERY_WRITERS).not.toContain(
      'POST /mvp/audited-changes/receipt',
    );
    expect(REQUIRED_RECOVERY_WRITERS).not.toContain(
      'POST /mvp/audited-changes/receipt',
    );
    await expect(
      service.admission.isWriterCovered('POST /mvp/audited-changes/receipt'),
    ).resolves.toBe(true);
    await expect(
      service.admission.isWriterCovered('POST /mvp/account-previews'),
    ).resolves.toBe(false);

    await expect(
      guard.canActivate(routeContext('GET', '/session', '/v1/auth')),
    ).resolves.toBe(true);
    await expect(
      guard.canActivate(routeContext('POST', '/account-previews', '/mvp')),
    ).resolves.toBe(true);
    await expect(
      guard.canActivate(
        routeContext('POST', '/receipt', '/mvp/audited-changes'),
      ),
    ).resolves.toBe(true);

    for (const route of [
      'POST /auth/apple',
      'POST /v1/deletions',
      'POST /mvp/audit-receipts',
      'authorized direct SQL/job writers',
    ]) {
      await expect(service.admission.isRouteAdmitted(route)).resolves.toBe(
        false,
      );
    }
    await expect(
      guard.canActivate(routeContext('GET', '/unknown', '/mvp')),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
  });

  it('rejects query and writer routes when admission is closed', async () => {
    const service = await configuredService();
    const guard = new RecoveryAdmissionGuard(service.admission);

    await expect(
      service.admission.isRouteAdmitted('GET /auth/session'),
    ).resolves.toBe(false);
    await expect(
      service.admission.isRouteAdmitted('POST /mvp/transactions'),
    ).resolves.toBe(false);
    await expect(
      guard.canActivate(routeContext('GET', '/session', '/v1/auth')),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
  });

  it.each([
    ['a different Render service', { serviceId: 'srv-other' }],
    ['a different production service binding', {
      productionServiceId: 'srv-other-production',
    }],
    ['a different environment', { environmentId: 'lenver-testflight-02' }],
    ['a different backend candidate', { backendCommit: 'c'.repeat(40) }],
    ['a different iOS candidate', { iosCommit: 'd'.repeat(40) }],
    ['a different schema marker', { schemaMarker: 'schema-other' }],
    ['an expired authorization', {
      expiresAt: new Date(now - 1).toISOString(),
    }],
    ['an authorization valid for more than 24 hours', {
      expiresAt: new Date(now + 48 * 60 * 60 * 1000).toISOString(),
    }],
    ['an incomplete class 39 inventory', {
      class39: { ...baseClass39(), inventoryComplete: false },
    }],
    ['an active class 39 writer', {
      class39: {
        ...baseClass39(),
        inventoryCount: 1,
        disposition: 'NO_ACTIVE_WRITERS',
      },
    }],
    ['a remaining runtime DML grant', {
      databaseGrants: {
        directDmlGrantCount: 1,
        evidenceDigest: 'c'.repeat(64),
      },
    }],
    ['a different query inventory', {
      syntheticQueriesDigest: '0'.repeat(64),
    }],
  ])('stays closed for %s', async (_case, changes) => {
    const service = await configuredService();
    await writeAuthorization(
      service.authorizationPath,
      signedAuthorization(changes as Partial<SignedDisposableSyntheticAdmission>),
    );

    await expect(service.admission.isOpen()).resolves.toBe(false);
    if ('serviceId' in changes || 'productionServiceId' in changes) {
      expect(service.currentProvenance).not.toHaveBeenCalled();
    }
    await expect(
      service.admission.isWriterCovered('POST /mvp/transactions'),
    ).resolves.toBe(false);
  });

  it('closes new protected requests after the profile expires during process execution', async () => {
    const service = await configuredService();
    const authorization = signedAuthorization({
      expiresAt: new Date(now + 1_000).toISOString(),
    });
    await writeAuthorization(service.authorizationPath, authorization);

    await expect(service.admission.isOpen()).resolves.toBe(true);
    now = Date.parse(authorization.expiresAt);
    await expect(
      service.admission.isWriterCovered('POST /mvp/transactions'),
    ).resolves.toBe(false);
  });

  it('stays closed if provenance loading crosses the authorization expiry', async () => {
    const service = await configuredService();
    const expiresAt = new Date(now + 1_000).toISOString();
    await writeAuthorization(
      service.authorizationPath,
      signedAuthorization({ expiresAt }),
    );
    service.currentProvenance.mockImplementationOnce(() => {
      now = Date.parse(expiresAt);
      return Promise.resolve({
        sourceGeneration: '123456789:1',
        schemaMarker: 'schema-v6b-staging',
        sourcePosition: '0/10',
      });
    });

    await expect(service.admission.isOpen()).resolves.toBe(false);
  });

  it('fails closed when the signed profile is absent or has an invalid signature', async () => {
    const missing = new RecoveryAdmissionService(undefined, undefined, true);
    await expect(missing.isOpen()).resolves.toBe(false);

    const absentFile = await configuredService();
    await expect(absentFile.admission.isOpen()).resolves.toBe(false);
    expect(absentFile.currentProvenance).not.toHaveBeenCalled();

    const service = await configuredService();
    const authorization = signedAuthorization();
    authorization.signature = 'invalid';
    await writeAuthorization(service.authorizationPath, authorization);

    await expect(service.admission.isOpen()).resolves.toBe(false);
  });

  it('rejects a missing production hostname when the configured hostname is invalid', async () => {
    const service = await configuredService({ productionHostname: 'invalid host' });
    const unsigned: Partial<SignedDisposableSyntheticAdmission> =
      signedAuthorization();
    delete unsigned.productionHostname;
    const { signature: _signature, ...body } = unsigned;
    await writeAuthorization(
      service.authorizationPath,
      signDocument(body, privateKey),
    );

    await expect(service.admission.isOpen()).resolves.toBe(false);
    expect(service.currentProvenance).not.toHaveBeenCalled();
  });

  async function configuredService(overrides: {
    productionHostname?: string;
  } = {}) {
    const authorizationPath = join(directory, 'synthetic-admission.json');
    const currentProvenance = jest.fn(() =>
      Promise.resolve({
        sourceGeneration: '123456789:1',
        schemaMarker: 'schema-v6b-staging',
        sourcePosition: '0/10',
      }),
    );
    const admission = new RecoveryAdmissionService(
      undefined,
      {
        authorizationPath,
        publicKey,
        environmentId: 'lenver-testflight-01',
        serviceId: 'srv-staging-01',
        productionServiceId: 'srv-production-01',
        serviceHostname: 'fintech-api-staging.onrender.com',
        productionHostname: 'fintech-api-87yw.onrender.com',
        backendCommit: 'a'.repeat(40),
        iosCommit: 'b'.repeat(40),
        databaseId: 'neon-project/branch/database',
        productionDatabaseId: 'neon-production/branch/database',
        databaseTarget:
          'postgresql://ep-staging.neon.tech:5432/lenver?sslmode=verify-full',
        productionDatabaseTarget:
          'postgresql://ep-production.neon.tech:5432/lenver?sslmode=verify-full',
        ...overrides,
        syntheticEmails: 'tester@example.test',
        currentProvenance,
        productionRuntime: true,
        stagingEnabled: true,
        now: () => now,
      },
      true,
    );
    return { admission, authorizationPath, currentProvenance };
  }

  function signedAuthorization(
    changes: Partial<SignedDisposableSyntheticAdmission> = {},
  ): SignedDisposableSyntheticAdmission {
    const body: SignedDisposableSyntheticAdmission = {
      documentVersion: 1,
      profile: 'DISPOSABLE_SYNTHETIC',
      decision: 'OPEN',
      environmentId: 'lenver-testflight-01',
      serviceId: 'srv-staging-01',
      productionServiceId: 'srv-production-01',
      serviceHostname: 'fintech-api-staging.onrender.com',
      productionHostname: 'fintech-api-87yw.onrender.com',
      backendCommit: 'a'.repeat(40),
      iosCommit: 'b'.repeat(40),
      databaseId: 'neon-project/branch/database',
      productionDatabaseId: 'neon-production/branch/database',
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
      class39: baseClass39(),
      databaseGrants: {
        directDmlGrantCount: 0,
        evidenceDigest: 'c'.repeat(64),
      },
      evidence: {
        isolationDigest: 'd'.repeat(64),
        syntheticDataDigest: 'e'.repeat(64),
        providerConfigurationDigest: 'f'.repeat(64),
        disposalProcedureDigest: '1'.repeat(64),
      },
      issuedAt: new Date(now - 5_000).toISOString(),
      expiresAt: new Date(now + 3_600_000).toISOString(),
      keyId: keyIdFor(publicKey),
      signature: '',
    };
    const unsigned = { ...body, ...changes, signature: undefined };
    const { signature: _signature, ...signingBody } = unsigned;
    return signDocument(signingBody, privateKey) as SignedDisposableSyntheticAdmission;
  }

  function baseClass39(): SignedDisposableSyntheticAdmission['class39'] {
    return {
      inventoryComplete: true,
      inventorySources: ['application', 'platform', 'database', 'ci', 'manual'],
      inventoryCount: 0,
      disposition: 'NO_ACTIVE_WRITERS',
      inventoryDigest: '2'.repeat(64),
      evidenceDigest: '3'.repeat(64),
    };
  }

  async function writeAuthorization(path: string, authorization: unknown) {
    await writeFile(path, JSON.stringify(authorization));
  }
});

function routeContext(
  method: string,
  path: string,
  baseUrl = '',
): ExecutionContext {
  return {
    switchToHttp: () => ({
      getRequest: () => ({
        method,
        path: `${baseUrl}${path}`,
        baseUrl,
        route: { path },
      }),
    }),
  } as unknown as ExecutionContext;
}
