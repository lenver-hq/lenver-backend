import { recoveryWriterEvidenceStub } from '../src/modules/recovery/recovery-writer-evidence.spec-helper';
import { RecoveryWriterEvidenceService } from '../src/modules/recovery/recovery-writer-evidence';
import { INestApplication, ValidationPipe } from '@nestjs/common';
import { TestingModule } from '@nestjs/testing';
import { createHistoricalTestingModule } from './historical-epoch.fixture';
import request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from './../src/app.module';
import {
  DatabaseService,
  IdentityDatabaseService,
} from './../src/common/database/database.service';
import {
  recoveryEpochContext,
  type RecoveryEpoch,
} from './../src/common/database/recovery-epoch-context';
import { AuthGuard } from './../src/modules/auth/auth.guard';
import { RecoveryAdmissionService } from './../src/modules/recovery/recovery-admission';
import { SYNTHETIC_STAGING_QUERY_ROUTES } from './../src/modules/recovery/recovery-writers';

interface StoredIdempotencyResult {
  requestHash: string;
  response: unknown;
}

describe('Application contract (e2e)', () => {
  const userId = '00000000-0000-4000-8000-000000000010';
  const requestBody = {
    accountId: '00000000-0000-4000-8000-000000000001',
    categoryId: '00000000-0000-4000-8000-000000000002',
    type: 'income',
    amountMinor: 15000,
    currency: 'BRL',
    description: 'Salary',
    occurredAt: '2026-07-30T18:00:00.000000Z',
    clientMutationId: '00000000-0000-4000-8000-000000000003',
  };
  const idempotencyKey = '00000000-0000-4000-8000-000000000004';
  const idempotencyResults = new Map<string, StoredIdempotencyResult>();
  const authorityEpoch = jest.fn(() => recoveryEpochContext.getStore()?.epoch);
  const recoveryAdmission = {
    isOpen: jest.fn().mockResolvedValue(true),
    isSyntheticLaneRequested: jest.fn().mockReturnValue(false),
    withSyntheticEpoch: jest.fn(
      (_route: string, work: () => Promise<unknown>) => work(),
    ),
  };
  const query = jest.fn(
    (text: string, parameters?: unknown[]): Promise<{ rows: unknown[] }> => {
      const sql = text.replace(/\s+/g, ' ').trim();

      if (sql.startsWith('SELECT response, request_hash')) {
        const result = idempotencyResults.get(
          `${String(parameters?.[0])}:${String(parameters?.[1])}`,
        );
        return Promise.resolve({
          rows: result
            ? [
                {
                  response: result.response,
                  request_hash: result.requestHash,
                },
              ]
            : [],
        });
      }

      if (sql.includes('FROM public.lenver_session_authority')) {
        return Promise.resolve({ rows: [{ financialAccess: true }] });
      }

      if (sql.startsWith('SELECT currency')) {
        return Promise.resolve({ rows: [{ currency: 'BRL' }] });
      }

      if (sql.startsWith('SELECT 1')) {
        return Promise.resolve({ rows: [{ exists: 1 }] });
      }

      if (sql.startsWith('SELECT version FROM public.lenver_schema_version')) {
        return Promise.resolve({
          rows: [{ version: '20261205_v6a_coordinated_deletion' }],
        });
      }

      if (sql.includes('FROM public.insert_authorized_transaction(')) {
        const response = {
          ...(JSON.parse(String(parameters?.[3])) as Record<string, unknown>),
          occurred_at: '2026-07-30T18:00:00.000000Z',
          created_at: '2026-07-30T18:00:01.123456Z',
        };
        const operationRef = String(parameters?.[0]);
        const key = operationRef.slice('transactions.create:'.length);
        idempotencyResults.set(`${String(parameters?.[1])}:${key}`, {
          requestHash: String(parameters?.[2]),
          response,
        });
        return Promise.resolve({ rows: [response] });
      }

      return Promise.resolve({ rows: [] });
    },
  );
  const release = jest.fn();
  const getClient = jest.fn().mockResolvedValue({ query, release });
  const queryWithTimeout = jest.fn(
    (text: string, timeoutMilliseconds: number) => {
      expect(timeoutMilliseconds).toBe(1_500);
      return query(text);
    },
  );
  let app: INestApplication<App>;

  beforeAll(async () => {
    process.env.JWT_ACCESS_SECRET = '01234567890123456789012345678901';
    process.env.JWT_ISSUER = 'fintech-api-test';
    process.env.JWT_AUDIENCE = 'fintech-clients-test';
    const moduleFixture: TestingModule = await createHistoricalTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(RecoveryWriterEvidenceService)
      .useValue(recoveryWriterEvidenceStub())
      .overrideProvider(DatabaseService)
      .useValue({ getClient, query, queryWithTimeout })
      .overrideProvider(IdentityDatabaseService)
      .useValue({ getClient, query, queryWithTimeout })
      .overrideProvider(RecoveryAdmissionService)
      .useValue(recoveryAdmission)
      .overrideGuard(AuthGuard)
      .useValue({
        canActivate: (context: {
          switchToHttp: () => { getRequest: () => Record<string, unknown> };
        }) => {
          context.switchToHttp().getRequest().principal = {
            userId,
            authMethod: 'password',
            familyId: userId,
            expiresAt: Date.now() + 900_000,
            authorityEpoch: authorityEpoch(),
          };
          return true;
        },
      })
      .compile();

    app = moduleFixture.createNestApplication();
    app.useGlobalPipes(
      new ValidationPipe({
        whitelist: true,
        forbidNonWhitelisted: true,
        transform: true,
        validationError: {
          target: false,
          value: false,
        },
      }),
    );
    await app.init();
  });

  beforeEach(() => {
    idempotencyResults.clear();
    recoveryAdmission.withSyntheticEpoch.mockClear();
    query.mockClear();
    queryWithTimeout.mockClear();
    release.mockClear();
    getClient.mockClear();
  });

  it('returns the service status', async () => {
    await request(app.getHttpServer()).get('/').expect(200).expect({
      name: 'lenver-api',
      status: 'running',
    });
  });

  it('documents health as liveness and generates its own request ID', async () => {
    const response = await request(app.getHttpServer())
      .get('/health')
      .set('X-Request-Id', 'client-value-is-not-propagated')
      .expect(200)
      .expect({ status: 'ok' });

    expect(response.headers['x-request-id']).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
  });

  it('reports readiness only when the database schema matches', async () => {
    await request(app.getHttpServer())
      .get('/ready')
      .expect(200)
      .expect({ status: 'ready' });

    queryWithTimeout.mockImplementationOnce(() =>
      Promise.resolve({ rows: [] }),
    );
    await request(app.getHttpServer())
      .get('/ready')
      .expect(503)
      .expect({ status: 'not_ready' });
  });

  it('creates an income transaction and returns the identical replay', async () => {
    const first = await postTransaction(idempotencyKey, requestBody).expect(
      201,
    );
    const replay = await postTransaction(idempotencyKey, requestBody).expect(
      201,
    );
    const firstBody: unknown = first.body;
    const replayBody: unknown = replay.body;

    if (!isRecord(firstBody)) {
      throw new Error('Expected a transaction response object');
    }

    expect(typeof firstBody.id).toBe('string');
    expect(firstBody).toEqual({
      id: firstBody.id,
      accountId: requestBody.accountId,
      categoryId: requestBody.categoryId,
      type: requestBody.type,
      amountMinor: String(requestBody.amountMinor),
      currency: requestBody.currency,
      description: requestBody.description,
      occurredAt: requestBody.occurredAt,
      createdAt: '2026-07-30T18:00:01.123456Z',
    });
    expect(replayBody).toEqual(firstBody);
    expect(JSON.stringify(firstBody)).not.toMatch(
      /account_|amount_|occurred_|created_/,
    );
    expect(
      query.mock.calls.filter(([sql]) =>
        sql.includes('FROM public.insert_authorized_transaction('),
      ),
    ).toHaveLength(1);
  });

  it('returns the Nest error envelope for conflicting replay', async () => {
    await postTransaction(idempotencyKey, requestBody).expect(201);
    const response = await postTransaction(idempotencyKey, {
      ...requestBody,
      amountMinor: 25000,
    }).expect(409);

    expect(response.body).toEqual({
      statusCode: 409,
      message: 'Idempotency key was already used with a different request',
      error: 'Conflict',
    });
  });

  it('creates an expense transaction', async () => {
    const response = await postTransaction(
      '00000000-0000-4000-8000-000000000005',
      { ...requestBody, type: 'expense' },
    ).expect(201);

    const responseBody: unknown = response.body;

    expect(isRecord(responseBody) && responseBody.type).toBe('expense');
  });

  it.each(['debit', 'credit'])(
    'returns 400 for legacy type %s',
    async (type) => {
      const response = await postTransaction(idempotencyKey, {
        ...requestBody,
        type,
      }).expect(400);
      const responseBody: unknown = response.body;

      expect(responseBody).toMatchObject({
        statusCode: 400,
        error: 'Bad Request',
      });
      expect(
        isRecord(responseBody) && Array.isArray(responseBody.message),
      ).toBe(true);
      expect(getClient).not.toHaveBeenCalled();
    },
  );

  it('returns 400 for an invalid Idempotency-Key UUID', async () => {
    const response = await postTransaction('not-a-uuid', requestBody).expect(
      400,
    );

    expect(response.body).toEqual({
      statusCode: 400,
      message: 'Idempotency key must be a UUID',
      error: 'Bad Request',
    });
    expect(getClient).not.toHaveBeenCalled();
  });

  it('returns 400 when Idempotency-Key is missing', async () => {
    const response = await request(app.getHttpServer())
      .post('/transactions')
      .send(requestBody)
      .expect(400);

    expect(response.body).toEqual({
      statusCode: 400,
      message: 'Idempotency key required',
      error: 'Bad Request',
    });
    expect(getClient).not.toHaveBeenCalled();
  });

  it.each(['accountId', 'clientMutationId'] as const)(
    'returns 400 for an invalid %s UUID',
    async (field) => {
      const response = await postTransaction(idempotencyKey, {
        ...requestBody,
        [field]: 'not-a-uuid',
      }).expect(400);
      const responseBody: unknown = response.body;

      expect(responseBody).toMatchObject({
        statusCode: 400,
        error: 'Bad Request',
      });
      expect(
        isRecord(responseBody) && Array.isArray(responseBody.message),
      ).toBe(true);
      expect(getClient).not.toHaveBeenCalled();
    },
  );

  it('returns 400 for a non-positive amount and invalid timestamp', async () => {
    const response = await postTransaction(idempotencyKey, {
      ...requestBody,
      amountMinor: 0,
      occurredAt: '2026-07-30',
    }).expect(400);
    const responseBody: unknown = response.body;

    expect(responseBody).toMatchObject({
      statusCode: 400,
      error: 'Bad Request',
    });
    expect(isRecord(responseBody) && Array.isArray(responseBody.message)).toBe(
      true,
    );
    expect(getClient).not.toHaveBeenCalled();
  });

  const pendingPath = '/mvp/intents/pending';
  const pendingRoute = `GET ${pendingPath}`;

  function authorizeSyntheticRequest(principalEpoch: string) {
    const epoch: RecoveryEpoch = {
      epoch: '17',
      sourceGeneration: '987654321:1',
      schemaMarker: 'synthetic-schema',
      replayDigest: 'a'.repeat(64),
      evidenceDigest: 'b'.repeat(64),
    };
    expect(SYNTHETIC_STAGING_QUERY_ROUTES).toContain(pendingRoute);
    authorityEpoch.mockReturnValueOnce(principalEpoch);
    recoveryAdmission.isSyntheticLaneRequested.mockReturnValueOnce(true);
    recoveryAdmission.withSyntheticEpoch.mockImplementationOnce(
      (route: string, work: () => Promise<unknown>) => {
        expect(route).toBe(pendingRoute);
        return recoveryEpochContext.run(epoch, work);
      },
    );
  }

  it('runs a protected synthetic lane route inside its authorized epoch', async () => {
    authorizeSyntheticRequest('17');
    query.mockImplementationOnce(() => {
      expect(recoveryEpochContext.getStore()?.epoch).toBe('17');
      return Promise.resolve({ rows: [] });
    });

    await request(app.getHttpServer())
      .get(pendingPath)
      .expect(200, { intents: [] });
    expect(query).toHaveBeenCalledTimes(1);
    expect(recoveryAdmission.withSyntheticEpoch).toHaveBeenCalledWith(
      pendingRoute,
      expect.any(Function),
    );
  });

  it('rejects a protected synthetic lane request with a different authority epoch', async () => {
    authorizeSyntheticRequest('16');

    await request(app.getHttpServer()).get(pendingPath).expect(401);
    expect(recoveryAdmission.withSyntheticEpoch).toHaveBeenCalledWith(
      pendingRoute,
      expect.any(Function),
    );
    expect(query).not.toHaveBeenCalled();
  });

  afterAll(async () => {
    await app.close();
  });

  function postTransaction(key: string, body: object): request.Test {
    return request(app.getHttpServer())
      .post('/transactions')
      .set('Idempotency-Key', key)
      .send(body);
  }

  function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null;
  }
});