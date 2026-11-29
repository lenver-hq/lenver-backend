import { INestApplication, ValidationPipe } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Pool } from 'pg';
import request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import { DatabaseService } from '../src/common/database/database.service';
import { AppleTokenService } from '../src/modules/auth/apple-token.service';
import type { AuthResponse } from '../src/modules/auth/auth.types';
import { IdentityEmailDelivery } from '../src/modules/auth/identity-email-delivery';

const databaseUrl = process.env.TEST_DATABASE_URL;
const describeWithDatabase = databaseUrl ? describe : describe.skip;

describeWithDatabase('V1 upgraded schema under the restricted runtime', () => {
  let app: INestApplication<App>;
  let pool: Pool;
  let database: DatabaseService;
  let verificationCode: string;

  beforeAll(async () => {
    if (!databaseUrl) return;
    const runtimeUrl = new URL(databaseUrl);
    if (
      runtimeUrl.hostname !== '127.0.0.1' ||
      !runtimeUrl.port ||
      runtimeUrl.search ||
      !runtimeUrl.pathname.endsWith('_test')
    ) {
      throw new Error('Use a disposable _test database on local loopback');
    }
    process.env.JWT_ACCESS_SECRET = 'disposable-v0-test-secret-long-enough';
    process.env.JWT_ISSUER = 'fintech-v0-compatibility';
    process.env.JWT_AUDIENCE = 'fintech-v0-compatibility';

    pool = new Pool({ connectionString: databaseUrl });
    const target = await pool.query<{ current_database: string }>(
      'SELECT current_database()',
    );
    if (target.rows[0].current_database !== runtimeUrl.pathname.slice(1)) {
      throw new Error('Compatibility test connected to an unexpected database');
    }
    await pool.query(
      readFileSync(
        'test/fixtures/compatibility/restricted-runtime.sql',
        'utf8',
      ),
    );
    runtimeUrl.username = 'lenver_v1_test_runtime';
    runtimeUrl.password = '';
    runtimeUrl.searchParams.set('options', '-c search_path=pg_catalog');
    process.env.DATABASE_URL = runtimeUrl.href;
    process.env.APPLE_REFRESH_TOKEN_ENCRYPTION_KEY = Buffer.alloc(
      32,
      42,
    ).toString('base64url');

    const module = await Test.createTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(IdentityEmailDelivery)
      .useValue({
        assertAvailable: () => undefined,
        deliver: (_email: string, _purpose: string, code: string) => {
          verificationCode = code;
        },
      })
      .overrideProvider(AppleTokenService)
      .useValue({
        exchangeAuthorizationCode: (subject: string) => ({
          subject,
          refreshToken: 'synthetic-apple-refresh',
          isPrivateEmail: false,
        }),
      })
      .compile();
    app = module.createNestApplication({ logger: false });
    app.useGlobalPipes(
      new ValidationPipe({ transform: true, whitelist: true }),
    );
    await app.init();
    database = app.get(DatabaseService);
  });

  it('serves readiness from the already-upgraded compatibility marker', async () => {
    await database.query(
      `CREATE TEMPORARY TABLE lenver_schema_version AS
         SELECT * FROM public.lenver_schema_version WITH NO DATA;
       INSERT INTO pg_temp.lenver_schema_version (singleton, version)
       VALUES (true, 'temporary-shadow-marker');`,
    );
    const { rows } = await database.query(
      `SELECT session_user, current_user, current_setting('search_path') AS path,
       pg_my_temp_schema() <> 0 AS has_temp_schema,
       has_schema_privilege(current_user, 'public', 'CREATE') AS can_create_public,
       to_regclass('lenver_schema_version') = to_regclass('pg_temp.lenver_schema_version') AS marker_shadowed`,
    );
    expect(rows).toEqual([
      {
        session_user: 'lenver_v1_test_runtime',
        current_user: 'lenver_v1_test_runtime',
        path: 'pg_catalog',
        has_temp_schema: true,
        can_create_public: false,
        marker_shadowed: true,
      },
    ]);
    await request(app.getHttpServer())
      .get('/ready')
      .expect(200)
      .expect({ status: 'ready' });
    await expect(
      database.query(
        'UPDATE public.lenver_schema_version SET version = version',
      ),
    ).rejects.toMatchObject({ code: '42501' });
  });

  it('applies PostgreSQL statement_timeout to a slow read', async () => {
    await expect(
      database.queryWithTimeout('SELECT pg_sleep(0.2)', 10),
    ).rejects.toMatchObject({ code: '57014' });
  });

  it('enforces identity, canonical receipts, suspension and revocation with a temporary schema', async () => {
    const createTemporaryShadows = async () => {
      await database.query(
        `CREATE TEMPORARY TABLE IF NOT EXISTS users AS
           SELECT * FROM public.users WITH NO DATA;
         CREATE TEMPORARY TABLE IF NOT EXISTS auth_identities AS
           SELECT * FROM public.auth_identities WITH NO DATA;
         CREATE TEMPORARY TABLE IF NOT EXISTS idempotency_keys AS
           SELECT * FROM public.idempotency_keys WITH NO DATA;
         CREATE TEMPORARY TABLE IF NOT EXISTS identity_method_receipts AS
           SELECT * FROM public.identity_method_receipts WITH NO DATA;
         CREATE TEMPORARY TABLE IF NOT EXISTS mvp_accounts AS
           SELECT * FROM public.mvp_accounts WITH NO DATA;
         CREATE TEMPORARY TABLE IF NOT EXISTS refresh_sessions AS
           SELECT * FROM public.refresh_sessions WITH NO DATA;
         TRUNCATE TABLE pg_temp.users, pg_temp.auth_identities,
           pg_temp.idempotency_keys, pg_temp.identity_method_receipts,
           pg_temp.mvp_accounts, pg_temp.refresh_sessions;`,
      );
      const { rows: shadows } = await database.query(
        `SELECT current_setting('search_path') AS path,
         to_regclass('users') = to_regclass('pg_temp.users') AS users_shadowed,
         to_regclass('auth_identities') = to_regclass('pg_temp.auth_identities') AS identities_shadowed,
         to_regclass('idempotency_keys') = to_regclass('pg_temp.idempotency_keys') AS receipts_shadowed,
         to_regclass('identity_method_receipts') = to_regclass('pg_temp.identity_method_receipts') AS identity_receipts_shadowed,
         to_regclass('mvp_accounts') = to_regclass('pg_temp.mvp_accounts') AS accounts_shadowed,
         to_regclass('refresh_sessions') = to_regclass('pg_temp.refresh_sessions') AS sessions_shadowed`,
      );
      expect(shadows).toEqual([
        {
          path: 'pg_catalog',
          users_shadowed: true,
          identities_shadowed: true,
          receipts_shadowed: true,
          identity_receipts_shadowed: true,
          accounts_shadowed: true,
          sessions_shadowed: true,
        },
      ]);
    };
    await createTemporaryShadows();

    const methodlessUserId = randomUUID();
    await database.query(
      'INSERT INTO pg_temp.users (id, password_hash) VALUES ($1, NULL)',
      [methodlessUserId],
    );
    await database.query(
      'INSERT INTO pg_temp.auth_identities (user_id) VALUES ($1)',
      [methodlessUserId],
    );
    await expect(
      database.query('INSERT INTO public.users (id) VALUES ($1)', [
        methodlessUserId,
      ]),
    ).rejects.toMatchObject({
      code: '23514',
      constraint: 'users_auth_method_check',
    });
    await createTemporaryShadows();

    const http = request(app.getHttpServer());
    const password = 'synthetic password for schema regression';
    const registration = await http
      .post('/v1/auth/register')
      .send({ email: `${randomUUID()}@example.test`, password })
      .expect(201);
    const { accessToken, refreshToken } = registration.body as AuthResponse;
    const bearer = `Bearer ${accessToken}`;
    const post = (path: string, input: object, key?: string) => {
      const pending = http.post(path).set('Authorization', bearer);
      if (key) pending.set('Idempotency-Key', key);
      return pending.send(input);
    };
    await post('/v1/auth/verification', {}).expect(202);
    await post('/v1/auth/verification/confirm', {
      code: verificationCode,
    }).expect(204);

    const operationId = randomUUID();
    const link = {
      identityToken: randomUUID(),
      authorizationCode: 'synthetic-code',
      nonce: 'A'.repeat(43),
      password,
      consent: true,
    };
    const receiptPath = `/v1/auth/method-operations/${operationId}`;
    await post('/v1/auth/apple/link', link, operationId).expect(204);
    await post('/v1/auth/apple/link', link, operationId).expect(204);
    await http.get(receiptPath).set('Authorization', bearer).expect(200, {
      status: 'committed',
      action: 'apple_link',
    });

    const opened = await post(
      '/mvp/account',
      {
        baseMinor: '90000',
        coverageStart: '2026-11-14T12:00:00Z',
        referenceZone: 'America/Sao_Paulo',
      },
      randomUUID(),
    ).expect(201);
    const {
      account: { id: accountId },
    } = opened.body as { account: { id: string } };
    const movement = {
      accountId,
      type: 'expense',
      amountMinor: 20,
      currency: 'BRL',
      occurredAt: '2026-11-15T10:00:00Z',
      clientMutationId: randomUUID(),
      expectedRevision: '1',
    };
    const key = randomUUID();
    const applied = await post('/mvp/transactions', movement, key).expect(201);
    const replay = await post('/mvp/transactions', movement, key).expect(201);
    expect(replay.body).toEqual(applied.body);
    const owner = await database.query<{ user_id: string }>(
      'SELECT user_id FROM public.mvp_accounts WHERE account_id = $1',
      [accountId],
    );
    const userId = owner.rows[0].user_id;
    const counts = await database.query(
      `SELECT
        (SELECT count(*)::int FROM public.transactions WHERE account_id = $1) AS movements,
        (SELECT count(*)::int FROM public.idempotency_keys WHERE idempotency_key = $2) AS receipts,
        (SELECT count(*)::int FROM public.identity_method_receipts WHERE operation_id = $3) AS identity_receipts`,
      [accountId, key, operationId],
    );
    expect(counts.rows).toEqual([
      { movements: 1, receipts: 1, identity_receipts: 1 },
    ]);
    const unchecked = (checkId: string) =>
      database.query(
        `INSERT INTO public.mvp_balance_checks
         (id, user_id, account_id, observed_minor, reference_at, mvp_revision, mvp_write_key)
       VALUES ($1, $2, $3, 89980, '2026-11-16T00:00:00Z', 3, $4)`,
        [checkId, userId, accountId, key],
      );
    const addTemporaryCheckReceipt = (checkId: string) =>
      database.query(
        `INSERT INTO pg_temp.idempotency_keys
           (id, user_id, idempotency_key, response)
         VALUES ($1, $2, $3, $4::jsonb)`,
        [
          randomUUID(),
          userId,
          key,
          JSON.stringify({ id: checkId, accountId, revision: '3' }),
        ],
      );
    const checkId = randomUUID();
    await addTemporaryCheckReceipt(checkId);
    await expect(unchecked(checkId)).rejects.toMatchObject({
      code: '23514',
      constraint: 'mvp_check_receipt_required',
    });
    await createTemporaryShadows();
    await addTemporaryCheckReceipt(checkId);

    const suspend = {
      accountId,
      targetId: accountId,
      action: 'suspend_base',
      reason: 'Regression fixture',
    };
    const preview = await post('/mvp/audit-previews', suspend).expect(200);
    const { revision, previewToken } = preview.body as {
      revision: string;
      previewToken: string;
    };
    await post(
      '/mvp/audited-changes',
      {
        ...suspend,
        expectedRevision: revision,
        previewToken,
        confirmed: true,
      },
      randomUUID(),
    ).expect(201);
    await database.query(
      `INSERT INTO pg_temp.mvp_accounts (account_id, user_id, base_suspended)
       VALUES ($1, $2, false)`,
      [accountId, userId],
    );
    await expect(unchecked(checkId)).rejects.toMatchObject({
      code: '23514',
      constraint: 'mvp_base_suspended',
    });
    await createTemporaryShadows();

    const refreshTokenHash = createHash('sha256')
      .update(refreshToken)
      .digest('hex');
    const shadowedSession = await database.query(
      `INSERT INTO pg_temp.refresh_sessions
       SELECT * FROM public.refresh_sessions
       WHERE token_hash = $1 AND revoked_at IS NULL`,
      [refreshTokenHash],
    );
    expect(shadowedSession.rowCount).toBe(1);
    await post('/v1/auth/logout', { refreshToken }).expect(204);
    const revokedSession = await database.query<{ revoked: boolean }>(
      `SELECT revoked_at IS NOT NULL AS revoked
       FROM public.refresh_sessions WHERE token_hash = $1`,
      [refreshTokenHash],
    );
    expect(revokedSession.rows).toEqual([{ revoked: true }]);
    await http.get(receiptPath).set('Authorization', bearer).expect(401);
    await post('/v1/auth/refresh', { refreshToken }).expect(401);
  });

  afterAll(async () => {
    await app?.close();
    await pool?.end();
  });
});
