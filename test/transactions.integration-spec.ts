import { INestApplication, ValidationPipe } from '@nestjs/common';
import { createHistoricalTestingModule } from './historical-epoch.fixture';
import { readFileSync } from 'fs';
import {
  createHash,
  createHmac,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
} from 'crypto';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { Client, Pool, PoolClient } from 'pg';
import request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import { DatabaseService } from '../src/common/database/database.service';
import { AuthService } from '../src/modules/auth/auth.service';
import { AuthGuard } from '../src/modules/auth/auth.guard';
import { AccountsController } from '../src/modules/accounts/accounts.controller';
import { AccountsService } from '../src/modules/accounts/accounts.service';
import { MvpWriteIntentService } from '../src/modules/accounts/mvp-write-intent.service';
import { MvpCheckService } from '../src/modules/accounts/mvp-check.service';
import { MvpAccountController } from '../src/modules/accounts/mvp-account.controller';
import { MvpAccountService } from '../src/modules/accounts/mvp-account.service';
import { MvpRecoveryService } from '../src/modules/accounts/mvp-recovery.service';
import { MvpAuditService } from '../src/modules/accounts/mvp-audit.service';
import { TransactionsService } from '../src/modules/transactions/transactions.service';
import { MvpTransactionsController } from '../src/modules/transactions/mvp-transactions.controller';
import { TransactionsController } from '../src/modules/transactions/transactions.controller';
import {
  LocalRecoveryEvidenceStore,
  canonicalJson,
  hmacRecoveryReference,
  type RecoveryEvidenceInput,
  type SignedEvidenceRecord,
} from '../src/modules/recovery/recovery-evidence';
import { PostgresRecoveryProvenanceObserver } from '../src/modules/recovery/recovery-postgres-observer';
import { RecoveryAdmissionGuard } from '../src/modules/recovery/recovery-admission.guard';
import { RecoveryAdmissionService } from '../src/modules/recovery/recovery-admission';
import {
  classifyRecoveryItem,
  type RestoredRecoveryState,
} from '../src/modules/recovery/recovery-reconciliation';
import { RecoveryWriterEvidenceService } from '../src/modules/recovery/recovery-writer-evidence';

const databaseUrl = process.env.TEST_DATABASE_URL;
const describeWithDatabase = databaseUrl ? describe : describe.skip;

describeWithDatabase(
  'Authenticated transactions (PostgreSQL integration)',
  () => {
    const firstAccountId = '10000000-0000-4000-8000-000000000001';
    const secondAccountId = '20000000-0000-4000-8000-000000000001';
    const firstCategoryId = '10000000-0000-4000-8000-000000000002';
    const secondCategoryId = '20000000-0000-4000-8000-000000000002';
    const transactionBody = {
      accountId: firstAccountId,
      categoryId: firstCategoryId,
      type: 'expense',
      amountMinor: '1250',
      currency: 'BRL',
      description: 'Lunch',
      occurredAt: '2026-09-10T15:00:00.000000Z',
      clientMutationId: '10000000-0000-4000-8000-000000000003',
    };

    let app: INestApplication<App>;
    let pool: Pool;
    let firstUserId: string;
    let secondUserId: string;
    let firstAccessToken: string;
    let secondAccessToken: string;
    let firstRefreshToken: string;
    let fixtureEvidenceRoot: string;
    let fixtureStore: LocalRecoveryEvidenceStore;
    let fixtureEvidenceDb: DatabaseService;
    let financePassword: string;
    let financialWriterKey: Buffer;

    beforeAll(async () => {
      if (!databaseUrl) return;

      process.env.DATABASE_URL = databaseUrl;
      process.env.IDENTITY_DATABASE_URL = databaseUrl;
      process.env.PROOF_ISSUER_DATABASE_URL = databaseUrl;
      process.env.JWT_ACCESS_SECRET =
        'integration-test-secret-with-at-least-32-bytes';
      process.env.JWT_ISSUER = 'fintech-api-integration';
      process.env.JWT_AUDIENCE = 'fintech-clients-integration';

      pool = new Pool({ connectionString: databaseUrl });
      const database = await pool.query<{ current_database: string }>(
        'SELECT current_database()',
      );
      if (!database.rows[0].current_database.endsWith('_test')) {
        throw new Error('Integration tests require a database ending in _test');
      }

      await pool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public');
      await pool.query(readFileSync('db.sql', 'utf8'));
      await pool.query(
        readFileSync('migrations/20261202_er03_p04.sql', 'utf8'),
      );
      await pool.query(
        readFileSync('migrations/20261202_er03_p05.sql', 'utf8'),
      );
      await pool.query(
        readFileSync('migrations/20261203_v44b_durable_intents.sql', 'utf8'),
      );
      await pool.query(
        readFileSync('migrations/20261205_v5_legacy_writer_fence.sql', 'utf8'),
      );
      await pool.query(
        readFileSync(
          'migrations/20261205_v6a_coordinated_deletion.sql',
          'utf8',
        ),
      );
      await pool.query(
        readFileSync('migrations/20261206_v6b_recovery_provenance.sql', 'utf8'),
      );
      await pool.query(
        readFileSync(
          'migrations/20261206_v6b_identity_suppression_read.sql',
          'utf8',
        ),
      );
      await pool.query(
        readFileSync(
          'migrations/20261206_v6b_replay_account_creation.sql',
          'utf8',
        ),
      );
      await pool.query(
        readFileSync(
          'migrations/20261206_v6b_identity_method_witness.sql',
          'utf8',
        ),
      );
      await pool.query(
        readFileSync(
          'migrations/20261207_v6b_financial_writer_barrier.sql',
          'utf8',
        ),
      );
      await pool.query(
        readFileSync(
          'migrations/20261207_v6b_contextual_writer_barrier.sql',
          'utf8',
        ),
      );
      await pool.query(
        readFileSync(
          'migrations/20261207_v6b_local_writer_hardening.sql',
          'utf8',
        ),
      );
      await pool.query(
        readFileSync(
          'migrations/20261207_v6b_finance_sql_boundary.sql',
          'utf8',
        ),
      );
      await pool.query(
        readFileSync(
          'migrations/20261207_v6b_identity_sql_boundary.sql',
          'utf8',
        ),
      );
      financePassword = randomBytes(32).toString('hex');
      await pool.query(
        `CREATE ROLE finance_login LOGIN PASSWORD '${financePassword}' IN ROLE lenver_finance`,
      );

      fixtureEvidenceRoot = mkdtempSync(join(tmpdir(), 'lenver-v6b-suite-'));
      financialWriterKey = randomBytes(32);
      await pool.query(
        'INSERT INTO public.financial_writer_evidence_key(key_bytes) VALUES ($1)',
        [financialWriterKey],
      );
      const evidenceKeys = generateKeyPairSync('ed25519');
      const pinKeys = generateKeyPairSync('ed25519');
      fixtureStore = new LocalRecoveryEvidenceStore({
        evidencePath: join(fixtureEvidenceRoot, 'events', 'records.jsonl'),
        trustedHeadPath: join(fixtureEvidenceRoot, 'head', 'trusted.json'),
        pinnedHeadPath: join(fixtureEvidenceRoot, 'pin', 'pinned.json'),
        environmentId: `lenver-v6b-suite-${randomUUID()}`,
        publicKey: evidenceKeys.publicKey,
        privateKey: evidenceKeys.privateKey,
        pinnedHeadPublicKey: pinKeys.publicKey,
        pinnedHeadPrivateKey: pinKeys.privateKey,
      });
      fixtureEvidenceDb = new DatabaseService();
      const fixtureObserver = new PostgresRecoveryProvenanceObserver(
        fixtureEvidenceDb,
      );
      const fixtureEvidence = new RecoveryWriterEvidenceService({
        store: fixtureStore,
        provenance: (client) => fixtureObserver.observe(client),
        referenceKey: randomBytes(32),
        financialWriterKey,
      });
      const module = await createHistoricalTestingModule({
        imports: [AppModule],
      })
        .overrideProvider(RecoveryWriterEvidenceService)
        .useValue(fixtureEvidence)
        .compile();
      app = module.createNestApplication();
      app.useGlobalPipes(
        new ValidationPipe({
          whitelist: true,
          forbidNonWhitelisted: true,
          transform: true,
          validationError: { target: false, value: false },
        }),
      );
      await app.listen(0, '127.0.0.1');

      const first = await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: '  FIRST@Example.com ', password: 'correct horse' })
        .expect(201);
      const second = await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: 'second@example.com', password: 'correct horse' })
        .expect(201);

      const firstAuth = authBody(first.body as unknown);
      const secondAuth = authBody(second.body as unknown);
      firstAccessToken = firstAuth.accessToken;
      secondAccessToken = secondAuth.accessToken;
      firstRefreshToken = firstAuth.refreshToken;
      firstUserId = accessTokenSubject(firstAccessToken);
      secondUserId = accessTokenSubject(secondAccessToken);
      await pool.query(
        'UPDATE users SET email_verified_at = now() WHERE id = ANY($1::uuid[])',
        [[firstUserId, secondUserId]],
      );

      await pool.query(
        `
        INSERT INTO accounts (id, user_id, name, currency)
        VALUES ($1, $2, 'Main', 'BRL'), ($3, $4, 'Other', 'BRL')
      `,
        [firstAccountId, firstUserId, secondAccountId, secondUserId],
      );
      await pool.query(
        `
        INSERT INTO categories (id, user_id, name)
        VALUES ($1, $2, 'Food'), ($3, $4, 'Other')
      `,
        [firstCategoryId, firstUserId, secondCategoryId, secondUserId],
      );
    });

    it('normalizes email and keeps auth response contract stable', async () => {
      const stored = await pool.query<{
        email: string;
        password_hash: string;
      }>('SELECT email, password_hash FROM users WHERE id = $1', [firstUserId]);
      expect(stored.rows[0].email).toBe('first@example.com');
      expect(stored.rows[0].password_hash).toMatch(/^scrypt\$/);
      expect(stored.rows[0].password_hash).not.toContain('correct horse');
      const refresh = await pool.query<{ token_hash: string }>(
        'SELECT token_hash FROM refresh_sessions WHERE user_id = $1',
        [firstUserId],
      );
      expect(refresh.rows[0].token_hash).toMatch(/^[0-9a-f]{64}$/);
      expect(refresh.rows[0].token_hash).not.toBe(firstRefreshToken);
      expect(firstAccessToken.split('.')).toHaveLength(3);
      expect(firstRefreshToken).toEqual(expect.any(String));
    });

    it('rejects duplicate registration and invalid credentials', async () => {
      await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: 'FIRST@example.com', password: 'correct horse' })
        .expect(409);
      await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'first@example.com', password: 'wrong password' })
        .expect(401);
    });

    it('logs in, rotates refresh tokens, revokes a reused family, and logs out', async () => {
      const login = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'FIRST@example.com', password: 'correct horse' })
        .expect(200);
      const loginAuth = authBody(login.body as unknown);
      expect(loginAuth).toMatchObject({ tokenType: 'Bearer', expiresIn: 900 });

      const rotated = await request(app.getHttpServer())
        .post('/auth/refresh')
        .send({ refreshToken: loginAuth.refreshToken })
        .expect(200);
      const rotatedAuth = authBody(rotated.body as unknown);
      expect(rotatedAuth.refreshToken).not.toBe(loginAuth.refreshToken);

      await request(app.getHttpServer())
        .post('/auth/refresh')
        .send({ refreshToken: loginAuth.refreshToken })
        .expect(401);
      await request(app.getHttpServer())
        .post('/auth/refresh')
        .send({ refreshToken: rotatedAuth.refreshToken })
        .expect(401);

      const freshLogin = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'first@example.com', password: 'correct horse' })
        .expect(200);
      const freshLoginAuth = authBody(freshLogin.body as unknown);
      await request(app.getHttpServer())
        .post('/auth/logout')
        .send({ refreshToken: freshLoginAuth.refreshToken })
        .expect(204)
        .expect('');
      await request(app.getHttpServer())
        .post('/auth/refresh')
        .send({ refreshToken: freshLoginAuth.refreshToken })
        .expect(401);
    });

    it('revokes descendants when reuse races with successor rotation', async () => {
      const login = authBody(
        (
          await request(app.getHttpServer())
            .post('/auth/login')
            .send({
              email: 'first@example.com',
              password: 'correct horse',
            })
            .expect(200)
        ).body as unknown,
      );
      const firstRotation = authBody(
        (
          await request(app.getHttpServer())
            .post('/auth/refresh')
            .send({ refreshToken: login.refreshToken })
            .expect(200)
        ).body as unknown,
      );
      const blocker = await pool.connect();

      try {
        await blocker.query('BEGIN');
        await blocker.query(
          `SELECT 1 FROM refresh_sessions WHERE token_hash = $1 FOR UPDATE`,
          [hashRefreshToken(firstRotation.refreshToken)],
        );

        const {
          rows: [{ pid: blockerPid }],
        } = await blocker.query<{ pid: number }>(
          'SELECT pg_backend_pid() AS pid',
        );
        const successorRotation = request(app.getHttpServer())
          .post('/auth/refresh')
          .send({ refreshToken: firstRotation.refreshToken })
          .then((response) => response);
        await waitForBlockedAuthOperations(pool, blockerPid, 1);

        const reuse = request(app.getHttpServer())
          .post('/auth/refresh')
          .send({ refreshToken: login.refreshToken })
          .then((response) => response);
        await waitForBlockedAuthOperations(pool, blockerPid, 2);

        await blocker.query('COMMIT');
        const [rotationResponse, reuseResponse] = await Promise.all([
          successorRotation,
          reuse,
        ]);
        expect(rotationResponse.status).toBe(200);
        expect(reuseResponse.status).toBe(401);

        const descendant = authBody(rotationResponse.body as unknown);
        await request(app.getHttpServer())
          .post('/auth/refresh')
          .send({ refreshToken: descendant.refreshToken })
          .expect(401);
      } finally {
        await rollbackAndRelease(blocker);
      }
    });

    it('returns 201 for a valid owned account and category', async () => {
      const response = await postTransaction(
        firstAccessToken,
        '10000000-0000-4000-8000-000000000004',
        transactionBody,
      ).expect(201);
      expect(response.body).toMatchObject(transactionBodyWithoutMutationId());
    });

    it('denies direct finance inserts and rejects an invalid database attestation', async () => {
      const connection = new URL(databaseUrl!);
      connection.username = 'finance_login';
      connection.password = financePassword;
      const client = new Client({ connectionString: connection.href });
      const movementId = randomUUID();
      await client.connect();
      try {
        const {
          rows: [privileges],
        } = await client.query<{
          canInsert: boolean;
          canCall: boolean;
        }>(`SELECT has_table_privilege(current_user, 'public.transactions', 'INSERT') AS "canInsert",
          has_function_privilege(current_user,
            'public.insert_authorized_transaction(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)',
            'EXECUTE') AS "canCall"`);
        expect(privileges).toEqual({ canInsert: false, canCall: true });

        await expect(
          client.query(
            `INSERT INTO public.transactions
              (id, user_id, account_id, type, amount_minor, currency, occurred_at)
             VALUES ($1,$2,$3,'expense',100,'BRL',clock_timestamp())`,
            [movementId, firstUserId, firstAccountId],
          ),
        ).rejects.toMatchObject({ code: '42501' });

        const key = randomUUID();
        const row = {
          id: movementId,
          user_id: firstUserId,
          account_id: firstAccountId,
          category_id: null,
          type: 'expense',
          amount_minor: '100',
          currency: 'BRL',
          description: 'unattested SQL attempt',
          occurred_at: new Date().toISOString(),
          mvp_write_key: null,
          mvp_revision: null,
        };
        await client.query('BEGIN');
        await expect(
          client.query(
            `SELECT public.insert_authorized_transaction(
              $1::text,$2::uuid,$3::text,$4::jsonb,NULL::uuid,NULL::text,
              $5::text,$6::bigint,$7::bytea)`,
            [
              `transactions.create:${key}`,
              firstUserId,
              '0'.repeat(64),
              JSON.stringify(row),
              '0'.repeat(64),
              Date.now() + 5_000,
              Buffer.alloc(32),
            ],
          ),
        ).rejects.toMatchObject({ code: '42501' });
        await client.query('ROLLBACK');
      } finally {
        await client.end();
      }
      const { rowCount } = await pool.query(
        'SELECT 1 FROM public.transactions WHERE id = $1',
        [movementId],
      );
      expect(rowCount).toBe(0);
    });

    it('requires an authorized durable reservation for each legacy write', async () => {
      const key = randomKey();
      const body = {
        ...transactionBody,
        description: 'Reservation-bound legacy write',
        clientMutationId: randomUUID(),
      };

      const unreserved = await request(app.getHttpServer())
        .post('/transactions')
        .set('Authorization', `Bearer ${firstAccessToken}`)
        .set('Idempotency-Key', key)
        .send(body)
        .expect(409);
      expect(unreserved.body.code).toBe('INTENT_RESERVATION_REQUIRED');

      await request(app.getHttpServer())
        .post('/transactions/reserve')
        .set('Authorization', `Bearer ${firstAccessToken}`)
        .set('Idempotency-Key', key)
        .send(body)
        .expect(200);

      const foreignHolder = await request(app.getHttpServer())
        .post('/transactions')
        .set('Authorization', `Bearer ${secondAccessToken}`)
        .set('Idempotency-Key', key)
        .send(body)
        .expect(409);
      expect(foreignHolder.body.code).toBe('INTENT_RESERVATION_REQUIRED');

      const beforeCommit = await pool.query<{
        intent_count: number;
        receipt_count: number;
        movement_count: number;
      }>(
        `SELECT
           (SELECT count(*)::int FROM public.mvp_write_intents
            WHERE holder = $1 AND intent_key = $2) AS intent_count,
           (SELECT count(*)::int FROM public.idempotency_keys
            WHERE user_id = $1 AND idempotency_key = $2) AS receipt_count,
           (SELECT count(*)::int FROM public.transactions
            WHERE user_id = $1 AND account_id = $3 AND description = $4) AS movement_count`,
        [firstUserId, key, firstAccountId, body.description],
      );
      expect(beforeCommit.rows[0]).toEqual({
        intent_count: 1,
        receipt_count: 0,
        movement_count: 0,
      });

      const committed = await request(app.getHttpServer())
        .post('/transactions')
        .set('Authorization', `Bearer ${firstAccessToken}`)
        .set('Idempotency-Key', key)
        .send(body)
        .expect(201);
      const replay = await request(app.getHttpServer())
        .post('/transactions')
        .set('Authorization', `Bearer ${firstAccessToken}`)
        .set('Idempotency-Key', key)
        .send(body)
        .expect(201);
      expect(replay.body).toEqual(committed.body);

      const afterReplay = await pool.query<{
        status: string;
        receipt_count: number;
        movement_count: number;
      }>(
        `SELECT i.status,
           (SELECT count(*)::int FROM public.idempotency_keys k
            WHERE k.user_id = $1 AND k.idempotency_key = $2) AS receipt_count,
           (SELECT count(*)::int FROM public.transactions t
            WHERE t.user_id = $1 AND t.account_id = $3 AND t.description = $4) AS movement_count
         FROM public.mvp_write_intents i
         WHERE i.holder = $1 AND i.intent_key = $2`,
        [firstUserId, key, firstAccountId, body.description],
      );
      expect(afterReplay.rows[0]).toEqual({
        status: 'committed',
        receipt_count: 1,
        movement_count: 1,
      });
    });

    it('covers the versioned MVP writer through HTTP, its admission guard, and same-key recovery', async () => {
      if (!databaseUrl) return;
      await pool.query(`
        DO $$ BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lenver_v6_test_runtime') THEN
            EXECUTE 'CREATE ROLE lenver_v6_test_runtime LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS';
          END IF;
        END $$;
        ALTER ROLE lenver_v6_test_runtime LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
        GRANT lenver_finance TO lenver_v6_test_runtime;
      `);

      const runtimeDatabaseUrl = new URL(databaseUrl);
      runtimeDatabaseUrl.username = 'lenver_v6_test_runtime';
      runtimeDatabaseUrl.password = '';
      const priorDatabaseUrl = process.env.DATABASE_URL;
      process.env.DATABASE_URL = runtimeDatabaseUrl.toString();
      const runtimeDb = new DatabaseService();
      const httpDb = new DatabaseService();
      process.env.DATABASE_URL = priorDatabaseUrl;

      const mvpAuth = await app.get(AuthService).register({
        email: `jk-transaction-${randomUUID()}@example.com`,
        password: 'correct horse',
      });
      const mvpUserId = accessTokenSubject(mvpAuth.accessToken);
      const mvpAccountId = randomUUID();
      await pool.query(
        'UPDATE public.users SET email_verified_at = now() WHERE id = $1',
        [mvpUserId],
      );
      await pool.query(
        `INSERT INTO public.accounts (id, user_id, name, currency)
         VALUES ($1, $2, 'J/K movement test', 'BRL')`,
        [mvpAccountId, mvpUserId],
      );

      const root = mkdtempSync(join(tmpdir(), 'lenver-v6b-writer-'));
      const evidenceKeys = generateKeyPairSync('ed25519');
      const pinKeys = generateKeyPairSync('ed25519');
      const referenceKey = randomBytes(32);
      const store = new LocalRecoveryEvidenceStore({
        evidencePath: join(root, 'events', 'records.jsonl'),
        trustedHeadPath: join(root, 'head', 'trusted.json'),
        pinnedHeadPath: join(root, 'pin', 'pinned.json'),
        environmentId: `lenver-v6b-test-${randomUUID()}`,
        publicKey: evidenceKeys.publicKey,
        privateKey: evidenceKeys.privateKey,
        pinnedHeadPublicKey: pinKeys.publicKey,
        pinnedHeadPrivateKey: pinKeys.privateKey,
      });
      const observer = new PostgresRecoveryProvenanceObserver(runtimeDb);
      const parallel = recoveryProvenancePair(observer);
      const key = randomUUID();
      let failIndependentConfirmation = false;
      let intentWasBeforeMutation = false;
      interceptRecoveryAppend(store, async (input) => {
        if (input.eventType === 'INTENT_RESERVED') {
          const state = await pool.query<{
            movement_count: number;
            receipt_count: number;
          }>(
            `SELECT
                 (SELECT count(*)::int FROM public.transactions WHERE user_id = $1 AND description = $2) AS movement_count,
                 (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $3) AS receipt_count`,
            [mvpUserId, 'J/K confirmation boundary', key],
          );
          intentWasBeforeMutation =
            state.rows[0].movement_count === 0 &&
            state.rows[0].receipt_count === 0;
        }
        if (
          input.eventType === 'EFFECT_COMMITTED' &&
          failIndependentConfirmation
        ) {
          failIndependentConfirmation = false;
          throw new Error('Injected J/K confirmation loss');
        }
      });
      const evidence = new RecoveryWriterEvidenceService({
        store,
        provenance: (client) =>
          client ? observer.observe(client) : parallel.observe(),
        referenceKey,
        financialWriterKey,
      });
      const service = new TransactionsService(
        runtimeDb,
        new MvpWriteIntentService(runtimeDb, evidence),
        evidence,
      );
      const body = {
        accountId: mvpAccountId,
        type: 'expense',
        amountMinor: '1250',
        currency: 'BRL',
        description: 'J/K confirmation boundary',
        occurredAt: '2026-09-10T15:00:00.000000Z',
        clientMutationId: randomUUID(),
        expectedRevision: '1',
      };
      let httpApp: INestApplication<App> | undefined;

      try {
        await pool.query(
          `INSERT INTO public.mvp_accounts (user_id, account_id, base_minor, coverage_start, reference_zone)
           VALUES ($1, $2, 50000, '2026-01-01T00:00:00Z', 'America/Sao_Paulo')
           ON CONFLICT (user_id) DO NOTHING`,
          [mvpUserId, mvpAccountId],
        );
        const active = await pool.query<{
          account_id: string;
          revision: string;
        }>(
          'SELECT account_id, revision::text FROM public.mvp_accounts WHERE user_id = $1',
          [mvpUserId],
        );
        expect(active.rows[0]).toEqual({
          account_id: mvpAccountId,
          revision: '1',
        });

        const role = await runtimeDb.query<{
          privileged: boolean;
          monitors: boolean;
          canObserve: boolean;
        }>(
          `SELECT r.rolsuper AS privileged,
                  pg_catalog.pg_has_role(current_user, 'pg_monitor', 'MEMBER') AS monitors,
                  pg_catalog.has_function_privilege(current_user, 'public.lenver_recovery_provenance()', 'EXECUTE') AS "canObserve"
             FROM pg_catalog.pg_roles r WHERE r.rolname = current_user`,
        );
        expect(role.rows[0]).toEqual({
          privileged: false,
          monitors: false,
          canObserve: true,
        });
        expect(await observer.observe()).toMatchObject({
          schemaMarker: expect.any(String),
          sourcePosition: expect.stringMatching(/^\d+\/[0-9A-F]+$/),
        });

        // The fixture admits only the two routes being proved; other writers stay fenced.
        const admittedWriters = new Set([
          'POST /mvp/transactions',
          'POST /mvp/transactions/reserve',
        ]);
        const isWriterCovered = jest.fn((writer: string) =>
          Promise.resolve(admittedWriters.has(writer)),
        );
        const admission = {
          isWriterCovered,
          isRouteAdmitted: (route: string) => isWriterCovered(route),
          isSyntheticLaneRequested: () => false,
        };
        const httpModule = await createHistoricalTestingModule({
          controllers: [MvpTransactionsController, TransactionsController],
          providers: [
            AuthGuard,
            RecoveryAdmissionGuard,
            { provide: AuthService, useValue: app.get(AuthService) },
            { provide: DatabaseService, useValue: httpDb },
            { provide: TransactionsService, useValue: service },
            {
              provide: RecoveryAdmissionService,
              useValue: admission,
            },
          ],
        }).compile();
        httpApp = httpModule.createNestApplication<INestApplication<App>>();
        httpApp.useGlobalGuards(httpApp.get(RecoveryAdmissionGuard));
        httpApp.useGlobalPipes(
          new ValidationPipe({
            whitelist: true,
            forbidNonWhitelisted: true,
            transform: true,
          }),
        );
        await httpApp.listen(0, '127.0.0.1');

        await request(httpApp.getHttpServer())
          .post('/transactions')
          .set('Authorization', `Bearer ${mvpAuth.accessToken}`)
          .expect(503);
        const reservationMovementRequest = (terms = body) =>
          request(httpApp!.getHttpServer())
            .post('/mvp/transactions/reserve')
            .set('Authorization', `Bearer ${mvpAuth.accessToken}`)
            .set('Idempotency-Key', key)
            .send(terms);
        const [reservationMovement, secondreservationMovement] =
          await Promise.all([
            reservationMovementRequest().expect(200),
            reservationMovementRequest().expect(200),
          ]);
        expect(secondreservationMovement.body).toEqual(
          reservationMovement.body,
        );
        const [, conflictreservationMovement] = await Promise.all([
          reservationMovementRequest().expect(200),
          reservationMovementRequest({ ...body, amountMinor: '1251' }).expect(
            409,
          ),
        ]);
        expect(conflictreservationMovement.body.code).toBe(
          'IDEMPOTENCY_CONFLICT',
        );
        expect(intentWasBeforeMutation).toBe(true);
        expect(
          (await store.readVerifiedRecords()).map((record) => record.eventType),
        ).toEqual(['INTENT_RESERVED']);

        failIndependentConfirmation = true;
        await request(httpApp.getHttpServer())
          .post('/mvp/transactions')
          .set('Authorization', `Bearer ${mvpAuth.accessToken}`)
          .set('Idempotency-Key', key)
          .send(body)
          .expect(503);

        const committed = await pool.query<{
          movement_count: number;
          receipt_count: number;
          account_revision: string;
        }>(
          `SELECT
             (SELECT count(*)::int FROM public.transactions WHERE user_id = $1 AND description = $2) AS movement_count,
             (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $3) AS receipt_count,
             (SELECT revision::text FROM public.mvp_accounts WHERE user_id = $1) AS account_revision`,
          [mvpUserId, body.description, key],
        );
        expect(committed.rows[0]).toEqual({
          movement_count: 1,
          receipt_count: 1,
          account_revision: '2',
        });

        parallel.arm();
        const replayRequest = (terms = body) =>
          request(httpApp!.getHttpServer())
            .post('/mvp/transactions')
            .set('Authorization', `Bearer ${mvpAuth.accessToken}`)
            .set('Idempotency-Key', key)
            .send(terms);
        const [replay, secondreplay] = await Promise.all([
          replayRequest().expect(201),
          replayRequest().expect(201),
        ]);
        expect(secondreplay.body).toEqual(replay.body);
        expect(replay.body).toMatchObject({ revision: '2' });
        const retried = await pool.query<{
          movement_count: number;
          receipt_count: number;
        }>(
          `SELECT
             (SELECT count(*)::int FROM public.transactions WHERE user_id = $1 AND description = $2) AS movement_count,
             (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $3) AS receipt_count`,
          [mvpUserId, body.description, key],
        );
        expect(retried.rows[0]).toEqual({
          movement_count: 1,
          receipt_count: 1,
        });
        expect(
          (await store.readVerifiedRecords()).map((record) => record.eventType),
        ).toEqual(['INTENT_RESERVED', 'EFFECT_COMMITTED']);
        const terminal = (await store.readVerifiedRecords())[1];
        await expectCommittedReservation(
          pool,
          mvpUserId,
          key,
          terminal.requestDigest!,
          referenceKey,
        );
        expect(terminal).toMatchObject({
          previousRevision: '1',
          revision: '2',
        });

        const persisted = await pool.query<{
          id: string;
          account_id: string;
          type: string;
          amount_minor: string;
          currency: string;
          description: string | null;
          occurred_at: string;
          previous_revision: string;
          revision: string;
          receipt: object;
        }>(
          `SELECT t.id, t.account_id, t.type, t.amount_minor::text, t.currency, t.description,
             to_char(t.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS occurred_at,
             (t.mvp_revision - 1)::text AS previous_revision, t.mvp_revision::text AS revision,
             k.response AS receipt
           FROM public.transactions t
           JOIN public.idempotency_keys k ON k.user_id = t.user_id AND k.idempotency_key = t.mvp_write_key
           WHERE t.user_id = $1 AND t.mvp_write_key = $2`,
          [mvpUserId, key],
        );
        expect(persisted.rows).toHaveLength(1);
        const row = persisted.rows[0];
        const restored = {
          requestDigest: terminal.requestDigest,
          effectDigest: hmacRecoveryReference(
            canonicalJson({
              id: row.id,
              accountId: row.account_id,
              type: row.type,
              amountMinor: row.amount_minor,
              currency: row.currency,
              description: row.description,
              occurredAt: row.occurred_at,
              previousRevision: row.previous_revision,
              revision: row.revision,
            }),
            referenceKey,
          ),
          receiptDigest: hmacRecoveryReference(
            canonicalJson(row.receipt),
            referenceKey,
          ),
          revision: row.revision,
        };
        await expectReconciledPair(store, terminal, restored);
        expect(admission.isWriterCovered).toHaveBeenCalledWith(
          'POST /mvp/transactions/reserve',
        );
        expect(admission.isWriterCovered).toHaveBeenCalledWith(
          'POST /mvp/transactions',
        );
      } finally {
        if (httpApp) await httpApp.close();
        else await httpDb.onModuleDestroy();
        await runtimeDb.onModuleDestroy();
        await pool.query(
          'REVOKE lenver_finance FROM lenver_v6_test_runtime; DROP ROLE IF EXISTS lenver_v6_test_runtime',
        );
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('covers the MVP balance-check writer through HTTP and same-key recovery', async () => {
      await pool.query(`
        DO $$ BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lenver_v6_test_runtime') THEN
            EXECUTE 'CREATE ROLE lenver_v6_test_runtime LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS';
          END IF;
        END $$;
        ALTER ROLE lenver_v6_test_runtime LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
        GRANT lenver_finance TO lenver_v6_test_runtime;
      `);
      const runtimeUrl = new URL(databaseUrl!);
      runtimeUrl.username = 'lenver_v6_test_runtime';
      runtimeUrl.password = '';
      const priorDatabaseUrl = process.env.DATABASE_URL;
      process.env.DATABASE_URL = runtimeUrl.toString();
      const runtimeDb = new DatabaseService();
      const httpDb = new DatabaseService();
      process.env.DATABASE_URL = priorDatabaseUrl;

      const root = mkdtempSync(join(tmpdir(), 'lenver-v6b-check-writer-'));
      const evidenceKeys = generateKeyPairSync('ed25519');
      const pinKeys = generateKeyPairSync('ed25519');
      const referenceKey = randomBytes(32);
      const store = new LocalRecoveryEvidenceStore({
        evidencePath: join(root, 'events', 'records.jsonl'),
        trustedHeadPath: join(root, 'head', 'trusted.json'),
        pinnedHeadPath: join(root, 'pin', 'pinned.json'),
        environmentId: `lenver-v6b-check-test-${randomUUID()}`,
        publicKey: evidenceKeys.publicKey,
        privateKey: evidenceKeys.privateKey,
        pinnedHeadPublicKey: pinKeys.publicKey,
        pinnedHeadPrivateKey: pinKeys.privateKey,
      });
      const observer = new PostgresRecoveryProvenanceObserver(runtimeDb);
      const parallel = recoveryProvenancePair(observer);
      const key = randomUUID();
      const checkAccountId = randomUUID();
      const body = {
        accountId: checkAccountId,
        observedMinor: '48000',
        referenceAt: '2026-09-10T15:00:00.000000Z',
        expectedRevision: '1',
      };
      let checkUserId = '';
      let checkAccessToken = '';
      let intentWasBeforeMutation = false;
      let failIndependentConfirmation = false;
      interceptRecoveryAppend(store, async (input) => {
        if (input.eventType === 'INTENT_RESERVED') {
          const state = await pool.query<{
            check_count: number;
            receipt_count: number;
          }>(
            `SELECT
                 (SELECT count(*)::int FROM public.mvp_balance_checks WHERE user_id = $1 AND mvp_write_key = $2) AS check_count,
                 (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $2) AS receipt_count`,
            [checkUserId, key],
          );
          intentWasBeforeMutation =
            state.rows[0].check_count === 0 &&
            state.rows[0].receipt_count === 0;
        }
        if (
          input.eventType === 'EFFECT_COMMITTED' &&
          failIndependentConfirmation
        ) {
          failIndependentConfirmation = false;
          throw new Error('Injected J/K confirmation loss');
        }
      });
      const evidence = new RecoveryWriterEvidenceService({
        store,
        provenance: (client) =>
          client ? observer.observe(client) : parallel.observe(),
        referenceKey,
        financialWriterKey,
      });
      const service = new MvpCheckService(
        runtimeDb,
        new MvpWriteIntentService(runtimeDb, evidence),
        evidence,
      );
      const admittedWriters = new Set([
        'POST /mvp/checks',
        'POST /mvp/checks/reserve',
      ]);
      const isWriterCovered = jest.fn((writer: string) =>
        Promise.resolve(admittedWriters.has(writer)),
      );
      const admission = {
        isWriterCovered,
        isRouteAdmitted: (route: string) => isWriterCovered(route),
        isSyntheticLaneRequested: () => false,
      };
      let httpApp: INestApplication<App> | undefined;

      try {
        const auth = await app.get(AuthService).register({
          email: `jk-check-${randomUUID()}@example.com`,
          password: 'correct horse',
        });
        checkAccessToken = auth.accessToken;
        checkUserId = accessTokenSubject(checkAccessToken);
        await pool.query(
          'UPDATE public.users SET email_verified_at = now() WHERE id = $1',
          [checkUserId],
        );
        await pool.query(
          `INSERT INTO public.accounts (id, user_id, name, currency)
           VALUES ($1, $2, 'J/K check test', 'BRL')`,
          [checkAccountId, checkUserId],
        );
        await pool.query(
          `INSERT INTO public.mvp_accounts (user_id, account_id, base_minor, coverage_start, reference_zone)
           VALUES ($1, $2, 50000, '2026-01-01T00:00:00Z', 'America/Sao_Paulo')`,
          [checkUserId, checkAccountId],
        );
        const initial = await pool.query<{ revision: string }>(
          'SELECT revision::text FROM public.mvp_accounts WHERE user_id = $1 AND account_id = $2',
          [checkUserId, checkAccountId],
        );
        expect(initial.rows[0].revision).toBe('1');
        expect(await observer.observe()).toMatchObject({
          schemaMarker: expect.any(String),
          sourcePosition: expect.stringMatching(/^\d+\/[0-9A-F]+$/),
        });
        const role = await runtimeDb.query<{
          privileged: boolean;
          monitors: boolean;
          canObserve: boolean;
        }>(
          `SELECT r.rolsuper AS privileged,
                  pg_catalog.pg_has_role(current_user, 'pg_monitor', 'MEMBER') AS monitors,
                  pg_catalog.has_function_privilege(current_user, 'public.lenver_recovery_provenance()', 'EXECUTE') AS "canObserve"
             FROM pg_catalog.pg_roles r WHERE r.rolname = current_user`,
        );
        expect(role.rows[0]).toEqual({
          privileged: false,
          monitors: false,
          canObserve: true,
        });
        const httpModule = await createHistoricalTestingModule({
          controllers: [MvpAccountController],
          providers: [
            AuthGuard,
            RecoveryAdmissionGuard,
            { provide: AuthService, useValue: app.get(AuthService) },
            { provide: DatabaseService, useValue: httpDb },
            { provide: MvpCheckService, useValue: service },
            { provide: MvpAccountService, useValue: {} },
            { provide: MvpRecoveryService, useValue: {} },
            { provide: MvpAuditService, useValue: {} },
            {
              provide: RecoveryAdmissionService,
              useValue: admission,
            },
          ],
        }).compile();
        httpApp = httpModule.createNestApplication<INestApplication<App>>();
        httpApp.useGlobalGuards(httpApp.get(RecoveryAdmissionGuard));
        httpApp.useGlobalPipes(
          new ValidationPipe({
            whitelist: true,
            forbidNonWhitelisted: true,
            transform: true,
          }),
        );
        await httpApp.listen(0, '127.0.0.1');

        const reservationRequest = (terms = body) =>
          request(httpApp!.getHttpServer())
            .post('/mvp/checks/reserve')
            .set('Authorization', `Bearer ${checkAccessToken}`)
            .set('Idempotency-Key', key)
            .send(terms);
        const [reservation, secondreservation] = await Promise.all([
          reservationRequest().expect(200),
          reservationRequest().expect(200),
        ]);
        expect(secondreservation.body).toEqual(reservation.body);
        const [, conflictreservation] = await Promise.all([
          reservationRequest().expect(200),
          reservationRequest({ ...body, observedMinor: '48001' }).expect(409),
        ]);
        expect(conflictreservation.body).toMatchObject({
          code: 'IDEMPOTENCY_CONFLICT',
        });
        expect(reservation.body).toMatchObject({ intent: { terms: body } });
        expect(intentWasBeforeMutation).toBe(true);
        expect(
          (await store.readVerifiedRecords()).map((record) => record.eventType),
        ).toEqual(['INTENT_RESERVED']);

        failIndependentConfirmation = true;
        await request(httpApp.getHttpServer())
          .post('/mvp/checks')
          .set('Authorization', `Bearer ${checkAccessToken}`)
          .set('Idempotency-Key', key)
          .send(body)
          .expect(503);
        const committed = await pool.query<{
          check_count: number;
          receipt_count: number;
          revision: string;
        }>(
          `SELECT
             (SELECT count(*)::int FROM public.mvp_balance_checks WHERE user_id = $1 AND mvp_write_key = $2) AS check_count,
             (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $2) AS receipt_count,
             (SELECT revision::text FROM public.mvp_accounts WHERE user_id = $1) AS revision`,
          [checkUserId, key],
        );
        expect(committed.rows[0]).toEqual({
          check_count: 1,
          receipt_count: 1,
          revision: '2',
        });

        parallel.arm();
        const replayRequest = (terms = body) =>
          request(httpApp!.getHttpServer())
            .post('/mvp/checks')
            .set('Authorization', `Bearer ${checkAccessToken}`)
            .set('Idempotency-Key', key)
            .send(terms);
        const [replay, secondreplay] = await Promise.all([
          replayRequest().expect(201),
          replayRequest().expect(201),
        ]);
        expect(secondreplay.body).toEqual(replay.body);
        expect(replay.body).toMatchObject({ revision: '2' });
        const recovered = await pool.query<{
          check_count: number;
          receipt_count: number;
          revision: string;
        }>(
          `SELECT
             (SELECT count(*)::int FROM public.mvp_balance_checks WHERE user_id = $1 AND mvp_write_key = $2) AS check_count,
             (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $2) AS receipt_count,
             (SELECT revision::text FROM public.mvp_accounts WHERE user_id = $1) AS revision`,
          [checkUserId, key],
        );
        expect(recovered.rows[0]).toEqual({
          check_count: 1,
          receipt_count: 1,
          revision: '2',
        });
        const records = await store.readVerifiedRecords();
        expect(records.map((record) => record.eventType)).toEqual([
          'INTENT_RESERVED',
          'EFFECT_COMMITTED',
        ]);
        const terminal = records[1];
        await expectCommittedReservation(
          pool,
          checkUserId,
          key,
          terminal.requestDigest!,
          referenceKey,
        );
        expect(terminal).toMatchObject({
          previousRevision: '1',
          revision: '2',
        });

        const persisted = await pool.query<{
          id: string;
          account_id: string;
          observed_minor: string;
          reference_at: string;
          base_confirmed_at: string;
          original_calculated_minor: string;
          original_difference_minor: string;
          created_at: string;
          previous_revision: string;
          revision: string;
          request_hash: string;
          receipt: object;
        }>(
          `SELECT c.id, c.account_id, c.observed_minor::text,
             to_char(c.reference_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS reference_at,
             to_char(c.base_confirmed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS base_confirmed_at,
             c.original_calculated_minor::text, c.original_difference_minor::text,
             to_char(c.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at,
             (c.mvp_revision - 1)::text AS previous_revision, c.mvp_revision::text AS revision,
             k.request_hash, k.response AS receipt
           FROM public.mvp_balance_checks c
           JOIN public.idempotency_keys k ON k.user_id = c.user_id AND k.idempotency_key = c.mvp_write_key
           WHERE c.user_id = $1 AND c.mvp_write_key = $2`,
          [checkUserId, key],
        );
        expect(persisted.rows).toHaveLength(1);
        const row = persisted.rows[0];
        const requestHash = createHash('sha256')
          .update(
            JSON.stringify([
              'mvp.check.confirm',
              1,
              checkUserId,
              {
                accountId: body.accountId.toLowerCase(),
                observedMinor: body.observedMinor,
                referenceAt: body.referenceAt,
              },
              body.expectedRevision,
            ]),
          )
          .digest('hex');
        expect(row.request_hash).toBe(requestHash);
        expect(terminal.requestDigest).toBe(
          hmacRecoveryReference(requestHash, referenceKey),
        );
        await expectReconciledPair(store, terminal, {
          requestDigest: terminal.requestDigest,
          effectDigest: hmacRecoveryReference(
            canonicalJson({
              id: row.id,
              accountId: row.account_id,
              observedMinor: row.observed_minor,
              referenceAt: row.reference_at,
              baseConfirmedAt: row.base_confirmed_at,
              originalCalculatedMinor: row.original_calculated_minor,
              originalDifferenceMinor: row.original_difference_minor,
              createdAt: row.created_at,
              previousRevision: row.previous_revision,
              revision: row.revision,
            }),
            referenceKey,
          ),
          receiptDigest: hmacRecoveryReference(
            canonicalJson(row.receipt),
            referenceKey,
          ),
          revision: row.revision,
        });
        expect(admission.isWriterCovered).toHaveBeenCalledWith(
          'POST /mvp/checks/reserve',
        );
        expect(admission.isWriterCovered).toHaveBeenCalledWith(
          'POST /mvp/checks',
        );
      } finally {
        if (httpApp) await httpApp.close();
        else await httpDb.onModuleDestroy();
        await runtimeDb.onModuleDestroy();
        await pool.query(
          'REVOKE lenver_finance FROM lenver_v6_test_runtime; DROP ROLE IF EXISTS lenver_v6_test_runtime',
        );
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('covers account opening and legacy writers without inventing revisions', async () => {
      await pool.query(`
        DO $$ BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lenver_v6_test_runtime') THEN
            EXECUTE 'CREATE ROLE lenver_v6_test_runtime LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS';
          END IF;
        END $$;
        ALTER ROLE lenver_v6_test_runtime LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
        GRANT lenver_finance TO lenver_v6_test_runtime;
      `);
      const runtimeUrl = new URL(databaseUrl!);
      runtimeUrl.username = 'lenver_v6_test_runtime';
      runtimeUrl.password = '';
      const priorDatabaseUrl = process.env.DATABASE_URL;
      process.env.DATABASE_URL = runtimeUrl.toString();
      const runtimeDb = new DatabaseService();
      const httpDb = new DatabaseService();
      process.env.DATABASE_URL = priorDatabaseUrl;

      const root = mkdtempSync(join(tmpdir(), 'lenver-v6b-account-writers-'));
      const evidenceKeys = generateKeyPairSync('ed25519');
      const pinKeys = generateKeyPairSync('ed25519');
      const referenceKey = randomBytes(32);
      const store = new LocalRecoveryEvidenceStore({
        evidencePath: join(root, 'events', 'records.jsonl'),
        trustedHeadPath: join(root, 'head', 'trusted.json'),
        pinnedHeadPath: join(root, 'pin', 'pinned.json'),
        environmentId: `lenver-v6b-account-writers-${randomUUID()}`,
        publicKey: evidenceKeys.publicKey,
        privateKey: evidenceKeys.privateKey,
        pinnedHeadPublicKey: pinKeys.publicKey,
        pinnedHeadPrivateKey: pinKeys.privateKey,
      });
      const observer = new PostgresRecoveryProvenanceObserver(runtimeDb);
      const parallel = recoveryProvenancePair(observer);
      let failNextConfirmation = false;
      let accountIntentPrecededWrite = false;
      interceptRecoveryAppend(store, async (input) => {
        if (
          input.eventType === 'INTENT_RESERVED' &&
          input.operationRef?.startsWith('accounts.create.v2:')
        ) {
          const existing = await pool.query(
            'SELECT 1 FROM public.accounts WHERE name = $1',
            ['J/K legacy account'],
          );
          accountIntentPrecededWrite = existing.rowCount === 0;
        }
        if (input.eventType === 'EFFECT_COMMITTED' && failNextConfirmation) {
          failNextConfirmation = false;
          throw new Error('Injected independent confirmation loss');
        }
      });
      const evidence = new RecoveryWriterEvidenceService({
        store,
        provenance: (client) =>
          client ? observer.observe(client) : parallel.observe(),
        referenceKey,
        financialWriterKey,
      });
      const intents = new MvpWriteIntentService(runtimeDb, evidence);
      const opening = new MvpAccountService(runtimeDb, intents, evidence);
      const transactions = new TransactionsService(
        runtimeDb,
        intents,
        evidence,
      );
      const accounts = new AccountsService(runtimeDb, evidence);
      const admittedWriters = new Set([
        'POST /accounts',
        'POST /transactions',
        'POST /transactions/reserve',
        'POST /mvp/account',
        'POST /mvp/account/reserve',
      ]);
      const isWriterCovered = jest.fn((writer: string) =>
        Promise.resolve(admittedWriters.has(writer)),
      );
      const admission = {
        isWriterCovered,
        isRouteAdmitted: (route: string) => isWriterCovered(route),
        isSyntheticLaneRequested: () => false,
      };
      let httpApp: INestApplication<App> | undefined;

      try {
        const module = await createHistoricalTestingModule({
          controllers: [
            AccountsController,
            MvpAccountController,
            TransactionsController,
            MvpTransactionsController,
          ],
          providers: [
            AuthGuard,
            RecoveryAdmissionGuard,
            { provide: AuthService, useValue: app.get(AuthService) },
            { provide: DatabaseService, useValue: httpDb },
            { provide: AccountsService, useValue: accounts },
            { provide: MvpAccountService, useValue: opening },
            { provide: MvpCheckService, useValue: {} },
            { provide: MvpRecoveryService, useValue: {} },
            { provide: MvpAuditService, useValue: {} },
            { provide: TransactionsService, useValue: transactions },
            {
              provide: RecoveryAdmissionService,
              useValue: admission,
            },
          ],
        }).compile();
        httpApp = module.createNestApplication<INestApplication<App>>();
        httpApp.useGlobalGuards(httpApp.get(RecoveryAdmissionGuard));
        httpApp.useGlobalPipes(
          new ValidationPipe({
            whitelist: true,
            forbidNonWhitelisted: true,
            transform: true,
          }),
        );
        await httpApp.listen(0, '127.0.0.1');

        const createUser = async (prefix: string) => {
          const auth = await app.get(AuthService).register({
            email: `${prefix}-${randomUUID()}@example.com`,
            password: 'correct horse',
          });
          const userId = accessTokenSubject(auth.accessToken);
          await pool.query(
            'UPDATE public.users SET email_verified_at = now() WHERE id = $1',
            [userId],
          );
          return { auth, userId };
        };
        const opener = await createUser('jk-opening');
        const legacy = await createUser('jk-legacy');
        const openingKey = randomUUID();
        const openingBody = {
          baseMinor: '84500',
          coverageStart: '2026-11-18T11:00:00Z',
          referenceZone: 'America/Sao_Paulo',
        };
        const reservationOpeningRequest = (terms = openingBody) =>
          request(httpApp!.getHttpServer())
            .post('/mvp/account/reserve')
            .set('Authorization', `Bearer ${opener.auth.accessToken}`)
            .set('Idempotency-Key', openingKey)
            .send(terms);
        const [reservationOpening, secondreservationOpening] =
          await Promise.all([
            reservationOpeningRequest().expect(200),
            reservationOpeningRequest().expect(200),
          ]);
        expect(secondreservationOpening.body).toEqual(reservationOpening.body);
        const [, conflictreservationOpening] = await Promise.all([
          reservationOpeningRequest().expect(200),
          reservationOpeningRequest({
            ...openingBody,
            baseMinor: '84501',
          }).expect(409),
        ]);
        expect(conflictreservationOpening.body.code).toBe(
          'IDEMPOTENCY_CONFLICT',
        );
        expect(
          (
            await pool.query(
              'SELECT 1 FROM public.accounts WHERE user_id = $1',
              [opener.userId],
            )
          ).rowCount,
        ).toBe(0);
        failNextConfirmation = true;
        await request(httpApp.getHttpServer())
          .post('/mvp/account')
          .set('Authorization', `Bearer ${opener.auth.accessToken}`)
          .set('Idempotency-Key', openingKey)
          .send(openingBody)
          .expect(503);
        parallel.arm();
        const openingRetryRequest = (terms = openingBody) =>
          request(httpApp!.getHttpServer())
            .post('/mvp/account')
            .set('Authorization', `Bearer ${opener.auth.accessToken}`)
            .set('Idempotency-Key', openingKey)
            .send(terms);
        const [openingRetry, secondopeningRetry] = await Promise.all([
          openingRetryRequest().expect(201),
          openingRetryRequest().expect(201),
        ]);
        expect(secondopeningRetry.body).toEqual(openingRetry.body);
        expect(openingRetry.body).toMatchObject({ revision: '1' });
        const persistedOpening = await pool.query<{
          account: object;
          base: object;
          revision: string;
          request_hash: string;
          receipt: object;
        }>(
          `SELECT jsonb_build_object('id', a.id, 'name', a.name, 'currency', a.currency,
                   'createdAt', to_char(a.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) AS account,
                  jsonb_build_object('baseMinor', m.base_minor::text,
                   'coverageStart', to_char(m.coverage_start AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                   'referenceZone', m.reference_zone,
                   'confirmedAt', to_char(m.confirmed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) AS base,
                  m.revision::text AS revision, k.request_hash, k.response AS receipt
           FROM public.accounts a JOIN public.mvp_accounts m ON m.user_id = a.user_id AND m.account_id = a.id
           JOIN public.idempotency_keys k ON k.user_id = a.user_id AND k.idempotency_key = $2
           WHERE a.user_id = $1`,
          [opener.userId, openingKey],
        );
        expect(persistedOpening.rows).toHaveLength(1);
        const opened = persistedOpening.rows[0];
        const openingHash = createHash('sha256')
          .update(
            JSON.stringify([
              'mvp.account.open',
              1,
              opener.userId,
              { ...openingBody, coverageStart: '2026-11-18T11:00:00.000000Z' },
            ]),
          )
          .digest('hex');
        expect(opened.request_hash).toBe(openingHash);
        const openingTerminal = (await store.readVerifiedRecords()).find(
          (record) =>
            record.operationRef === `mvp.account.open:${openingKey}` &&
            record.eventType === 'EFFECT_COMMITTED',
        )!;
        await expectCommittedReservation(
          pool,
          opener.userId,
          openingKey,
          openingTerminal.requestDigest!,
          referenceKey,
        );
        expect(openingTerminal.previousRevision).toBeUndefined();
        await expectReconciledPair(store, openingTerminal, {
          requestDigest: hmacRecoveryReference(openingHash, referenceKey),
          effectDigest: hmacRecoveryReference(
            canonicalJson({
              account: opened.account,
              base: opened.base,
              revision: opened.revision,
            }),
            referenceKey,
          ),
          receiptDigest: hmacRecoveryReference(
            canonicalJson(opened.receipt),
            referenceKey,
          ),
        });
        expect(
          (
            await pool.query(
              'SELECT count(*)::int AS count FROM public.accounts WHERE user_id = $1',
              [opener.userId],
            )
          ).rows[0].count,
        ).toBe(1);

        const accountBody = { name: 'J/K legacy account', currency: 'BRL' };
        const accountKey = randomUUID();
        const accountOperation = `accounts.create.v2:${accountKey}`;
        const accountRequest = (
          key: string | undefined,
          body = accountBody,
        ) => {
          const post = request(httpApp!.getHttpServer())
            .post('/accounts')
            .set('Authorization', `Bearer ${legacy.auth.accessToken}`)
            .send(body);
          return key ? post.set('Idempotency-Key', key) : post;
        };
        await accountRequest(undefined).expect(400, {
          code: 'IDEMPOTENCY_KEY_REQUIRED',
          message: 'Idempotency-Key must be a UUID',
        });
        await accountRequest('invalid').expect(400);
        expect(
          (
            await pool.query(
              'SELECT 1 FROM public.accounts WHERE user_id = $1',
              [legacy.userId],
            )
          ).rowCount,
        ).toBe(0);

        await pool.query(`
          CREATE FUNCTION public.test_fail_account_creation_receipt() RETURNS trigger
          LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Injected receipt failure'; END; $$;
          CREATE TRIGGER test_fail_account_creation_receipt BEFORE INSERT ON public.account_creation_receipts
          FOR EACH ROW EXECUTE FUNCTION public.test_fail_account_creation_receipt();
        `);
        try {
          await accountRequest(accountKey).expect(500);
          expect(
            (
              await pool.query(
                'SELECT 1 FROM public.accounts WHERE user_id = $1',
                [legacy.userId],
              )
            ).rowCount,
          ).toBe(0);
          expect(
            (
              await pool.query(
                'SELECT 1 FROM public.account_creation_receipts WHERE user_id = $1',
                [legacy.userId],
              )
            ).rowCount,
          ).toBe(0);
          const pending = (await store.readVerifiedRecords()).filter(
            (record) => record.operationRef === accountOperation,
          );
          expect(pending.map((record) => record.eventType)).toEqual([
            'INTENT_RESERVED',
          ]);
          await accountRequest(accountKey, {
            ...accountBody,
            name: 'Divergent pending',
          }).expect(409);
        } finally {
          await pool.query(`
            DROP TRIGGER test_fail_account_creation_receipt ON public.account_creation_receipts;
            DROP FUNCTION public.test_fail_account_creation_receipt();
          `);
        }
        expect(accountIntentPrecededWrite).toBe(true);
        failNextConfirmation = true;
        await accountRequest(accountKey).expect(503);
        const persistedAccount = await pool.query<{
          effect: { id: string };
          request_hash: string;
          receipt: object;
        }>(
          `SELECT jsonb_build_object('id', a.id, 'name', a.name, 'currency', a.currency,
                   'createdAt', to_char(a.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) AS effect,
                  r.request_hash, r.response AS receipt
           FROM public.accounts a JOIN public.account_creation_receipts r
             ON r.user_id = a.user_id AND r.account_id = a.id
           WHERE a.user_id = $1 AND r.idempotency_key = $2`,
          [legacy.userId, accountKey],
        );
        expect(persistedAccount.rows).toHaveLength(1);
        const account = persistedAccount.rows[0];
        const legacyAccountId = account.effect.id;
        const accountHash = createHash('sha256')
          .update(
            JSON.stringify(['accounts.create', 1, legacy.userId, accountBody]),
          )
          .digest('hex');
        expect(account.request_hash).toBe(accountHash);
        expect(account.effect).toEqual(account.receipt);
        parallel.arm();
        const [retry, secondRetry] = await Promise.all([
          accountRequest(accountKey).expect(201),
          accountRequest(accountKey.toUpperCase(), {
            ...accountBody,
            name: ` ${accountBody.name} `,
          }).expect(201),
        ]);
        expect(retry.body).toEqual(account.receipt);
        expect(secondRetry.body).toEqual(account.receipt);
        await accountRequest(accountKey, {
          ...accountBody,
          name: 'Divergent committed',
        })
          .expect(409)
          .expect(({ body }) => expect(body.code).toBe('IDEMPOTENCY_CONFLICT'));
        const accountTerminal = (await store.readVerifiedRecords()).find(
          (record) =>
            record.operationRef === accountOperation &&
            record.eventType === 'EFFECT_COMMITTED',
        )!;
        expect(accountTerminal.revision).toBeUndefined();
        await expectReconciledPair(store, accountTerminal, {
          requestDigest: hmacRecoveryReference(
            account.request_hash,
            referenceKey,
          ),
          effectDigest: hmacRecoveryReference(
            canonicalJson(account.effect),
            referenceKey,
          ),
          receiptDigest: hmacRecoveryReference(
            canonicalJson(account.receipt),
            referenceKey,
          ),
        });
        expect(
          (
            await pool.query(
              'SELECT count(*)::int AS count FROM public.accounts WHERE user_id = $1',
              [legacy.userId],
            )
          ).rows[0].count,
        ).toBe(1);

        const movementKey = randomUUID();
        const movementBody = {
          accountId: legacyAccountId,
          type: 'expense',
          amountMinor: '1100',
          currency: 'BRL',
          description: 'J/K legacy movement',
          occurredAt: '2026-11-18T12:00:00.000000Z',
          clientMutationId: randomUUID(),
        };
        const reservationLegacyRequest = (terms = movementBody) =>
          request(httpApp!.getHttpServer())
            .post('/transactions/reserve')
            .set('Authorization', `Bearer ${legacy.auth.accessToken}`)
            .set('Idempotency-Key', movementKey)
            .send(terms);
        const [reservationLegacy, secondreservationLegacy] = await Promise.all([
          reservationLegacyRequest().expect(200),
          reservationLegacyRequest().expect(200),
        ]);
        const crossFamily = await request(httpApp.getHttpServer())
          .post('/mvp/account/reserve')
          .set('Authorization', `Bearer ${legacy.auth.accessToken}`)
          .set('Idempotency-Key', movementKey)
          .send(openingBody)
          .expect(409);
        expect(crossFamily.body).toMatchObject({
          code: 'IDEMPOTENCY_CONFLICT',
        });
        const crossFamilyEvents = (await store.readVerifiedRecords()).filter(
          (record) => record.operationRef?.endsWith(`:${movementKey}`),
        );
        expect(crossFamilyEvents.map((record) => record.operationRef)).toEqual([
          `transactions.create:${movementKey}`,
        ]);
        expect(secondreservationLegacy.body).toEqual(reservationLegacy.body);
        const [, conflictreservationLegacy] = await Promise.all([
          reservationLegacyRequest().expect(200),
          reservationLegacyRequest({
            ...movementBody,
            amountMinor: '1101',
          }).expect(409),
        ]);
        expect(conflictreservationLegacy.body.code).toBe(
          'IDEMPOTENCY_CONFLICT',
        );
        expect(
          (
            await pool.query(
              'SELECT 1 FROM public.transactions WHERE user_id = $1',
              [legacy.userId],
            )
          ).rowCount,
        ).toBe(0);
        failNextConfirmation = true;
        await request(httpApp.getHttpServer())
          .post('/transactions')
          .set('Authorization', `Bearer ${legacy.auth.accessToken}`)
          .set('Idempotency-Key', movementKey)
          .send(movementBody)
          .expect(503);
        parallel.arm();
        const movementRetryRequest = (terms = movementBody) =>
          request(httpApp!.getHttpServer())
            .post('/transactions')
            .set('Authorization', `Bearer ${legacy.auth.accessToken}`)
            .set('Idempotency-Key', movementKey)
            .send(terms);
        const [movementRetry, secondmovementRetry] = await Promise.all([
          movementRetryRequest().expect(201),
          movementRetryRequest().expect(201),
        ]);
        expect(secondmovementRetry.body).toEqual(movementRetry.body);
        const persistedMovement = await pool.query<{
          effect: object;
          request_hash: string;
          receipt: object;
        }>(
          `SELECT jsonb_build_object('id', t.id, 'accountId', t.account_id, 'categoryId', t.category_id,
                   'type', t.type, 'amountMinor', t.amount_minor::text, 'currency', t.currency,
                   'description', t.description,
                   'occurredAt', to_char(t.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) AS effect,
                  k.request_hash, k.response AS receipt
           FROM public.transactions t JOIN public.idempotency_keys k
             ON k.user_id = t.user_id AND k.idempotency_key = $2
           WHERE t.user_id = $1 AND t.id = (k.response->>'id')::uuid`,
          [legacy.userId, movementKey],
        );
        expect(persistedMovement.rows).toHaveLength(1);
        const movement = persistedMovement.rows[0];
        const movementTerminal = (await store.readVerifiedRecords()).find(
          (record) =>
            record.operationRef === `transactions.create:${movementKey}` &&
            record.eventType === 'EFFECT_COMMITTED',
        )!;
        await expectCommittedReservation(
          pool,
          legacy.userId,
          movementKey,
          movementTerminal.requestDigest!,
          referenceKey,
        );
        expect(movementTerminal.revision).toBeUndefined();
        await expectReconciledPair(store, movementTerminal, {
          requestDigest: hmacRecoveryReference(
            movement.request_hash,
            referenceKey,
          ),
          effectDigest: hmacRecoveryReference(
            canonicalJson(movement.effect),
            referenceKey,
          ),
          receiptDigest: hmacRecoveryReference(
            canonicalJson(movement.receipt),
            referenceKey,
          ),
        });
        expect(
          (
            await pool.query(
              `SELECT count(*)::int AS count FROM public.transactions t
           JOIN public.idempotency_keys k ON k.user_id = t.user_id AND k.response->>'id' = t.id::text
           WHERE t.user_id = $1 AND k.idempotency_key = $2`,
              [legacy.userId, movementKey],
            )
          ).rows[0].count,
        ).toBe(1);
        for (const operation of [
          `mvp.account.open:${openingKey}`,
          accountOperation,
          `transactions.create:${movementKey}`,
        ]) {
          const events = (await store.readVerifiedRecords()).filter(
            (record) => record.operationRef === operation,
          );
          expect(events.map((record) => record.eventType)).toEqual([
            'INTENT_RESERVED',
            'EFFECT_COMMITTED',
          ]);
          expect(events[0].requestDigest).toBe(events[1].requestDigest);
        }
        const firstSubmissionKey = randomUUID();
        const [distinct, duplicate, another] = await Promise.all([
          accountRequest(firstSubmissionKey).expect(201),
          accountRequest(firstSubmissionKey).expect(201),
          accountRequest(randomUUID()).expect(201),
        ]);
        expect(duplicate.body).toEqual(distinct.body);
        expect(
          new Set([legacyAccountId, distinct.body.id, another.body.id]).size,
        ).toBe(3);
        expect(
          (
            await pool.query(
              `SELECT count(*)::int AS count FROM public.account_creation_receipts WHERE user_id = $1`,
              [legacy.userId],
            )
          ).rows[0].count,
        ).toBe(3);

        const otherHolder = await createUser('jk-account-replay-other-holder');
        const otherAccount = await request(httpApp.getHttpServer())
          .post('/accounts')
          .set('Authorization', `Bearer ${otherHolder.auth.accessToken}`)
          .set('Idempotency-Key', accountKey)
          .send(accountBody)
          .expect(201);
        expect(otherAccount.body.id).not.toBe(legacyAccountId);
        const deletionId = randomUUID();
        await pool.query(
          `INSERT INTO public.account_deletion_requests
             (request_id, holder_id, lookup_proof_hash, status, data_status, provider_status,
              provider_required, accepted_at, updated_at)
           VALUES ($1, $2, repeat('0', 64), 'accepted', 'pending', 'not_applicable', false, now(), now())`,
          [deletionId, otherHolder.userId],
        );
        await pool.query(
          'INSERT INTO public.account_deletion_tombstones (holder_id, request_id, accepted_at) VALUES ($1, $2, now())',
          [otherHolder.userId, deletionId],
        );
        await pool.query('SELECT public.process_account_deletion($1)', [
          deletionId,
        ]);
        expect(
          (
            await pool.query(
              `SELECT r.status,
             EXISTS (SELECT 1 FROM public.account_creation_receipts WHERE user_id = $2) AS receipt_exists
           FROM public.account_deletion_requests r WHERE request_id = $1`,
              [deletionId, otherHolder.userId],
            )
          ).rows,
        ).toEqual([{ status: 'completed', receipt_exists: false }]);
        for (const writer of admittedWriters) {
          expect(admission.isWriterCovered).toHaveBeenCalledWith(writer);
        }
      } finally {
        if (httpApp) await httpApp.close();
        else await httpDb.onModuleDestroy();
        await runtimeDb.onModuleDestroy();
        await pool.query(
          'REVOKE lenver_finance FROM lenver_v6_test_runtime; DROP ROLE IF EXISTS lenver_v6_test_runtime',
        );
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('serializes equivalent pending reservations with the same mutation UUID', async () => {
      const body = {
        ...transactionBody,
        description: 'Same pending logical movement',
        clientMutationId: randomUUID(),
      };
      const keys = [randomKey(), randomKey()];
      const reservations = await Promise.all(
        keys.map((key) =>
          request(app.getHttpServer())
            .post('/transactions/reserve')
            .set('Authorization', `Bearer ${firstAccessToken}`)
            .set('Idempotency-Key', key)
            .send(body),
        ),
      );
      expect(reservations.map(({ status }) => status).sort()).toEqual([
        200, 409,
      ]);
      const winner = reservations.findIndex(({ status }) => status === 200);
      const conflict = reservations[1 - winner];
      expect(conflict.body).toMatchObject({
        code: 'EQUIVALENT_INTENT_PENDING',
      });

      const committed = await postTransaction(
        firstAccessToken,
        keys[winner],
        body,
      ).expect(201);
      const replay = await postTransaction(
        firstAccessToken,
        keys[winner],
        body,
      ).expect(201);
      expect(replay.body).toEqual(committed.body);

      const state = await pool.query<{
        intent_count: number;
        committed_count: number;
        receipt_count: number;
        movement_count: number;
      }>(
        `SELECT
           (SELECT count(*)::int FROM public.mvp_write_intents
            WHERE holder = $1 AND intent_key = ANY($2::uuid[])) AS intent_count,
           (SELECT count(*)::int FROM public.mvp_write_intents
            WHERE holder = $1 AND intent_key = ANY($2::uuid[]) AND status = 'committed') AS committed_count,
           (SELECT count(*)::int FROM public.idempotency_keys
            WHERE user_id = $1 AND idempotency_key = ANY($2::uuid[])) AS receipt_count,
           (SELECT count(*)::int FROM public.transactions
            WHERE user_id = $1 AND account_id = $3 AND description = $4) AS movement_count`,
        [firstUserId, keys, firstAccountId, body.description],
      );
      expect(state.rows[0]).toEqual({
        intent_count: 1,
        committed_count: 1,
        receipt_count: 1,
        movement_count: 1,
      });
      const operationRefs = keys.map((key) => `transactions.create:${key}`);
      const events = (await fixtureStore.readVerifiedRecords()).filter(
        (record) =>
          record.operationRef && operationRefs.includes(record.operationRef),
      );
      expect(
        events.map((record) => [record.operationRef, record.eventType]),
      ).toEqual([
        [operationRefs[winner], 'INTENT_RESERVED'],
        [operationRefs[winner], 'EFFECT_COMMITTED'],
      ]);
    });

    it('allows equal economic fields as independent operations with distinct mutation UUIDs', async () => {
      const commonTerms = {
        ...transactionBody,
        amountMinor: '500',
        description: 'Equal value and description, independent intent',
        occurredAt: '2026-09-10T16:00:00.123456Z',
      };
      const bodies = [
        { ...commonTerms, clientMutationId: randomUUID() },
        { ...commonTerms, clientMutationId: randomUUID() },
      ];
      const keys = [randomKey(), randomKey()];

      const reservations = await Promise.all(
        keys.map((key, index) =>
          request(app.getHttpServer())
            .post('/transactions/reserve')
            .set('Authorization', `Bearer ${firstAccessToken}`)
            .set('Idempotency-Key', key)
            .send(bodies[index]),
        ),
      );
      expect(reservations.map(({ status }) => status)).toEqual([200, 200]);

      const writes = await Promise.all(
        keys.map((key, index) =>
          postTransaction(firstAccessToken, key, bodies[index]),
        ),
      );
      expect(writes.map(({ status }) => status)).toEqual([201, 201]);
      const transactionIds = writes.map(({ body: response }) => response.id);
      expect(new Set(transactionIds).size).toBe(2);

      const state = await pool.query<{
        receipt_count: number;
        movement_count: number;
        total_minor: string;
      }>(
        `SELECT
           (SELECT count(*)::int FROM public.idempotency_keys
            WHERE user_id = $1 AND idempotency_key = ANY($2::uuid[])) AS receipt_count,
           count(*)::int AS movement_count,
           sum(amount_minor)::pg_catalog.text AS total_minor
         FROM public.transactions
         WHERE user_id = $1 AND account_id = $3 AND description = $4`,
        [firstUserId, keys, firstAccountId, commonTerms.description],
      );
      expect(state.rows[0]).toEqual({
        receipt_count: 2,
        movement_count: 2,
        total_minor: '1000',
      });
    });

    it('accepts exact decimal strings, safely replays legacy integer amounts, and rejects unsafe numbers', async () => {
      const key = randomKey();
      const canonicalRequest = {
        ...transactionBody,
        amountMinor: '999999999',
        clientMutationId: randomUUID(),
      };
      const response = await postTransaction(
        firstAccessToken,
        key,
        canonicalRequest,
      ).expect(201);
      expect(response.body.amountMinor).toBe('999999999');

      const legacyReplay = await postTransaction(firstAccessToken, key, {
        ...canonicalRequest,
        amountMinor: 999999999,
      }).expect(201);
      expect(legacyReplay.body).toEqual(response.body);

      await postTransaction(firstAccessToken, randomKey(), {
        ...transactionBody,
        amountMinor: Number.MAX_SAFE_INTEGER + 1,
      }).expect(400);
    });

    it('rejects money beyond the normative range and timestamps beyond microsecond precision', async () => {
      await postTransaction(firstAccessToken, randomKey(), {
        ...transactionBody,
        amountMinor: '1000000000',
      }).expect(400);

      await postTransaction(firstAccessToken, randomKey(), {
        ...transactionBody,
        occurredAt: '2026-09-10T15:00:00.1234567Z',
      }).expect(400);
    });

    it('returns 400 for invalid or incomplete payloads', async () => {
      await postTransaction(
        firstAccessToken,
        '10000000-0000-4000-8000-000000000005',
        { accountId: firstAccountId },
      ).expect(400);
    });

    it.each([
      [
        'missing account',
        '30000000-0000-4000-8000-000000000001',
        firstCategoryId,
      ],
      ['foreign account', secondAccountId, firstCategoryId],
    ])(
      'returns indistinguishable 404 for %s',
      async (_case, accountId, categoryId) => {
        const response = await postTransaction(firstAccessToken, randomKey(), {
          ...transactionBody,
          accountId,
          categoryId,
        }).expect(404);
        expect((response.body as { message: unknown }).message).toBe(
          'Account not found',
        );
      },
    );

    it.each([
      ['missing category', '30000000-0000-4000-8000-000000000002'],
      ['foreign category', secondCategoryId],
    ])('returns indistinguishable 404 for %s', async (_case, categoryId) => {
      const response = await postTransaction(firstAccessToken, randomKey(), {
        ...transactionBody,
        categoryId,
      }).expect(404);
      expect((response.body as { message: unknown }).message).toBe(
        'Category not found',
      );
    });

    it('rejects inconsistent account and category ownership', async () => {
      await postTransaction(secondAccessToken, randomKey(), {
        ...transactionBody,
        accountId: secondAccountId,
        categoryId: firstCategoryId,
      }).expect(404);
    });

    it('requires transaction currency to equal account currency', async () => {
      await postTransaction(firstAccessToken, randomKey(), {
        ...transactionBody,
        currency: 'USD',
      }).expect(400);
    });

    it('scopes idempotency keys by authenticated user', async () => {
      const key = randomKey();
      await postTransaction(firstAccessToken, key, {
        ...transactionBody,
        categoryId: undefined,
      }).expect(201);
      await postTransaction(secondAccessToken, key, {
        ...transactionBody,
        accountId: secondAccountId,
        categoryId: secondCategoryId,
      }).expect(201);
    });

    it('enforces ownership and currency invariants in PostgreSQL', async () => {
      await expect(
        pool.query(
          `
            INSERT INTO transactions (
              id, user_id, account_id, category_id, type,
              amount_minor, currency, occurred_at
            ) VALUES ($1, $2, $3, $4, 'expense', 100, 'BRL', now())
          `,
          [randomUUID(), firstUserId, firstAccountId, secondCategoryId],
        ),
      ).rejects.toMatchObject({ code: '23503' });

      await expect(
        pool.query(
          `
            INSERT INTO transactions (
              id, user_id, account_id, category_id, type,
              amount_minor, currency, occurred_at
            ) VALUES ($1, $2, $3, NULL, 'expense', 100, 'USD', now())
          `,
          [randomUUID(), firstUserId, firstAccountId],
        ),
      ).rejects.toMatchObject({ code: '23503' });
    });

    it('does not accept identity from payload and requires a bearer token', async () => {
      await postTransaction('', randomKey(), transactionBody).expect(401);
      await postTransaction(firstAccessToken, randomKey(), {
        ...transactionBody,
        userId: secondUserId,
      }).expect(400);
    });

    it.each([
      ['unexpected algorithm', { alg: 'none' }, {}],
      ['wrong issuer', {}, { iss: 'other-issuer' }],
      ['wrong audience', {}, { aud: 'other-audience' }],
      ['expired token', {}, { exp: 1 }],
      ['invalid subject', {}, { sub: 'not-a-uuid' }],
    ])('rejects JWT with %s', async (_case, header, payload) => {
      await postTransaction(
        signedAccessToken(firstUserId, header, payload),
        randomKey(),
        transactionBody,
      ).expect(401);
    });

    it('rate limits registration separately at five requests per window', async () => {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        await request(app.getHttpServer())
          .post('/auth/register')
          .send({ email: 'invalid', password: 'short' })
          .expect(400);
      }

      const limited = await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: 'invalid', password: 'short' })
        .expect(429);
      expect(limited.headers['retry-after']).toEqual(expect.any(String));
    });

    afterAll(async () => {
      if (app) await app.close();
      if (fixtureEvidenceDb) await fixtureEvidenceDb.onModuleDestroy();
      if (pool) await pool.query('DROP ROLE IF EXISTS finance_login');
      if (pool) await pool.end();
      if (fixtureEvidenceRoot)
        rmSync(fixtureEvidenceRoot, { recursive: true, force: true });
    });

    function postTransaction(
      token: string,
      key: string,
      body: object,
    ): request.Test {
      const reserve = request(app.getHttpServer())
        .post('/transactions/reserve')
        .set('Idempotency-Key', key);
      if (token) reserve.set('Authorization', `Bearer ${token}`);
      const reservation = reserve.send(body);
      const test = request(app.getHttpServer())
        .post('/transactions')
        .set('Idempotency-Key', key);
      if (token) test.set('Authorization', `Bearer ${token}`);
      const write = test.send(body);
      const submit = write.then.bind(write);
      Object.defineProperty(write, 'then', {
        configurable: true,
        value: (onFulfilled: unknown, onRejected: unknown) => {
          const reject = onRejected as
            ((error: unknown) => unknown) | undefined;
          return reservation.then((response) => {
            if (response.status >= 500) {
              const error = new Error('Intent reservation failed');
              if (reject) return reject(error);
              throw error;
            }
            return submit(onFulfilled as never, onRejected as never);
          }, reject as never);
        },
      });
      return write;
    }

    function transactionBodyWithoutMutationId(): Record<string, unknown> {
      return {
        accountId: transactionBody.accountId,
        categoryId: transactionBody.categoryId,
        type: transactionBody.type,
        amountMinor: String(transactionBody.amountMinor),
        currency: transactionBody.currency,
        description: transactionBody.description,
        occurredAt: transactionBody.occurredAt,
      };
    }

    function randomKey(): string {
      return randomUUID();
    }
  },
);

function accessTokenSubject(token: string): string {
  const payload = JSON.parse(
    Buffer.from(token.split('.')[1], 'base64url').toString('utf8'),
  ) as { sub: string };
  return payload.sub;
}

async function expectReconciledPair(
  store: LocalRecoveryEvidenceStore,
  terminal: SignedEvidenceRecord,
  restored: RestoredRecoveryState,
) {
  const verifiedRecords = await store.readVerifiedRecords();
  const related = verifiedRecords.filter(
    (record) =>
      record.operationRef === terminal.operationRef &&
      record.holderRef === terminal.holderRef,
  );
  expect(related.map((record) => record.eventType)).toEqual([
    'INTENT_RESERVED',
    'EFFECT_COMMITTED',
  ]);
  for (const evidence of related) {
    expect(
      classifyRecoveryItem({
        evidence,
        verifiedRecords,
        restored,
        coverageComplete: true,
        absenceProven: false,
      }),
    ).toMatchObject({ state: 'PRESERVED', blocked: false });
  }
}

async function expectCommittedReservation(
  pool: Pool,
  holder: string,
  key: string,
  requestDigest: string,
  referenceKey: Buffer,
) {
  const { rows } = await pool.query<{
    status: string;
    request_hash: string;
    intent_hash: string;
  }>(
    `SELECT i.status, k.request_hash, i.request_hash AS intent_hash
       FROM public.mvp_write_intents i
       JOIN public.idempotency_keys k
         ON k.user_id = i.holder AND k.idempotency_key = i.intent_key
       WHERE i.holder = $1 AND i.intent_key = $2`,
    [holder, key],
  );
  expect(rows).toHaveLength(1);
  expect(rows[0].status).toBe('committed');
  expect(rows[0].intent_hash).toBe(rows[0].request_hash);
  expect(hmacRecoveryReference(rows[0].request_hash, referenceKey)).toBe(
    requestDigest,
  );
}

function interceptRecoveryAppend(
  store: LocalRecoveryEvidenceStore,
  beforeAppend: (input: RecoveryEvidenceInput) => Promise<void>,
) {
  // Observe the actual locked append boundary and keep verification/signing active.
  const target = store as unknown as {
    appendLocked: (
      input: RecoveryEvidenceInput,
      snapshot: unknown,
    ) => ReturnType<LocalRecoveryEvidenceStore['append']>;
  };
  const append = target.appendLocked.bind(target);
  jest
    .spyOn(target, 'appendLocked')
    .mockImplementation(async (input, snapshot) => {
      await beforeAppend(input);
      return append(input, snapshot);
    });
}

function recoveryProvenancePair(observer: PostgresRecoveryProvenanceObserver) {
  let gate:
    | { pending: Promise<void>; release: () => void; arrivals: number }
    | undefined;
  return {
    arm() {
      let release!: () => void;
      const pending = new Promise<void>((resolve) => {
        release = resolve;
      });
      gate = { pending, release, arrivals: 0 };
    },
    async observe() {
      const batch = gate;
      if (batch) {
        if (++batch.arrivals === 2) {
          gate = undefined;
          batch.release();
        }
        await batch.pending;
      }
      return observer.observe();
    },
  };
}

function authBody(value: unknown): {
  accessToken: string;
  refreshToken: string;
  tokenType: 'Bearer';
  expiresIn: 900;
} {
  if (
    typeof value !== 'object' ||
    value === null ||
    !('accessToken' in value) ||
    typeof value.accessToken !== 'string' ||
    !('refreshToken' in value) ||
    typeof value.refreshToken !== 'string' ||
    !('tokenType' in value) ||
    value.tokenType !== 'Bearer' ||
    !('expiresIn' in value) ||
    value.expiresIn !== 900
  ) {
    throw new Error('Expected authentication response');
  }

  return value as {
    accessToken: string;
    refreshToken: string;
    tokenType: 'Bearer';
    expiresIn: 900;
  };
}

function signedAccessToken(
  userId: string,
  headerOverrides: Record<string, unknown>,
  payloadOverrides: Record<string, unknown>,
): string {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(
    JSON.stringify({ alg: 'HS256', typ: 'JWT', ...headerOverrides }),
  ).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      sub: userId,
      iss: 'fintech-api-integration',
      aud: 'fintech-clients-integration',
      iat: now,
      exp: now + 900,
      jti: randomUUID(),
      ...payloadOverrides,
    }),
  ).toString('base64url');
  const signature = createHmac(
    'sha256',
    'integration-test-secret-with-at-least-32-bytes',
  )
    .update(`${header}.${payload}`)
    .digest('base64url');
  return `${header}.${payload}.${signature}`;
}

function hashRefreshToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

async function waitForBlockedAuthOperations(
  pool: Pool,
  blockerPid: number,
  expected: number,
): Promise<void> {
  const deadline = Date.now() + 5_000;

  while (Date.now() < deadline) {
    const result = await pool.query<{ count: string }>(
      `
        WITH RECURSIVE waiting(pid) AS (
          SELECT $1::int
          UNION
          SELECT activity.pid
          FROM pg_stat_activity activity
          JOIN waiting ON waiting.pid = ANY(pg_blocking_pids(activity.pid))
          WHERE activity.datname = current_database() AND activity.wait_event_type = 'Lock'
        )
        SELECT (count(*) - 1)::text AS count FROM waiting
      `,
      [blockerPid],
    );
    if (Number(result.rows[0].count) >= expected) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }

  throw new Error(`Expected ${expected} blocked authentication operations`);
}

async function rollbackAndRelease(client: PoolClient): Promise<void> {
  try {
    await client.query('ROLLBACK');
  } finally {
    client.release();
  }
}
