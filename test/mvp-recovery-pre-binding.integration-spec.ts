import { INestApplication, ValidationPipe } from '@nestjs/common';
import { NestExpressApplication } from '@nestjs/platform-express';
import { createHistoricalTestingModule } from './historical-epoch.fixture';
import { createHash, randomBytes, randomUUID, scryptSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Pool } from 'pg';
import request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import type { RecoveryReceipt } from '../src/modules/accounts/mvp-recovery.service';
import { RecoveryWriterEvidenceService } from '../src/modules/recovery/recovery-writer-evidence';
import { createRecoveryWriterFixture } from './recovery-writer.fixture';

const url = process.env.TEST_DATABASE_URL;
const describeWithDatabase = url ? describe : describe.skip;
const integrationJwtSecret = 'disposable-i2-test-secret-long-enough';

describeWithDatabase('pre-binding recovery receipt migration replay', () => {
  let app: INestApplication<App>;
  let pool: Pool;
  let writerFixture: ReturnType<typeof createRecoveryWriterFixture>;
  const http = () => request(app.getHttpServer());

  const applyMigration = async (path: string) => {
    await pool.query(readFileSync(path, 'utf8'));
  };

  beforeAll(async () => {
    process.env.DATABASE_URL = url;
    process.env.IDENTITY_DATABASE_URL = url;
    process.env.PROOF_ISSUER_DATABASE_URL = url;
    process.env.JWT_ACCESS_SECRET = integrationJwtSecret;
    process.env.JWT_ISSUER = 'fintech-integration';
    process.env.JWT_AUDIENCE = 'fintech-integration';
    pool = new Pool({ connectionString: url });
    const {
      rows: [db],
    } = await pool.query<{ current_database: string }>(
      'SELECT current_database()',
    );
    if (!db.current_database.endsWith('_test')) {
      throw new Error(
        'Integration tests require a disposable database ending in _test',
      );
    }

    await pool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public');
    await applyMigration('db.sql');
    await applyMigration('migrations/20261202_er03_p04.sql');
    await applyMigration('migrations/20261202_er03_p05.sql');

    const {
      rows: [historicalSchema],
    } = await pool.query<{ version: string; binding_table: string | null }>(
      `SELECT version,
        to_regclass('public.mvp_write_intents')::text AS binding_table
       FROM public.lenver_schema_version WHERE singleton`,
    );
    expect(historicalSchema).toEqual({
      version: '20261202_er03_p05',
      binding_table: null,
    });

    const holderId = randomUUID();
    const accountId = randomUUID();
    const movementId = randomUUID();
    const checkId = randomUUID();
    const checkKey = randomUUID();
    const recoveryId = randomUUID();
    const recoveryKey = randomUUID();
    const email = `pre-binding-${holderId}@example.test`;
    const password = 'fictional historical password';
    const salt = randomBytes(16);
    const passwordHash = `scrypt$${salt.toString('base64url')}$${scryptSync(password, salt, 64).toString('base64url')}`;
    const occurredAt = '2026-11-14T12:00:00.000000Z';
    const referenceAt = '2026-11-18T12:00:00.000000Z';
    const evidence = 'Compra identificada no comprovante';
    const normalized = {
      accountId,
      checkId,
      amountMinor: '5500',
      day: '2026-11-14',
      occurredAt,
      description: 'Padaria',
      externalSource: null,
      externalReference: null,
    };
    const recoveryHash = createHash('sha256')
      .update(
        JSON.stringify([
          'mvp.recovery.confirm',
          1,
          holderId,
          normalized,
          'link',
          movementId,
          evidence,
          '2',
        ]),
      )
      .digest('hex');

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        'INSERT INTO public.users (id, email, password_hash) VALUES ($1, $2, $3)',
        [holderId, email, passwordHash],
      );
      await client.query(
        `INSERT INTO public.accounts (id, user_id, name, currency)
         VALUES ($1, $2, 'Conta histórica', 'BRL')`,
        [accountId, holderId],
      );
      await client.query(
        `INSERT INTO public.transactions
          (id, user_id, account_id, type, amount_minor, currency, description, occurred_at)
         VALUES ($1, $2, $3, 'expense', 5500, 'BRL', 'Padaria', $4::timestamptz)`,
        [movementId, holderId, accountId, occurredAt],
      );
      await client.query(
        `INSERT INTO public.mvp_accounts
          (user_id, account_id, base_minor, coverage_start, reference_zone)
         VALUES ($1, $2, 90000, '2026-11-14T12:00:00.000000Z', 'America/Sao_Paulo')`,
        [holderId, accountId],
      );
      await client.query(
        `INSERT INTO public.idempotency_keys
          (id, user_id, idempotency_key, request_hash, response)
         VALUES ($1, $2, $3, $4,
           jsonb_build_object('id', $5::text, 'accountId', $6::text, 'revision', '2'))`,
        [
          checkId,
          holderId,
          checkKey,
          createHash('sha256')
            .update(`mvp.check.confirm:${holderId}`)
            .digest('hex'),
          checkId,
          accountId,
        ],
      );
      await client.query(
        `INSERT INTO public.mvp_balance_checks
          (id, user_id, account_id, observed_minor, reference_at, created_at,
           mvp_revision, mvp_write_key)
         VALUES ($1, $2, $3, 90000, $4::timestamptz, statement_timestamp(), 2, $5)`,
        [checkId, holderId, accountId, referenceAt, checkKey],
      );
      await client.query('COMMIT');

      const { rows: seededRecovery } = await client.query<{
        response: RecoveryReceipt;
      }>(readFileSync('test/fixtures/mvp-recovery-pre-binding.sql', 'utf8'), [
        recoveryId,
        holderId,
        accountId,
        recoveryKey,
        recoveryHash,
        checkId,
        movementId,
        JSON.stringify(normalized),
        evidence,
        '2',
      ]);
      expect(seededRecovery).toHaveLength(1);
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }

    await applyMigration('migrations/20261203_v44b_durable_intents.sql');
    await applyMigration('migrations/20261205_v5_legacy_writer_fence.sql');
    await applyMigration('migrations/20261205_v6a_coordinated_deletion.sql');
    await applyMigration('migrations/20261206_v6b_recovery_provenance.sql');
    await applyMigration(
      'migrations/20261206_v6b_identity_suppression_read.sql',
    );
    await applyMigration('migrations/20261206_v6b_replay_account_creation.sql');
    await applyMigration('migrations/20261206_v6b_identity_method_witness.sql');
    await applyMigration(
      'migrations/20261207_v6b_financial_writer_barrier.sql',
    );
    await applyMigration(
      'migrations/20261207_v6b_contextual_writer_barrier.sql',
    );
    await applyMigration('migrations/20261207_v6b_local_writer_hardening.sql');
    await applyMigration('migrations/20261207_v6b_finance_sql_boundary.sql');
    await applyMigration('migrations/20261207_v6b_identity_sql_boundary.sql');

    await pool.query(
      'UPDATE public.users SET email_verified_at = statement_timestamp() WHERE id = $1',
      [holderId],
    );
    const financialWriterKey = randomBytes(32);
    await pool.query(
      'INSERT INTO public.financial_writer_evidence_key(key_bytes) VALUES ($1)',
      [financialWriterKey],
    );
    writerFixture = createRecoveryWriterFixture(undefined, financialWriterKey);
    const module = await createHistoricalTestingModule({ imports: [AppModule] })
      .overrideProvider(RecoveryWriterEvidenceService)
      .useValue(writerFixture.evidence)
      .compile();
    app = module.createNestApplication<NestExpressApplication>({
      logger: false,
    });
    (app as NestExpressApplication).set('trust proxy', 1);
    app.useGlobalPipes(
      new ValidationPipe({
        whitelist: true,
        forbidNonWhitelisted: true,
        transform: true,
        validationError: { target: false, value: false },
      }),
    );
    await app.listen(0, '127.0.0.1');

    historicalFixture = {
      holderId,
      accountId,
      checkId,
      movementId,
      recoveryId,
      recoveryKey,
      email,
      password,
      normalized,
      evidence,
      referenceAt,
    };
  });

  let historicalFixture: {
    holderId: string;
    accountId: string;
    checkId: string;
    movementId: string;
    recoveryId: string;
    recoveryKey: string;
    email: string;
    password: string;
    normalized: {
      accountId: string;
      checkId: string;
      amountMinor: string;
      day: string;
      occurredAt: string;
      description: string;
      externalSource: null;
      externalReference: null;
    };
    evidence: string;
    referenceAt: string;
  };

  afterEach(async () => {
    await writerFixture?.resetEvidence();
  });

  afterAll(async () => {
    await app?.close();
    await writerFixture?.close();
    await pool?.end();
  });

  it('replays the historical canonical receipt once, for its holder, after binding migrations', async () => {
    const {
      holderId,
      accountId,
      checkId,
      movementId,
      recoveryId,
      recoveryKey,
      email,
      password,
      normalized,
      evidence,
      referenceAt,
    } = historicalFixture;
    const login = await http()
      .post('/auth/login')
      .set('X-Forwarded-For', '192.0.2.41')
      .send({ email, password })
      .expect(200);
    const authorization = `Bearer ${String(login.body.accessToken)}`;
    const recoveryRequest = {
      ...normalized,
      expectedRevision: '2',
      evidence,
      action: 'link' as const,
      transactionId: movementId,
    };
    const {
      rows: [receiptRow],
    } = await pool.query<{ response: RecoveryReceipt }>(
      `SELECT response FROM public.idempotency_keys
       WHERE user_id = $1 AND idempotency_key = $2`,
      [holderId, recoveryKey],
    );
    const receipt = receiptRow.response;
    expect(receipt).toMatchObject({
      id: recoveryId,
      accountId,
      checkId,
      authorId: holderId,
      action: 'link',
      transactionId: movementId,
      revision: '3',
    });

    const state = async () => {
      const { rows } = await pool.query(
        `SELECT
          (SELECT count(*)::int FROM public.transactions WHERE user_id = $1 AND account_id = $2) AS movements,
          (SELECT count(*)::int FROM public.mvp_expense_recoveries WHERE user_id = $1 AND account_id = $2) AS recoveries,
          (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $3) AS receipts,
          (SELECT revision::text FROM public.mvp_accounts WHERE user_id = $1 AND account_id = $2) AS revision,
          (SELECT public.mvp_balance_at(user_id, account_id, base_minor, coverage_start, $4::timestamptz)::text
            FROM public.mvp_accounts WHERE user_id = $1 AND account_id = $2) AS balance_minor`,
        [holderId, accountId, recoveryKey, referenceAt],
      );
      return rows[0];
    };
    const before = await state();
    expect(before).toEqual({
      movements: 1,
      recoveries: 1,
      receipts: 1,
      revision: '3',
      balance_minor: '84500',
    });
    expect(
      (
        await pool.query(
          `SELECT 1 FROM public.mvp_write_intents
           WHERE holder = $1 AND intent_key = $2`,
          [holderId, recoveryKey],
        )
      ).rowCount,
    ).toBe(0);

    const otherEmail = `other-${randomUUID()}@example.test`;
    const other = await http()
      .post('/auth/register')
      .set('X-Forwarded-For', '192.0.2.42')
      .send({ email: otherEmail, password: 'fictional other password' })
      .expect(201);
    await pool.query(
      'UPDATE public.users SET email_verified_at = statement_timestamp() WHERE email = $1',
      [otherEmail],
    );
    const evidenceBeforeReplay = await writerFixture.readRecords();
    const operationRef = `mvp.recovery.confirm:${recoveryKey}`;
    expect(
      evidenceBeforeReplay.some(
        (record) => record.operationRef === operationRef,
      ),
    ).toBe(false);
    await http()
      .post('/mvp/recoveries')
      .set('Authorization', authorization)
      .set('Idempotency-Key', recoveryKey)
      .send(recoveryRequest)
      .expect(201)
      .expect(({ body }) => expect(body).toEqual(receipt));
    await http()
      .post('/mvp/recoveries')
      .set('Authorization', authorization)
      .set('Idempotency-Key', recoveryKey)
      .send({ ...recoveryRequest, amountMinor: '5501' })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'IDEMPOTENCY_CONFLICT' }),
      );

    await http()
      .post('/mvp/recoveries/receipt')
      .set('Authorization', `Bearer ${String(other.body.accessToken)}`)
      .set('Idempotency-Key', recoveryKey)
      .send(recoveryRequest)
      .expect(200)
      .expect(({ body }) => expect(body).toEqual({ receipt: null }));

    expect(await writerFixture.readRecords()).toEqual(evidenceBeforeReplay);
    expect(await state()).toEqual(before);
    expect(
      (
        await pool.query(
          `SELECT 1 FROM public.mvp_write_intents
           WHERE holder = $1 AND intent_key = $2`,
          [holderId, recoveryKey],
        )
      ).rowCount,
    ).toBe(0);
  });
});
