import {
  INestApplication,
  ServiceUnavailableException,
  ValidationPipe,
} from '@nestjs/common';
import { createHistoricalTestingModule } from './historical-epoch.fixture';
import { createHash, createHmac, randomBytes, randomUUID } from 'crypto';
import { readFileSync } from 'fs';
import type { NextFunction, Request, Response } from 'express';
import { Pool } from 'pg';
import request from 'supertest';
import type { App } from 'supertest/types';
import { RecoveryWriterEvidenceService } from '../src/modules/recovery/recovery-writer-evidence';
import { RecoveryAdmissionService } from '../src/modules/recovery/recovery-admission';
import { createRecoveryWriterFixture } from './recovery-writer.fixture';
import { AppModule } from '../src/app.module';
import { AppleTokenService } from '../src/modules/auth/apple-token.service';
import { AppleAuthError } from '../src/modules/auth/apple-auth.errors';
import { IdentityEmailDelivery } from '../src/modules/auth/identity-email-delivery';
import type { EmailPurpose } from '../src/modules/auth/identity-email-delivery';
import type { AuthResponse } from '../src/modules/auth/auth.types';

const databaseUrl = process.env.TEST_DATABASE_URL;
const describeDatabase = databaseUrl ? describe : describe.skip;
const secret = 'identity-v1-integration-synthetic-secret';
const originalPassword = 'synthetic original password';
const newPassword = 'synthetic replacement password';
const appleBody = (subject: string) => ({
  identityToken: subject,
  authorizationCode: `synthetic-code-${subject}`,
  nonce: 'A'.repeat(43),
});
jest.setTimeout(30_000);

describeDatabase('Identity V1 HTTP and PostgreSQL', () => {
  let app: INestApplication<App>;
  let pool: Pool;
  let identityPool: Pool;
  let identityLogin: string | undefined;
  let writerFixture: ReturnType<typeof createRecoveryWriterFixture>;
  const inbox = new Map<string, string>();
  let ip = 0;
  const deliver = jest.fn(
    (email: string, purpose: EmailPurpose, code: string) => {
      inbox.set(`${email}:${purpose}`, code);
    },
  );
  const exchange = jest.fn((subject: string) => ({
    subject,
    refreshToken: 'synthetic-apple-refresh',
    isPrivateEmail: false,
    issuedAt: Math.floor(Date.now() / 1000),
  }));
  const validate = jest.fn();

  beforeAll(async () => {
    process.env.DATABASE_URL = databaseUrl;
    process.env.IDENTITY_DATABASE_URL = databaseUrl;
    process.env.PROOF_ISSUER_DATABASE_URL = databaseUrl;
    process.env.JWT_ACCESS_SECRET = secret;
    process.env.JWT_ISSUER = 'identity-v1-test';
    process.env.JWT_AUDIENCE = 'identity-v1-test';
    process.env.APPLE_REFRESH_TOKEN_ENCRYPTION_KEY = Buffer.alloc(
      32,
      42,
    ).toString('base64url');
    pool = new Pool({ connectionString: databaseUrl });
    const db = await pool.query<{ name: string }>(
      'SELECT current_database() AS name',
    );
    if (!db.rows[0].name.endsWith('_test'))
      throw new Error('Expected disposable _test database');
    await pool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public');
    await pool.query(readFileSync('db.sql', 'utf8'));
    await pool.query(readFileSync('migrations/20261202_er03_p04.sql', 'utf8'));
    await pool.query(readFileSync('migrations/20261202_er03_p05.sql', 'utf8'));
    await pool.query(
      readFileSync('migrations/20261203_v44b_durable_intents.sql', 'utf8'),
    );
    await pool.query(
      readFileSync('migrations/20261205_v5_legacy_writer_fence.sql', 'utf8'),
    );
    await pool.query(
      readFileSync('migrations/20261205_v6a_coordinated_deletion.sql', 'utf8'),
    );
    for (const migration of [
      '20261206_v6b_recovery_provenance.sql',
      '20261206_v6b_identity_suppression_read.sql',
      '20261206_v6b_replay_account_creation.sql',
      '20261206_v6b_identity_method_witness.sql',
      '20261206_v6b_deletion_proof_witness.sql',
      '20261206_v6b_deletion_acceptance_witness.sql',
      '20261207_v6b_financial_writer_barrier.sql',
      '20261207_v6b_contextual_writer_barrier.sql',
      '20261207_v6b_local_writer_hardening.sql',
      '20261207_v6b_finance_sql_boundary.sql',
      '20261207_v6b_identity_sql_boundary.sql',
    ]) {
      await pool.query(readFileSync(`migrations/${migration}`, 'utf8'));
    }
    const financialWriterKey = randomBytes(32);
    await pool.query(
      'INSERT INTO public.financial_writer_evidence_key(key_bytes) VALUES ($1)',
      [financialWriterKey],
    );
    const login = `fixture_identity_${randomBytes(8).toString('hex')}`;
    const password = randomBytes(24).toString('hex');
    await pool.query(`CREATE ROLE ${login} LOGIN PASSWORD '${password}'`);
    identityLogin = login;
    await pool.query(`GRANT lenver_identity TO ${login}`);
    const identityUrl = new URL(databaseUrl!);
    identityUrl.username = login;
    identityUrl.password = password;
    process.env.IDENTITY_DATABASE_URL = identityUrl.toString();
    identityPool = new Pool({ connectionString: process.env.IDENTITY_DATABASE_URL });
    writerFixture = createRecoveryWriterFixture(undefined, financialWriterKey);
    const module = await createHistoricalTestingModule({ imports: [AppModule] })
      .overrideProvider(RecoveryWriterEvidenceService)
      .useValue(writerFixture.evidence)
      .overrideProvider(IdentityEmailDelivery)
      .useValue({ assertAvailable: () => undefined, deliver })
      .overrideProvider(AppleTokenService)
      .useValue({
        exchangeAuthorizationCode: exchange,
        validateRefreshToken: validate,
      })
      .compile();
    app = module.createNestApplication({ logger: false });
    (
      app.getHttpAdapter().getInstance() as {
        set(key: string, value: number): void;
      }
    ).set('trust proxy', 1);
    app.use((req: Request, res: Response<unknown>, next: NextFunction) => {
      if (req.get('X-Lenver-Test-Discard-Response') === '1') {
        const send = res.send.bind(res) as typeof res.send;
        res.send = (body?: unknown) => {
          if (res.statusCode === 204 || res.statusCode === 202)
            return res.destroy();
          return send(body);
        };
      }
      next();
    });
    app.useGlobalPipes(
      new ValidationPipe({
        transform: true,
        whitelist: true,
        forbidNonWhitelisted: true,
      }),
    );
    await app.listen(0, '127.0.0.1');
  });

  afterEach(async () => {
    await writerFixture?.resetEvidence();
  });

  afterAll(async () => {
    await app?.close();
    await writerFixture?.close();
    await identityPool?.end();
    if (identityLogin) await pool.query(`DROP ROLE ${identityLogin}`);
    await pool?.end();
  });

  function post(path: string, body: object, access?: string) {
    const http = request(app.getHttpServer())
      .post(path)
      .set('X-Forwarded-For', `192.0.2.${++ip}`);
    if (access) http.set('Authorization', `Bearer ${access}`);
    return http.send(body);
  }

  function get(path: string, access: string) {
    return request(app.getHttpServer())
      .get(path)
      .set('Authorization', `Bearer ${access}`);
  }

  async function withConfirmedWriterEvidence<T>(work: () => Promise<T>) {
    const reserve = jest.spyOn(writerFixture.evidence, 'reserve');
    const confirm = jest.spyOn(writerFixture.evidence, 'confirm');
    try {
      const result = await work();
      const operationRefs = [
        ...new Set(reserve.mock.calls.map(([ref]) => ref)),
      ];
      expect(operationRefs.length).toBeGreaterThan(0);
      expect(confirm.mock.calls.map(([ref]) => ref)).toEqual(
        expect.arrayContaining(operationRefs),
      );
      const records = await writerFixture.readRecords();
      for (const operationRef of operationRefs) {
        expect(
          records
            .filter((record) => record.operationRef === operationRef)
            .map((record) => record.eventType),
        ).toEqual(['INTENT_RESERVED', 'EFFECT_COMMITTED']);
      }
      return result;
    } finally {
      reserve.mockRestore();
      confirm.mockRestore();
    }
  }

  function claims(token: string) {
    return JSON.parse(
      Buffer.from(token.split('.')[1], 'base64url').toString('utf8'),
    ) as {
      sub: string;
      sid: string;
      iat: number;
      exp: number;
    };
  }

  async function register(verified = false) {
    const email = `${randomUUID()}@example.test`;
    const body = (
      await post('/v1/auth/register', {
        email,
        password: originalPassword,
      }).expect(201)
    ).body as AuthResponse;
    const { sub, sid } = claims(body.accessToken);
    if (verified) await verify(email, body.accessToken);
    return { ...body, email, sub, sid };
  }

  async function verify(email: string, access: string) {
    await post('/v1/auth/verification', {}, access).expect(202);
    await post(
      '/v1/auth/verification/confirm',
      { code: code(email, 'verify') },
      access,
    ).expect(204);
  }

  function code(email: string, purpose: EmailPurpose) {
    const value = inbox.get(`${email}:${purpose}`);
    if (!value) throw new Error('Synthetic delivery missing');
    return value;
  }

  function account(access: string) {
    return post(
      '/accounts',
      { name: 'Synthetic account', currency: 'BRL' },
      access,
    ).set('Idempotency-Key', randomUUID());
  }

  async function deletionProof(
    accessToken: string,
    requestId: string = randomUUID(),
  ) {
    const lookupProof = randomBytes(32).toString('base64url');
    const proof = await post(
      '/v1/deletions/reauthentication',
      { requestId, password: originalPassword },
      accessToken,
    ).expect(201);
    return {
      requestId,
      lookupProof,
      proofId: (proof.body as { proofId: string }).proofId,
      lookupHash: createHash('sha256')
        .update(Buffer.from(lookupProof, 'base64url'))
        .digest('hex'),
      proofHash: createHash('sha256')
        .update(JSON.stringify({ action: 'delete_account', requestId }))
        .digest('hex'),
    };
  }

  async function accounts(userId: string) {
    return (
      await pool.query<{ id: string }>(
        'SELECT id FROM accounts WHERE user_id = $1 ORDER BY id',
        [userId],
      )
    ).rows;
  }

  type FinancialSnapshot = {
    accounts: number;
    transactions: number;
    idempotencyKeys: number;
    mvpAccounts: number;
    mvpAccountsState: {
      accountId: string;
      revision: string;
      baseMinor: string;
      coverageStart: string;
      referenceZone: string;
      baseSuspended: boolean;
    }[];
    balanceChecks: number;
    recoveries: number;
    movementVersions: number;
    checkReplacements: number;
    baseVersions: number;
  };
  type FinancialTable =
    | 'accounts'
    | 'transactions'
    | 'mvp_balance_checks'
    | 'mvp_expense_recoveries'
    | 'mvp_movement_versions'
    | 'mvp_base_versions';
  type FinancialCount = Exclude<keyof FinancialSnapshot, 'mvpAccountsState'>;
  type FinancialWriter = {
    barrierTable: FinancialTable;
    effects: FinancialCount[];
    run: () => Promise<number>;
  };
  type WriterFactory = [
    string,
    (accessToken: string) => Promise<FinancialWriter>,
  ];

  async function financialSnapshot(userId: string): Promise<FinancialSnapshot> {
    const { rows } = await pool.query<FinancialSnapshot>(
      `SELECT
        (SELECT count(*)::int FROM accounts WHERE user_id = $1) AS accounts,
        (SELECT count(*)::int FROM transactions WHERE user_id = $1) AS transactions,
        (SELECT count(*)::int FROM idempotency_keys WHERE user_id = $1) AS "idempotencyKeys",
        (SELECT count(*)::int FROM mvp_accounts WHERE user_id = $1) AS "mvpAccounts",
        COALESCE((
          SELECT jsonb_agg(jsonb_build_object(
            'accountId', account_id::text,
            'revision', revision::text,
            'baseMinor', base_minor::text,
            'coverageStart', coverage_start::text,
            'referenceZone', reference_zone,
            'baseSuspended', base_suspended
          ) ORDER BY account_id)
          FROM mvp_accounts WHERE user_id = $1
        ), '[]'::jsonb) AS "mvpAccountsState",
        (SELECT count(*)::int FROM mvp_balance_checks WHERE user_id = $1) AS "balanceChecks",
        (SELECT count(*)::int FROM mvp_expense_recoveries WHERE user_id = $1) AS recoveries,
        (SELECT count(*)::int FROM mvp_movement_versions WHERE user_id = $1) AS "movementVersions",
        (SELECT count(*)::int FROM mvp_check_replacements WHERE user_id = $1) AS "checkReplacements",
        (SELECT count(*)::int FROM mvp_base_versions WHERE user_id = $1) AS "baseVersions"`,
      [userId],
    );
    return rows[0];
  }

  async function createMvpAccount(accessToken: string) {
    const key = randomUUID();
    const opening = {
      baseMinor: '90000',
      coverageStart: '2026-11-14T12:00:00Z',
      referenceZone: 'America/Sao_Paulo',
    };
    await post('/mvp/account/reserve', opening, accessToken)
      .set('Idempotency-Key', key)
      .expect(200);
    const response = await post('/mvp/account', opening, accessToken)
      .set('Idempotency-Key', key)
      .expect(201);
    return (response.body as { account: { id: string } }).account.id;
  }

  async function createMvpMovement(
    accessToken: string,
    accountId: string,
    expectedRevision: string,
    amountMinor: number,
    occurredAt: string,
  ) {
    const key = randomUUID();
    const body = {
      accountId,
      type: 'expense',
      amountMinor,
      currency: 'BRL',
      occurredAt,
      clientMutationId: randomUUID(),
      expectedRevision,
    };
    await post('/mvp/transactions/reserve', body, accessToken)
      .set('Idempotency-Key', key)
      .expect(200);
    const response = await post('/mvp/transactions', body, accessToken)
      .set('Idempotency-Key', key)
      .expect(201);
    return response.body as { id: string };
  }

  async function createMvpCheck(
    accessToken: string,
    accountId: string,
    expectedRevision: string,
    observedMinor: string,
    referenceAt: string,
  ) {
    const key = randomUUID();
    const body = { accountId, expectedRevision, observedMinor, referenceAt };
    await post('/mvp/checks/reserve', body, accessToken)
      .set('Idempotency-Key', key)
      .expect(200);
    const response = await post('/mvp/checks', body, accessToken)
      .set('Idempotency-Key', key)
      .expect(201);
    return response.body as { id: string };
  }

  async function recoveryFixture(accessToken: string) {
    const accountId = await createMvpAccount(accessToken);
    const original = await createMvpMovement(
      accessToken,
      accountId,
      '1',
      5500,
      '2026-11-14T12:00:00Z',
    );
    const check = await createMvpCheck(
      accessToken,
      accountId,
      '2',
      '80000',
      '2026-11-18T12:00:00Z',
    );
    await createMvpMovement(
      accessToken,
      accountId,
      '3',
      1800,
      '2026-11-18T12:10:00Z',
    );
    return { accountId, originalId: original.id, checkId: check.id };
  }

  async function auditConfirmation(accessToken: string, input: object) {
    const response = await post(
      '/mvp/audit-previews',
      input,
      accessToken,
    ).expect(200);
    const preview = response.body as {
      revision: string;
      previewToken: string;
    };
    return {
      ...input,
      expectedRevision: preview.revision,
      previewToken: preview.previewToken,
      confirmed: true,
    };
  }

  const writerFactories: WriterFactory[] = [
    [
      'legacy account creation',
      (accessToken) =>
        Promise.resolve({
          barrierTable: 'accounts',
          effects: ['accounts'],
          run: () => account(accessToken).then(({ status }) => status),
        }),
    ],
    [
      'legacy transaction creation',
      async (accessToken) => {
        const accountId = (
          (await account(accessToken).expect(201)).body as { id: string }
        ).id;
        const key = randomUUID();
        const body = {
          accountId,
          type: 'expense',
          amountMinor: 20,
          currency: 'BRL',
          occurredAt: '2026-11-26T10:00:00Z',
          clientMutationId: randomUUID(),
        };
        await post('/transactions/reserve', body, accessToken)
          .set('Idempotency-Key', key)
          .expect(200);
        return {
          barrierTable: 'transactions',
          effects: ['transactions', 'idempotencyKeys'],
          run: () =>
            post('/transactions', body, accessToken)
              .set('Idempotency-Key', key)
              .then(({ status }) => status),
        };
      },
    ],
    [
      'MVP account opening',
      async (accessToken) => {
        const key = randomUUID();
        const body = {
          baseMinor: '90000',
          coverageStart: '2026-11-14T12:00:00Z',
          referenceZone: 'America/Sao_Paulo',
        };
        await post('/mvp/account/reserve', body, accessToken)
          .set('Idempotency-Key', key)
          .expect(200);
        return {
          barrierTable: 'accounts',
          effects: [
            'accounts',
            'mvpAccounts',
            'idempotencyKeys',
            'baseVersions',
          ],
          run: async () => {
            const response = await post('/mvp/account', body, accessToken).set(
              'Idempotency-Key',
              key,
            );
            return response.status;
          },
        };
      },
    ],
    [
      'MVP movement registration',
      async (accessToken) => {
        const accountId = await createMvpAccount(accessToken);
        const key = randomUUID();
        const body = {
          accountId,
          type: 'expense',
          amountMinor: 20,
          currency: 'BRL',
          occurredAt: '2026-11-15T10:00:00Z',
          clientMutationId: randomUUID(),
          expectedRevision: '1',
        };
        await post('/mvp/transactions/reserve', body, accessToken)
          .set('Idempotency-Key', key)
          .expect(200);
        return {
          barrierTable: 'transactions',
          effects: ['transactions', 'idempotencyKeys'],
          run: () =>
            post('/mvp/transactions', body, accessToken)
              .set('Idempotency-Key', key)
              .then(({ status }) => status),
        };
      },
    ],
    [
      'balance check confirmation',
      async (accessToken) => {
        const accountId = await createMvpAccount(accessToken);
        const key = randomUUID();
        const body = {
          accountId,
          observedMinor: '90000',
          referenceAt: '2026-11-14T13:00:00Z',
          expectedRevision: '1',
        };
        await post('/mvp/checks/reserve', body, accessToken)
          .set('Idempotency-Key', key)
          .expect(200);
        return {
          barrierTable: 'mvp_balance_checks',
          effects: ['balanceChecks', 'idempotencyKeys'],
          run: () =>
            post('/mvp/checks', body, accessToken)
              .set('Idempotency-Key', key)
              .then(({ status }) => status),
        };
      },
    ],
    [
      'forgotten expense recovery',
      async (accessToken) => {
        const { accountId, checkId } = await recoveryFixture(accessToken);
        const input = {
          accountId,
          checkId,
          amountMinor: '2500',
          day: '2026-11-15',
          occurredAt: '2026-11-15T15:00:00Z',
          description: 'Synthetic forgotten expense',
          action: 'create',
          evidence: 'Synthetic evidence',
        };
        const review = (
          await post('/mvp/recovery-previews', input, accessToken).expect(200)
        ).body as { revision: string; previewToken: string };
        const key = randomUUID();
        const confirmation = {
          ...input,
          expectedRevision: review.revision,
          previewToken: review.previewToken,
          confirmed: true,
        };
        await post('/mvp/recoveries/reserve', confirmation, accessToken)
          .set('Idempotency-Key', key)
          .expect(200);
        return {
          barrierTable: 'mvp_expense_recoveries',
          effects: ['transactions', 'recoveries', 'idempotencyKeys'],
          run: () =>
            post('/mvp/recoveries', confirmation, accessToken)
              .set('Idempotency-Key', key)
              .then(({ status }) => status),
        };
      },
    ],
    [
      'audited movement correction',
      async (accessToken) => {
        const accountId = await createMvpAccount(accessToken);
        const movement = await createMvpMovement(
          accessToken,
          accountId,
          '1',
          5500,
          '2026-11-15T12:00:00Z',
        );
        const input = await auditConfirmation(accessToken, {
          accountId,
          targetId: movement.id,
          action: 'correct',
          reason: 'Synthetic correction',
          amountMinor: '5400',
        });
        const key = randomUUID();
        const authorization = await post(
          '/mvp/audit-authorizations',
          {
            ...input,
            password: originalPassword,
          },
          accessToken,
        )
          .set('Idempotency-Key', key)
          .expect(200);
        const { proofId } = authorization.body as { proofId: string };
        await post('/mvp/audited-changes/reserve', input, accessToken)
          .set('Idempotency-Key', key)
          .expect(200);

        return {
          barrierTable: 'mvp_movement_versions',
          effects: ['movementVersions', 'idempotencyKeys'],
          run: () =>
            post('/mvp/audited-changes', input, accessToken)
              .set('Idempotency-Key', key)
              .set('Contextual-Proof', proofId)
              .then(({ status }) => status),
        };
      },
    ],
  ];

  async function waitForHolderLocks(expected = 1) {
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      const result = await pool.query<{ waiting: string }>(
        `SELECT count(*)::text AS waiting FROM pg_stat_activity
         WHERE datname = current_database() AND wait_event_type = 'Lock'
           AND query LIKE 'SELECT public.lenver_lock_holder(%'`,
      );
      if (Number(result.rows[0].waiting) >= expected) return;
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    throw new Error(`Expected ${expected} requests to wait for the holder`);
  }

  async function waitForFinancialInsert(table: string) {
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      const result = await pool.query<{ waiting: boolean }>(
        `SELECT EXISTS(
           SELECT FROM pg_locks
           WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
             AND classid = 0 AND objid = 10101 AND objsubid = 1 AND NOT granted
         ) AS waiting`,
      );
      if (result.rows[0].waiting) return;
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    const active = await pool.query<{
      wait_event: string | null;
      query: string;
    }>(
      `SELECT wait_event, query FROM pg_stat_activity
       WHERE datname = current_database() AND state = 'active'`,
    );
    throw new Error(
      `Financial writer did not reach the ${table} barrier: ${JSON.stringify(active.rows)}`,
    );
  }

  async function installFinancialBarrier(table: FinancialTable) {
    await pool.query(`
      CREATE FUNCTION identity_fixture_pause_financial_write() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN PERFORM pg_advisory_xact_lock(10101); RETURN NEW; END $$;
      CREATE TRIGGER identity_fixture_pause_financial_write BEFORE INSERT ON ${table}
      FOR EACH ROW EXECUTE FUNCTION identity_fixture_pause_financial_write()
    `);
  }

  async function removeFinancialBarrier(table: FinancialTable) {
    await pool.query(`
      DROP TRIGGER IF EXISTS identity_fixture_pause_financial_write ON ${table};
      DROP FUNCTION IF EXISTS identity_fixture_pause_financial_write()
    `);
  }

  it('binds an identity mutation to its command, holder, transaction and isolation', async () => {
    const holder = randomUUID();
    const email = 'scope-fixture@example.test';
    const proof = writerFixture.evidence;
    const operation = proof.operationReference('auth.register', email);
    const requestRef = proof.operationReference('auth.authority_request', [email]);
    const command = [['create_password_user', email, 'synthetic-hash'], null, null];
    const sql = 'SELECT public.apply_attested_identity_command($1,$2,$3,$4,$5,$6,$7) AS applied';
    const writer = await identityPool.connect();
    const observer = await identityPool.connect();
    try {
      await writer.query('BEGIN');
      await expect(writer.query(
        `SELECT current_user = session_user AND current_user = $1
          AND pg_has_role(current_user, 'lenver_identity', 'USAGE')
          AND NOT pg_has_role(current_user, 'lenver_protected_effect', 'MEMBER') AS restricted`,
        [identityLogin],
      )).resolves.toMatchObject({ rows: [{ restricted: true }] });
      await proof.reserve(operation, holder, requestRef, false, writer);
      const authorization = await proof.authorizeIdentityMutation(writer, operation, holder, requestRef, command);
      const params = [operation, holder, requestRef, JSON.stringify(command),
        authorization.termsDigest, authorization.expires, authorization.mac];

      for (const bad of [
        [operation, randomUUID(), ...params.slice(2)],
        [...params.slice(0, 3), JSON.stringify([['create_password_user', 'different@example.test', 'synthetic-hash'], null, null]), ...params.slice(4)],
        [...params.slice(0, 6), Buffer.alloc(32)],
      ]) {
        await writer.query('SAVEPOINT identity_scope');
        await expect(writer.query(sql, bad)).rejects.toMatchObject({ code: '42501' });
        await writer.query('ROLLBACK TO SAVEPOINT identity_scope');
      }

      await observer.query('BEGIN');
      await expect(observer.query(sql, params)).rejects.toMatchObject({ code: '42501' });
      await observer.query('ROLLBACK');

      await observer.query('BEGIN ISOLATION LEVEL REPEATABLE READ');
      const wrongIsolation = await proof.authorizeIdentityMutation(observer, operation, holder, requestRef, command);
      await expect(observer.query(sql, [...params.slice(0, 4), wrongIsolation.termsDigest,
        wrongIsolation.expires, wrongIsolation.mac])).rejects.toMatchObject({ code: '25000' });
      await observer.query('ROLLBACK');

      await expect(writer.query(sql, params)).resolves.toMatchObject({ rows: [{ applied: true }] });
      const createWitness = [['record_witness', proof.operationReference('auth.authority_effect', ['registered'])], null, null];
      const witness = await proof.authorizeIdentityMutation(writer, operation, holder, requestRef, createWitness);
      await writer.query(sql, [operation, holder, requestRef, JSON.stringify(createWitness),
        witness.termsDigest, witness.expires, witness.mac]);
      const visible = `SELECT
        (SELECT count(*)::int FROM public.users WHERE id = $1) AS users,
        (SELECT count(*)::int FROM public.identity_recovery_receipts WHERE user_id = $1) AS receipts`;
      await expect(writer.query(visible, [holder])).resolves.toMatchObject({ rows: [{ users: 1, receipts: 1 }] });
      await expect(observer.query(visible, [holder])).resolves.toMatchObject({ rows: [{ users: 0, receipts: 0 }] });
      await writer.query('ROLLBACK');
      await expect(observer.query(visible, [holder])).resolves.toMatchObject({ rows: [{ users: 0, receipts: 0 }] });
    } finally {
      await writer.query('ROLLBACK');
      await observer.query('ROLLBACK');
      writer.release();
      observer.release();
    }
  });

  it('records identity proof and session writers through the shared J/K witness', async () => {
    const email = `${randomUUID()}@example.test`;
    const pendingEmail = `${randomUUID()}@example.test`;
    const registered = (
      await withConfirmedWriterEvidence(() =>
        post('/v1/auth/register', { email, password: originalPassword }).expect(
          201,
        ),
      )
    ).body as AuthResponse;

    await withConfirmedWriterEvidence(() =>
      post(
        '/v1/auth/verification/email',
        { email: pendingEmail, password: originalPassword },
        registered.accessToken,
      ).expect(204),
    );
    await withConfirmedWriterEvidence(() =>
      post('/v1/auth/verification', {}, registered.accessToken).expect(202),
    );
    await new Promise<void>((resolve) => setImmediate(resolve));
    await withConfirmedWriterEvidence(() =>
      post(
        '/v1/auth/verification/confirm',
        { code: code(pendingEmail, 'verify') },
        registered.accessToken,
      ).expect(204),
    );

    await withConfirmedWriterEvidence(() =>
      post('/v1/auth/login', {
        email: pendingEmail,
        password: originalPassword,
      }).expect(200),
    );
    await withConfirmedWriterEvidence(() =>
      post('/v1/auth/recovery', { email: pendingEmail }).expect(202),
    );
    await new Promise<void>((resolve) => setImmediate(resolve));
    await withConfirmedWriterEvidence(() =>
      post('/v1/auth/recovery/confirm', {
        email: pendingEmail,
        code: code(pendingEmail, 'recover'),
        newPassword,
      }).expect(204),
    );

    const loggedIn = (
      await withConfirmedWriterEvidence(() =>
        post('/v1/auth/login', {
          email: pendingEmail,
          password: newPassword,
        }).expect(200),
      )
    ).body as AuthResponse;
    const operationId = randomUUID();
    const { proof } = (
      await withConfirmedWriterEvidence(() =>
        post(
          '/v1/auth/password/change/proof',
          { password: newPassword, operationId },
          loggedIn.accessToken,
        ).expect(200),
      )
    ).body as { proof: string };
    await withConfirmedWriterEvidence(() =>
      post(
        '/v1/auth/password/change',
        { proof, operationId, newPassword: 'synthetic final password' },
        loggedIn.accessToken,
      ).expect(204),
    );

    const rotated = (
      await withConfirmedWriterEvidence(() =>
        post('/v1/auth/refresh', {
          refreshToken: loggedIn.refreshToken,
        }).expect(200),
      )
    ).body as AuthResponse;
    await withConfirmedWriterEvidence(() =>
      post('/v1/auth/logout', { refreshToken: rotated.refreshToken }).expect(
        204,
      ),
    );

    const subject = randomUUID();
    await withConfirmedWriterEvidence(() =>
      post('/v1/auth/apple', appleBody(subject)).expect(200),
    );
  });

  it('records identity-method writers through the shared receipt mechanism', async () => {
    const holder = await register(true);
    const appleSubject = randomUUID();
    const linkId = randomUUID();
    await withConfirmedWriterEvidence(() =>
      post(
        '/v1/auth/apple/link',
        {
          ...appleBody(appleSubject),
          password: originalPassword,
          consent: true,
        },
        holder.accessToken,
      )
        .set('Idempotency-Key', linkId)
        .expect(204),
    );
    await withConfirmedWriterEvidence(() =>
      get(`/v1/auth/method-operations/${linkId}`, holder.accessToken).expect(
        200,
        {
          status: 'committed',
          action: 'apple_link',
        },
      ),
    );

    const unlinkAppleId = randomUUID();
    await withConfirmedWriterEvidence(() =>
      post(
        '/v1/auth/apple/unlink',
        { password: originalPassword },
        holder.accessToken,
      )
        .set('Idempotency-Key', unlinkAppleId)
        .expect(204),
    );
    await withConfirmedWriterEvidence(() =>
      get(
        `/v1/auth/method-operations/${unlinkAppleId}`,
        holder.accessToken,
      ).expect(200, {
        status: 'committed',
        action: 'apple_unlink',
      }),
    );

    const passwordSubject = randomUUID();
    const apple = (
      await post('/v1/auth/apple', appleBody(passwordSubject)).expect(200)
    ).body as AuthResponse;
    const passwordEmail = `${randomUUID()}@example.test`;
    await withConfirmedWriterEvidence(() =>
      post(
        '/v1/auth/password/link',
        { ...appleBody(passwordSubject), email: passwordEmail, consent: true },
        apple.accessToken,
      ).expect(202),
    );
    const passwordLinkId = randomUUID();
    await withConfirmedWriterEvidence(() =>
      post(
        '/v1/auth/password/link/confirm',
        {
          email: passwordEmail,
          code: code(passwordEmail, 'add_password'),
          newPassword,
        },
        apple.accessToken,
      )
        .set('Idempotency-Key', passwordLinkId)
        .expect(204),
    );
    await withConfirmedWriterEvidence(() =>
      get(
        `/v1/auth/method-operations/${passwordLinkId}`,
        apple.accessToken,
      ).expect(200, {
        status: 'committed',
        action: 'password_link',
      }),
    );

    const passwordUnlinkId = randomUUID();
    await withConfirmedWriterEvidence(() =>
      post(
        '/v1/auth/password/unlink',
        appleBody(passwordSubject),
        apple.accessToken,
      )
        .set('Idempotency-Key', passwordUnlinkId)
        .expect(204),
    );
    await withConfirmedWriterEvidence(() =>
      get(
        `/v1/auth/method-operations/${passwordUnlinkId}`,
        apple.accessToken,
      ).expect(200, {
        status: 'committed',
        action: 'password_unlink',
      }),
    );
  });

  it('recovers a committed identity-method receipt after J/K confirmation fails', async () => {
    const holder = await register(true);
    const operationId = randomUUID();
    const subject = randomUUID();
    const exchangeCount = exchange.mock.calls.length;
    const confirm = jest
      .spyOn(writerFixture.evidence, 'confirm')
      .mockRejectedValueOnce(new ServiceUnavailableException());
    try {
      await post(
        '/v1/auth/apple/link',
        { ...appleBody(subject), password: originalPassword, consent: true },
        holder.accessToken,
      )
        .set('Idempotency-Key', operationId)
        .expect(503);
    } finally {
      confirm.mockRestore();
    }

    expect(
      await pool.query(
        `SELECT 1 FROM identity_method_receipts
         WHERE user_id = $1 AND family_id = $2 AND operation_id = $3`,
        [holder.sub, holder.sid, operationId],
      ),
    ).toMatchObject({ rowCount: 1 });
    expect(
      await pool.query(
        `SELECT 1 FROM auth_identities
         WHERE user_id = $1 AND provider = 'apple' AND provider_subject = $2`,
        [holder.sub, subject],
      ),
    ).toMatchObject({ rowCount: 1 });

    await post(
      '/v1/auth/apple/link',
      { ...appleBody(subject), password: originalPassword, consent: true },
      holder.accessToken,
    )
      .set('Idempotency-Key', operationId)
      .expect(204);
    expect(exchange).toHaveBeenCalledTimes(exchangeCount + 1);
    const operationRef = writerFixture.evidence.operationReference(
      'auth.apple_link',
      [holder.sub, holder.sid, operationId],
    );
    const records = (await writerFixture.readRecords()).filter(
      (record) => record.operationRef === operationRef,
    );
    expect(records.map((record) => record.eventType)).toEqual([
      'INTENT_RESERVED',
      'EFFECT_COMMITTED',
    ]);
  });

  it('restricts both financial API generations, verifies once, and preserves owner isolation', async () => {
    const a = await register();
    const b = await register();
    await get('/v1/auth/session', a.accessToken)
      .expect(200)
      .expect(({ body }) => {
        expect(body).toMatchObject({
          financialAccess: false,
          passwordVerified: false,
        });
      });
    await get('/accounts', a.accessToken).expect(403);
    await get('/mvp/account', a.accessToken).expect(403);
    await account(a.accessToken).expect(403);
    await post('/transactions', {}, a.accessToken).expect(403);
    expect(await accounts(a.sub)).toEqual([]);
    await post('/v1/auth/verification', {}, a.accessToken).expect(202);
    const value = code(a.email, 'verify');
    await post(
      '/v1/auth/verification/confirm',
      { code: value },
      b.accessToken,
    ).expect(400);
    const races = await Promise.all(
      [1, 2].map(() =>
        post('/v1/auth/verification/confirm', { code: value }, a.accessToken),
      ),
    );
    expect(races.map(({ status }) => status).sort()).toEqual([204, 400]);
    await account(a.accessToken).expect(201);
    await verify(b.email, b.accessToken);
    await get('/accounts', b.accessToken).expect(200, []);
    expect(await accounts(a.sub)).toHaveLength(1);
  });

  it('expires and caps verification attempts across resends', async () => {
    const a = await register();
    await post('/v1/auth/verification', {}, a.accessToken).expect(202);
    const value = code(a.email, 'verify');
    const wrong = value === '000000' ? '111111' : '000000';
    for (let i = 0; i < 5; i++) {
      await post(
        '/v1/auth/verification/confirm',
        { code: wrong },
        a.accessToken,
      ).expect(400);
    }
    await post(
      '/v1/auth/verification/confirm',
      { code: value },
      a.accessToken,
    ).expect(400);
    await pool.query(
      "UPDATE identity_email_proofs SET expires_at = now() - interval '1 minute' WHERE user_id = $1",
      [a.sub],
    );
    await post(
      '/v1/auth/verification/confirm',
      { code: value },
      a.accessToken,
    ).expect(400);
    await verify(a.email, a.accessToken);
  });

  it('recovers committed email verification after J/K confirmation fails', async () => {
    const a = await register();
    await post('/v1/auth/verification', {}, a.accessToken).expect(202);
    const value = code(a.email, 'verify');
    const confirm = jest
      .spyOn(writerFixture.evidence, 'confirm')
      .mockRejectedValueOnce(new ServiceUnavailableException());
    await post(
      '/v1/auth/verification/confirm',
      { code: value },
      a.accessToken,
    ).expect(503);
    confirm.mockRestore();
    await post(
      '/v1/auth/verification/confirm',
      { code: value },
      a.accessToken,
    ).expect(204);
    const receipt = await pool.query<{ operation_ref: string }>(
      `SELECT operation_ref FROM identity_recovery_receipts
       WHERE user_id = $1 AND operation_ref LIKE 'auth.email_verify:%'`,
      [a.sub],
    );
    const records = (await writerFixture.readRecords()).filter(
      (entry) => entry.operationRef === receipt.rows[0].operation_ref,
    );
    expect(records.map((entry) => entry.eventType)).toEqual([
      'INTENT_RESERVED',
      'EFFECT_COMMITTED',
    ]);
    expect(await accounts(a.sub)).toEqual([]);
    await get('/accounts', a.accessToken).expect(200, []);
  });

  it('invalidates an issued proof when the pending address changes', async () => {
    const a = await register();
    await post('/v1/auth/verification', {}, a.accessToken).expect(202);
    const first = code(a.email, 'verify');
    const anotherEmail = `${randomUUID()}@example.test`;
    await post(
      '/v1/auth/verification/email',
      { email: anotherEmail, password: originalPassword },
      a.accessToken,
    ).expect(204);
    await post(
      '/v1/auth/verification/email',
      { email: a.email, password: originalPassword },
      a.accessToken,
    ).expect(204);
    await post(
      '/v1/auth/verification/confirm',
      { code: first },
      a.accessToken,
    ).expect(400);
    await get('/accounts', a.accessToken).expect(403);
  });

  it('recovers only verified passwords, with neutral responses and single-use proof', async () => {
    const a = await register(true);
    const pending = await register();
    const missing = 'unknown@example.test';
    for (const email of [a.email, pending.email, missing]) {
      await post('/v1/auth/recovery', { email }).expect(202).expect('');
    }
    expect(inbox.has(`${missing}:recover`)).toBe(false);
    expect(inbox.has(`${pending.email}:recover`)).toBe(false);
    const payload = {
      email: a.email,
      code: code(a.email, 'recover'),
      newPassword,
    };
    await post('/v1/auth/recovery/confirm', payload).expect(204);
    await post('/v1/auth/recovery/confirm', payload).expect(400);
    await get('/accounts', a.accessToken).expect(401);
    await post('/v1/auth/login', {
      email: a.email,
      password: originalPassword,
    }).expect(401);
    const login = (
      await post('/v1/auth/login', {
        email: a.email,
        password: newPassword,
      }).expect(200)
    ).body as AuthResponse;
    expect(claims(login.accessToken).sub).toBe(a.sub);

    const expired = await register(true);
    await post('/v1/auth/recovery', { email: expired.email }).expect(202);
    await new Promise<void>((resolve) => setImmediate(resolve));
    const expiredCode = code(expired.email, 'recover');
    await pool.query(
      `UPDATE identity_email_proofs SET expires_at = clock_timestamp() - interval '1 second'
       WHERE user_id = $1 AND purpose = 'recover'`,
      [expired.sub],
    );
    await post('/v1/auth/recovery/confirm', {
      email: expired.email,
      code: expiredCode,
      newPassword,
    }).expect(400);
    await post('/v1/auth/login', {
      email: expired.email,
      password: originalPassword,
    }).expect(200);
    const expiredMutation = await pool.query(
      `SELECT 1 FROM identity_recovery_receipts
       WHERE user_id = $1 AND operation_ref LIKE 'auth.recovery_confirm:%'`,
      [expired.sub],
    );
    expect(expiredMutation.rowCount).toBe(0);
  });

  it('does not accept recovery before J/K confirmation and retries delivery asynchronously', async () => {
    const a = await register(true);
    deliver.mockClear();
    const confirm = jest
      .spyOn(writerFixture.evidence, 'confirm')
      .mockRejectedValueOnce(new ServiceUnavailableException());
    await post('/v1/auth/recovery', { email: a.email }).expect(503);
    confirm.mockRestore();
    expect(deliver).not.toHaveBeenCalled();
    const before = await pool.query<{ recovery_epoch: string }>(
      "SELECT recovery_epoch FROM identity_email_proofs WHERE user_id = $1 AND purpose = 'recover'",
      [a.sub],
    );
    await post('/v1/auth/recovery', { email: a.email }).expect(202).expect('');
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(deliver).toHaveBeenCalledTimes(1);
    const after = await pool.query<{ recovery_epoch: string }>(
      "SELECT recovery_epoch FROM identity_email_proofs WHERE user_id = $1 AND purpose = 'recover'",
      [a.sub],
    );
    expect(after.rows[0].recovery_epoch).toBe(before.rows[0].recovery_epoch);
    const operationRef = writerFixture.evidence.operationReference(
      'auth.email_issue',
      [a.sub, 'recover', a.email, null, before.rows[0].recovery_epoch],
    );
    const records = (await writerFixture.readRecords()).filter(
      (entry) => entry.operationRef === operationRef,
    );
    expect(records.map((entry) => entry.eventType)).toEqual([
      'INTENT_RESERVED',
      'EFFECT_COMMITTED',
    ]);
  });

  it('binds password change proof and pure outcome to act and family', async () => {
    const a = await register(true);
    const otherFamily = (
      await post('/v1/auth/login', {
        email: a.email,
        password: originalPassword,
      }).expect(200)
    ).body as AuthResponse;
    const operationId = randomUUID();
    const { proof } = (
      await post(
        '/v1/auth/password/change/proof',
        { password: originalPassword, operationId },
        a.accessToken,
      ).expect(200)
    ).body as { proof: string };
    const outcome = `/v1/auth/password/change/${operationId}`;
    await get(outcome, a.accessToken).expect(200, { status: 'unknown' });
    await post(
      '/v1/auth/password/change',
      { proof, operationId: randomUUID(), newPassword },
      a.accessToken,
    ).expect(400);
    await post(
      '/v1/auth/password/change',
      { proof, operationId, newPassword },
      otherFamily.accessToken,
    ).expect(400);
    await post(
      '/v1/auth/password/change',
      { proof, operationId, newPassword },
      a.accessToken,
    ).expect(204);
    const before = await pool.query(
      'SELECT * FROM identity_password_changes WHERE user_id = $1',
      [a.sub],
    );
    await get(outcome, a.accessToken).expect(200, { status: 'committed' });
    await get(outcome, a.accessToken).expect(200, { status: 'committed' });
    expect(
      (
        await pool.query(
          'SELECT * FROM identity_password_changes WHERE user_id = $1',
          [a.sub],
        )
      ).rows,
    ).toEqual(before.rows);
    await post(
      '/v1/auth/password/change',
      { proof, operationId, newPassword },
      a.accessToken,
    ).expect(400);
    await get(outcome, otherFamily.accessToken).expect(401);
    await get('/accounts', a.accessToken).expect(200);
  });

  it('rejects a password proof that expires before the attested mutation', async () => {
    const holder = await register(true);
    const operationId = randomUUID();
    const { proof } = (
      await post('/v1/auth/password/change/proof', { password: originalPassword, operationId },
        holder.accessToken).expect(200)
    ).body as { proof: string };
    await pool.query(
      `UPDATE public.identity_password_changes SET expires_at = clock_timestamp() + interval '2 seconds'
       WHERE user_id = $1 AND operation_id = $2`,
      [holder.sub, operationId],
    );
    const evidence = writerFixture.evidence;
    const authorize = evidence.authorizeIdentityMutation.bind(evidence);
    const delayMutation = jest.spyOn(evidence, 'authorizeIdentityMutation').mockImplementation(async (...args) => {
      const authorization = await authorize(...args);
      const [client] = args;
      const [command] = args[4] as [unknown[]];
      if (command[0] === 'commit_password_change') {
        await client.query(
          `SELECT pg_sleep(GREATEST(0, extract(epoch FROM expires_at - clock_timestamp()) + 0.01))
           FROM public.identity_password_changes WHERE user_id = $1 AND operation_id = $2`,
          [holder.sub, operationId],
        );
      }
      return authorization;
    });
    try {
      await post('/v1/auth/password/change', { proof, operationId, newPassword }, holder.accessToken).expect(400);
      expect(delayMutation).toHaveBeenCalledTimes(1);
    } finally {
      delayMutation.mockRestore();
    }
    await get(`/v1/auth/password/change/${operationId}`, holder.accessToken).expect(200, { status: 'unknown' });
    await post('/v1/auth/login', { email: holder.email, password: originalPassword }).expect(200);
  });

  it('keeps the original family ceiling, rejects idle and legacy sessions, and logs out rotated families', async () => {
    const a = await register(true);
    const interval = claims(a.accessToken);
    expect(interval.exp - interval.iat).toBe(900);
    const current = async () =>
      (
        await pool.query<{ family_expires_at: Date }>(
          'SELECT family_expires_at FROM refresh_sessions WHERE family_id = $1 AND revoked_at IS NULL',
          [a.sid],
        )
      ).rows[0]?.family_expires_at;
    const ceiling = await current();
    const rotated = (
      await post('/v1/auth/refresh', { refreshToken: a.refreshToken }).expect(
        200,
      )
    ).body as AuthResponse;
    expect(await current()).toEqual(ceiling);
    expect(claims(rotated.accessToken).sid).toBe(a.sid);
    await post('/v1/auth/logout', { refreshToken: a.refreshToken }).expect(204);
    await get('/accounts', rotated.accessToken).expect(401);
    await post('/v1/auth/refresh', {
      refreshToken: rotated.refreshToken,
    }).expect(401);

    const issue = async () =>
      (
        await post('/v1/auth/login', {
          email: a.email,
          password: originalPassword,
        }).expect(200)
      ).body as AuthResponse;
    const idle = await issue();
    await pool.query(
      "UPDATE refresh_sessions SET expires_at = clock_timestamp() - interval '1 second' WHERE family_id = $1",
      [claims(idle.accessToken).sid],
    );
    await get('/accounts', idle.accessToken).expect(401);
    await post('/v1/auth/refresh', { refreshToken: idle.refreshToken }).expect(
      401,
    );
    const absolute = await issue();
    await pool.query(
      "UPDATE refresh_sessions SET family_expires_at = clock_timestamp() - interval '1 second' WHERE family_id = $1",
      [claims(absolute.accessToken).sid],
    );
    await get('/accounts', absolute.accessToken).expect(401);
    await post('/v1/auth/refresh', {
      refreshToken: absolute.refreshToken,
    }).expect(401);
    const legacy = await issue();
    await pool.query(
      'UPDATE refresh_sessions SET family_expires_at = NULL WHERE family_id = $1',
      [claims(legacy.accessToken).sid],
    );
    await post('/v1/auth/refresh', {
      refreshToken: legacy.refreshToken,
    }).expect(401);
    const [header, payload] = legacy.accessToken.split('.');
    const oldClaims = JSON.parse(
      Buffer.from(payload, 'base64url').toString(),
    ) as { sid?: string };
    delete oldClaims.sid;
    const unsigned = `${header}.${Buffer.from(JSON.stringify(oldClaims)).toString('base64url')}`;
    const signature = createHmac('sha256', secret)
      .update(unsigned)
      .digest('base64url');
    await get('/accounts', `${unsigned}.${signature}`).expect(401);
  });

  it('recovers logout after J/K confirmation failure without leaving an active session', async () => {
    const a = await register(true);
    const confirm = jest
      .spyOn(writerFixture.evidence, 'confirm')
      .mockRejectedValueOnce(new ServiceUnavailableException());
    await post('/v1/auth/logout', { refreshToken: a.refreshToken }).expect(503);
    confirm.mockRestore();
    await post('/v1/auth/logout', { refreshToken: a.refreshToken }).expect(204);
    const receipt = await pool.query<{ operation_ref: string }>(
      `SELECT operation_ref FROM identity_recovery_receipts
       WHERE user_id = $1 AND operation_ref LIKE 'auth.logout_family:%'`,
      [a.sub],
    );
    expect(receipt.rowCount).toBe(1);
    const records = (await writerFixture.readRecords()).filter(
      (entry) => entry.operationRef === receipt.rows[0].operation_ref,
    );
    expect(records.map((entry) => entry.eventType)).toEqual([
      'INTENT_RESERVED',
      'EFFECT_COMMITTED',
    ]);
    const sessions = await pool.query(
      'SELECT 1 FROM refresh_sessions WHERE family_id = $1 AND revoked_at IS NULL',
      [a.sid],
    );
    expect(sessions.rowCount).toBe(0);
  });

  it('revalidates after waiting for the holder and leaves no financial effects', async () => {
    const a = await register(true);
    const b = await register(true);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT id FROM users WHERE id = $1 FOR UPDATE', [
        a.sub,
      ]);
      const operation = account(a.accessToken).then(({ status }) => status);
      await waitForHolderLocks();
      await account(b.accessToken).expect(201);
      await client.query(
        'UPDATE refresh_sessions SET revoked_at = clock_timestamp() WHERE family_id = $1',
        [a.sid],
      );
      await client.query('COMMIT');
      expect(await operation).toBe(401);
      expect(await accounts(a.sub)).toEqual([]);
      expect(await accounts(b.sub)).toHaveLength(1);
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
  });

  it.each(writerFactories)(
    '%s leaves no financial changes when logout wins the holder lock',
    async (_writerName, makeWriter) => {
      const a = await register(true);
      const writer = await makeWriter(a.accessToken);
      const before = await financialSnapshot(a.sub);
      const blocker = await pool.connect();
      let logout: Promise<number> | undefined;
      let operation: Promise<number> | undefined;
      try {
        await blocker.query('BEGIN');
        await blocker.query('SELECT id FROM users WHERE id = $1 FOR UPDATE', [
          a.sub,
        ]);
        logout = post('/v1/auth/logout', {
          refreshToken: a.refreshToken,
        }).then(({ status }) => status);
        await waitForHolderLocks();
        operation = writer.run();
        await waitForHolderLocks(2);
        await blocker.query('COMMIT');
        const [logoutStatus, operationStatus] = await Promise.all([
          logout,
          operation,
        ]);
        expect(logoutStatus).toBe(204);
        expect(operationStatus).toBe(401);
        expect(await financialSnapshot(a.sub)).toEqual(before);
        await get('/accounts', a.accessToken).expect(401);
      } finally {
        await blocker.query('ROLLBACK').catch(() => undefined);
        blocker.release();
        await Promise.allSettled(
          [logout, operation].filter(
            (pending): pending is Promise<number> => pending !== undefined,
          ),
        );
      }
    },
  );

  it.each(writerFactories)(
    '%s commits before logout when it wins the holder lock',
    async (_writerName, makeWriter) => {
      const a = await register(true);
      const writer = await makeWriter(a.accessToken);
      const before = await financialSnapshot(a.sub);
      const blocker = await pool.connect();
      let operation: Promise<number> | undefined;
      let logout: Promise<number> | undefined;
      let observedWriterStatus: number | undefined;
      let operationError: unknown;
      try {
        await installFinancialBarrier(writer.barrierTable);
        await blocker.query('BEGIN');
        await blocker.query('SELECT pg_advisory_xact_lock(10101)');
        operation = writer.run().then(
          (status) => {
            observedWriterStatus = status;
            return status;
          },
          (error: unknown) => {
            operationError = error;
            throw error;
          },
        );
        try {
          await waitForFinancialInsert(writer.barrierTable);
        } catch (error) {
          throw new Error(
            `${String(error)}; writerStatus=${observedWriterStatus}; writerError=${String(operationError)}`,
          );
        }
        logout = post('/v1/auth/logout', {
          refreshToken: a.refreshToken,
        }).then(({ status }) => status);
        await waitForHolderLocks();
        await blocker.query('COMMIT');
        const [operationStatus, logoutStatus] = await Promise.all([
          operation,
          logout,
        ]);
        expect(operationStatus).toBe(201);
        expect(logoutStatus).toBe(204);
        const after = await financialSnapshot(a.sub);
        for (const effect of writer.effects) {
          expect(after[effect]).toBe(before[effect] + 1);
        }
        await get('/accounts', a.accessToken).expect(401);
      } finally {
        await blocker.query('ROLLBACK').catch(() => undefined);
        blocker.release();
        await Promise.allSettled(
          [operation, logout].filter(
            (pending): pending is Promise<number> => pending !== undefined,
          ),
        );
        await removeFinancialBarrier(writer.barrierTable);
      }
    },
  );

  it('allows Apple on the same hybrid holder while the password email is pending', async () => {
    const a = await register(true);
    const subject = randomUUID();
    await post(
      '/v1/auth/apple/link',
      { ...appleBody(subject), password: originalPassword, consent: true },
      a.accessToken,
    ).expect(204);
    await pool.query(
      'UPDATE users SET email_verified_at = NULL WHERE id = $1',
      [a.sub],
    );
    await get('/accounts', a.accessToken).expect(403);
    const apple = (await post('/v1/auth/apple', appleBody(subject)).expect(200))
      .body as AuthResponse;
    expect(claims(apple.accessToken).sub).toBe(a.sub);
    await get('/accounts', apple.accessToken).expect(200, []);
    const [receipt] = (
      await pool.query<{ operation_id: string; recovery_request_ref: string }>(
        `SELECT operation_id, recovery_request_ref FROM identity_method_receipts
         WHERE user_id = $1 AND family_id = $2 AND action = 'apple_link'`,
        [a.sub, a.sid],
      )
    ).rows;
    expect(receipt?.recovery_request_ref).toBeTruthy();
    const operationRef = writerFixture.evidence.operationReference(
      'auth.apple_link',
      [a.sub, a.sid, receipt.operation_id],
    );
    const events = (await writerFixture.readRecords()).filter(
      (entry) => entry.operationRef === operationRef,
    );
    expect(events.map((entry) => entry.eventType)).toEqual([
      'INTENT_RESERVED',
      'EFFECT_COMMITTED',
    ]);
  });

  it('reconciles a discarded Apple-link response, and an earlier unlink cannot replay its effect', async () => {
    const a = await register(true);
    const b = await register(true);
    const secondFamily = (
      await post('/v1/auth/login', {
        email: a.email,
        password: originalPassword,
      }).expect(200)
    ).body as AuthResponse;
    const linkId = randomUUID();
    const unlinkId = randomUUID();
    const receiptPath = (id: string) => `/v1/auth/method-operations/${id}`;
    const subject = randomUUID();
    const link = {
      ...appleBody(subject),
      password: originalPassword,
      consent: true,
    };
    const unlink = { password: originalPassword };
    const linkPath = '/v1/auth/apple/link';
    const unlinkPath = '/v1/auth/apple/unlink';

    await get(receiptPath(linkId), a.accessToken).expect(200, {
      status: 'unknown',
    });
    await post(linkPath, link, a.accessToken)
      .set('Idempotency-Key', 'invalid')
      .expect(400);
    const blocker = await pool.connect();
    try {
      await blocker.query('BEGIN');
      await blocker.query('SELECT id FROM users WHERE id = $1 FOR UPDATE', [
        a.sub,
      ]);
      const commit = post(linkPath, link, a.accessToken)
        .set('Idempotency-Key', linkId)
        .set('X-Lenver-Test-Discard-Response', '1')
        .then(
          ({ status }) => status,
          (error: unknown) => error,
        );
      try {
        await waitForHolderLocks();
        await get(receiptPath(linkId), b.accessToken).expect(200, {
          status: 'unknown',
        });
        await blocker.query('COMMIT');
      } finally {
        await blocker.query('ROLLBACK');
        expect(await commit).toMatchObject({ code: 'ECONNRESET' });
      }
    } finally {
      blocker.release();
    }

    const exchangeCount = exchange.mock.calls.length;
    await get(receiptPath(linkId), a.accessToken)
      .expect('Cache-Control', 'no-store')
      .expect(200, { status: 'committed', action: 'apple_link' });
    for (const token of [b.accessToken, secondFamily.accessToken]) {
      await get(receiptPath(linkId), token).expect(200, { status: 'unknown' });
    }
    await get(receiptPath('invalid'), a.accessToken).expect(400);
    await post(linkPath, link, a.accessToken)
      .set('Idempotency-Key', linkId)
      .expect(204);
    expect(exchange).toHaveBeenCalledTimes(exchangeCount);
    await post(unlinkPath, unlink, a.accessToken)
      .set('Idempotency-Key', linkId)
      .expect(409);
    const apple = (await post('/v1/auth/apple', appleBody(subject)).expect(200))
      .body as AuthResponse;
    await post(unlinkPath, unlink, apple.accessToken)
      .set('Idempotency-Key', unlinkId)
      .expect(403);

    await Promise.all(
      [1, 2].map(() =>
        post(unlinkPath, unlink, a.accessToken)
          .set('Idempotency-Key', unlinkId)
          .expect(204),
      ),
    );
    await get(receiptPath(unlinkId), a.accessToken).expect(200, {
      status: 'committed',
      action: 'apple_unlink',
    });
    await get(receiptPath(linkId), apple.accessToken).expect(401);
    await get('/accounts', a.accessToken).expect(200);
    await new Promise((resolve) => setTimeout(resolve, 1_100));
    await post(
      linkPath,
      { ...link, ...appleBody(subject), authorizationCode: randomUUID() },
      a.accessToken,
    ).expect(204);
    await post(unlinkPath, unlink, a.accessToken)
      .set('Idempotency-Key', unlinkId)
      .expect(204);
    expect(
      (await get('/v1/auth/session', a.accessToken).expect(200)).body,
    ).toMatchObject({ hasApple: true });

    const count = await pool.query(
      'SELECT count(*)::int AS total FROM identity_method_receipts WHERE user_id = $1',
      [a.sub],
    );
    expect(count.rows).toEqual([{ total: 3 }]);
    await post('/v1/auth/logout', { refreshToken: a.refreshToken }).expect(204);
    await get(receiptPath(linkId), a.accessToken).expect(401);
  });

  it('blocks identity access, creation, and linking while deletion preparation is inconclusive', async () => {
    const deleted = await register(true);
    const unrelated = await register(true);
    const subject = randomUUID();
    const requestId = randomUUID();
    const requestHash = JSON.stringify(['delete_account', requestId]);
    const operationRef = writerFixture.evidence.operationReference(
      'deletions.accept',
      [deleted.sub, requestId],
    );
    const client = await pool.connect();
    let identities: string[] = [];
    try {
      await client.query('BEGIN');
      identities = await writerFixture.evidence.lockDeletionIdentityReferences(
        client,
        [
          { method: 'password', value: deleted.email },
          { method: 'apple', value: subject },
        ],
      );
      await client.query('ROLLBACK');
    } finally {
      client.release();
    }
    await writerFixture.evidence.recordDeletionEvent({
      eventType: 'DELETION_REQUEST_PREPARED',
      operationRef,
      holderId: deleted.sub,
      requestHash,
      effect: identities,
    });
    await get('/v1/auth/session', deleted.accessToken).expect(403);
    await writerFixture.evidence.recordDeletionEvent({
      eventType: 'DELETION_IDENTITY_PREPARED',
      operationRef,
      holderId: deleted.sub,
      requestHash,
      identityRef: identities[0],
    });
    await get('/v1/auth/session', unrelated.accessToken).expect(403);
    await post('/v1/auth/login', {
      email: deleted.email,
      password: originalPassword,
    }).expect(403);
    await post('/v1/auth/register', {
      email: deleted.email,
      password: originalPassword,
    }).expect(403);
    await post('/v1/auth/apple', appleBody(subject)).expect(403);
    await post(
      '/v1/auth/apple/link',
      { ...appleBody(subject), password: originalPassword, consent: true },
      unrelated.accessToken,
    ).expect(403);
    const linked = await pool.query(
      'SELECT 1 FROM auth_identities WHERE provider = \'apple\' AND provider_subject = $1',
      [subject],
    );
    expect(linked.rowCount).toBe(0);
    await writerFixture.evidence.recordDeletionEvent({
      eventType: 'DELETION_REJECTED_NO_COMMIT',
      operationRef,
      holderId: deleted.sub,
      requestHash,
    });
    await get('/v1/auth/session', unrelated.accessToken).expect(200);
  });

  it('records only a valid password link and reconciles password unlink without repeating Apple proof', async () => {
    const subject = randomUUID();
    const apple = (await post('/v1/auth/apple', appleBody(subject)).expect(200))
      .body as AuthResponse;
    const email = `${randomUUID()}@example.test`;
    const linkId = randomUUID();
    const unlinkId = randomUUID();
    const link = '/v1/auth/password/link/confirm';
    const unlink = '/v1/auth/password/unlink';
    const receiptPath = (id: string) => `/v1/auth/method-operations/${id}`;

    await post(
      '/v1/auth/password/link',
      { ...appleBody(subject), email, consent: true },
      apple.accessToken,
    ).expect(202);
    const emailCode = code(email, 'add_password');
    const invalidCode = emailCode === '000000' ? '000001' : '000000';
    await post(
      link,
      { email, code: invalidCode, newPassword },
      apple.accessToken,
    )
      .set('Idempotency-Key', linkId)
      .expect(400);
    await get(receiptPath(linkId), apple.accessToken).expect(200, {
      status: 'unknown',
    });
    await Promise.all(
      [1, 2].map(() =>
        post(link, { email, code: emailCode, newPassword }, apple.accessToken)
          .set('Idempotency-Key', linkId)
          .expect(204),
      ),
    );
    await get(receiptPath(linkId), apple.accessToken).expect(200, {
      status: 'committed',
      action: 'password_link',
    });
    const password = (
      await post('/v1/auth/login', { email, password: newPassword }).expect(200)
    ).body as AuthResponse;
    await post(unlink, appleBody(subject), apple.accessToken)
      .set('Idempotency-Key', unlinkId)
      .expect(204);
    const exchangeCount = exchange.mock.calls.length;
    await get(receiptPath(unlinkId), apple.accessToken).expect(200, {
      status: 'committed',
      action: 'password_unlink',
    });
    await post(unlink, appleBody(subject), apple.accessToken)
      .set('Idempotency-Key', unlinkId)
      .expect(204);
    expect(exchange).toHaveBeenCalledTimes(exchangeCount);
    await get('/accounts', password.accessToken).expect(401);
    await get('/accounts', apple.accessToken).expect(200);
  });

  it('keeps Apple continuity and prevents concurrent removals from leaving no method', async () => {
    const a = await register(true);
    const subject = randomUUID();
    await post(
      '/v1/auth/apple/link',
      { ...appleBody(subject), password: originalPassword, consent: true },
      a.accessToken,
    ).expect(204);
    const apple = (await post('/v1/auth/apple', appleBody(subject)).expect(200))
      .body as AuthResponse;
    expect(claims(apple.accessToken).sub).toBe(a.sub);
    const removals = await Promise.all([
      post(
        '/v1/auth/apple/unlink',
        { password: originalPassword },
        a.accessToken,
      ),
      post('/v1/auth/password/unlink', appleBody(subject), apple.accessToken),
    ]);
    expect(removals.filter(({ status }) => status === 204)).toHaveLength(1);
    const available = await Promise.all([
      get('/accounts', a.accessToken),
      get('/accounts', apple.accessToken),
    ]);
    expect(available.map(({ status }) => status).sort()).toEqual([200, 401]);
  });

  it('links a password from Apple only after email proof by the same family', async () => {
    const subject = randomUUID();
    const apple = (await post('/v1/auth/apple', appleBody(subject)).expect(200))
      .body as AuthResponse;
    const other = (await post('/v1/auth/apple', {
      ...appleBody(subject),
      authorizationCode: randomUUID(),
    }).expect(200))
      .body as AuthResponse;
    const email = `${randomUUID()}@example.test`;
    await post(
      '/v1/auth/password/link',
      { ...appleBody(subject), email, consent: true },
      apple.accessToken,
    ).expect(202);
    const payload = { email, code: code(email, 'add_password'), newPassword };
    await post(
      '/v1/auth/password/link/confirm',
      payload,
      other.accessToken,
    ).expect(400);
    await post(
      '/v1/auth/password/link/confirm',
      payload,
      apple.accessToken,
    ).expect(204);
    const login = (
      await post('/v1/auth/login', { email, password: newPassword }).expect(200)
    ).body as AuthResponse;
    expect(claims(login.accessToken).sub).toBe(claims(apple.accessToken).sub);
    await get('/accounts', login.accessToken).expect(200, []);
  });

  it('preserves Apple-only holders when the provider revokes their last method', async () => {
    const apple = (
      await post('/v1/auth/apple', appleBody(randomUUID())).expect(200)
    ).body as AuthResponse;
    const userId = claims(apple.accessToken).sub;
    await pool.query(
      "UPDATE auth_identities SET last_provider_validation_at = now() - interval '25 hours' WHERE user_id = $1",
      [userId],
    );
    validate.mockRejectedValueOnce(
      new AppleAuthError('APPLE_REFRESH_TOKEN_REJECTED', 'synthetic'),
    );
    await post('/v1/auth/refresh', { refreshToken: apple.refreshToken }).expect(
      401,
    );
    await get('/accounts', apple.accessToken).expect(401);
    const user = await pool.query('SELECT id FROM users WHERE id = $1', [
      userId,
    ]);
    expect(user.rowCount).toBe(1);
    const session = await pool.query<{ revoked_at: Date | null }>(
      'SELECT revoked_at FROM refresh_sessions WHERE token_hash = $1',
      [createHash('sha256').update(apple.refreshToken).digest('hex')],
    );
    expect(session.rows[0].revoked_at).toBeInstanceOf(Date);
  });

  it('returns the complete accepted status contract', async () => {
    const user = await register(true);
    const deletion = await deletionProof(
      user.accessToken,
      randomUUID().toUpperCase(),
    );
    const accepted = await post(
      '/v1/deletions',
      {
        requestId: deletion.requestId,
        proofId: deletion.proofId,
        confirmed: true,
      },
      user.accessToken,
    )
      .set('Idempotency-Key', deletion.requestId)
      .set('X-Lenver-Deletion-Proof', deletion.lookupProof)
      .expect(202);
    expect(accepted.body).toMatchObject({
      requestId: deletion.requestId.toLowerCase(),
      status: 'accepted',
      dataStatus: 'pending',
      providerStatus: 'not_applicable',
      completedAt: null,
      errorCode: null,
    });
    expect(accepted.body.acceptedAt).toEqual(expect.any(String));
    expect(accepted.body.updatedAt).toEqual(expect.any(String));
    expect(Object.keys(accepted.body).sort()).toEqual([
      'acceptedAt',
      'completedAt',
      'dataStatus',
      'errorCode',
      'providerStatus',
      'requestId',
      'status',
      'updatedAt',
    ]);
  });

  it('does not grant the identity runtime direct access to deletion requests', async () => {
    const result = await pool.query<{ allowed: boolean }>(
      "SELECT has_table_privilege('lenver_identity', 'public.account_deletion_requests', 'SELECT') AS allowed",
    );
    expect(result.rows[0].allowed).toBe(false);
  });

  it('keeps a recovered deletion pending while worker admission is closed', async () => {
    const user = await register(true);
    const legacyAccount = (await account(user.accessToken).expect(201))
      .body as { id: string };
    const legacyKey = randomUUID();
    const legacyTerms = {
      accountId: legacyAccount.id,
      type: 'expense',
      amountMinor: '125',
      currency: 'BRL',
      description: 'Synthetic deletion fixture',
      occurredAt: '2026-11-20T12:00:00Z',
      clientMutationId: randomUUID(),
    };
    await post('/transactions/reserve', legacyTerms, user.accessToken)
      .set('Idempotency-Key', legacyKey)
      .expect(200);
    await post('/transactions', legacyTerms, user.accessToken)
      .set('Idempotency-Key', legacyKey)
      .expect(201);
    const mvpAccountId = await createMvpAccount(user.accessToken);
    await createMvpMovement(
      user.accessToken,
      mvpAccountId,
      '1',
      250,
      '2026-11-15T12:00:00Z',
    );
    expect(
      (
        await pool.query<{ count: number }>(
          'SELECT count(*)::int AS count FROM mvp_base_versions WHERE user_id = $1',
          [user.sub],
        )
      ).rows[0].count,
    ).toBe(1);
    const guardedCleanup = await pool.connect();
    try {
      await guardedCleanup.query('SET ROLE lenver_protected_effect');
      await expect(
        guardedCleanup.query(
          'DELETE FROM mvp_base_versions WHERE user_id = $1',
          [user.sub],
        ),
      ).rejects.toMatchObject({
        code: '42501',
        message: 'Financial history can only be removed by an active account deletion',
      });
    } finally {
      await guardedCleanup.query('RESET ROLE');
      guardedCleanup.release();
    }
    const identityId = randomUUID();
    await pool.query(
      `INSERT INTO auth_identities
        (id, user_id, provider, provider_subject, provider_email, provider_refresh_token_ciphertext)
       VALUES ($1, $2, 'apple', $3, 'synthetic@example.test', 'synthetic-ciphertext')`,
      [identityId, user.sub, `synthetic-${identityId}`],
    );
    const beforeDeletion = await financialSnapshot(user.sub);
    const beforeIntents = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM mvp_write_intents WHERE holder = $1',
      [user.sub],
    );
    const deletion = await deletionProof(user.accessToken);
    const submission = post(
      '/v1/deletions',
      {
        requestId: deletion.requestId,
        proofId: deletion.proofId,
        confirmed: true,
      },
      user.accessToken,
    )
      .set('Idempotency-Key', deletion.requestId)
      .set('X-Lenver-Deletion-Proof', deletion.lookupProof)
      .set('X-Lenver-Test-Discard-Response', '1');
    await expect(submission).rejects.toBeDefined();

    const statusURL = `/v1/deletions/${deletion.requestId}`;
    const statusRequest = () =>
      request(app.getHttpServer())
        .get(statusURL)
        .set('X-Lenver-Deletion-Proof', deletion.lookupProof);
    expect(
      await app.get(RecoveryAdmissionService).isWriterCovered('deletions.worker'),
    ).toBe(false);
    const status = (await statusRequest().expect(200)).body as Record<
      string,
      unknown
    >;
    expect(status).toMatchObject({
      requestId: deletion.requestId,
      status: 'accepted',
      dataStatus: 'pending',
      providerStatus: 'pending',
      completedAt: null,
      errorCode: null,
    });
    expect(Object.keys(status).sort()).toEqual([
      'acceptedAt',
      'completedAt',
      'dataStatus',
      'errorCode',
      'providerStatus',
      'requestId',
      'status',
      'updatedAt',
    ]);
    await statusRequest().expect(200);
    await get('/accounts', user.accessToken).expect(401);
    const other = await register(true);
    const otherDeletion = await deletionProof(other.accessToken);
    await request(app.getHttpServer())
      .get(statusURL)
      .set('X-Lenver-Deletion-Proof', otherDeletion.lookupProof)
      .expect(403);
    await get('/accounts', other.accessToken).expect(200);
    await request(app.getHttpServer())
      .get(`/v1/deletions/${randomUUID()}`)
      .set('X-Lenver-Deletion-Proof', deletion.lookupProof)
      .expect(403);
    const counts = await pool.query<{
      users: number;
      accounts: number;
      identities: number;
      sessions: number;
      tombstones: number;
      requests: number;
    }>(
      `SELECT
        (SELECT count(*)::int FROM users WHERE id = $1) AS users,
        (SELECT count(*)::int FROM accounts WHERE user_id = $1) AS accounts,
        (SELECT count(*)::int FROM auth_identities WHERE user_id = $1) AS identities,
        (SELECT count(*)::int FROM refresh_sessions WHERE user_id = $1) AS sessions,
        (SELECT count(*)::int FROM account_deletion_tombstones WHERE holder_id = $1) AS tombstones,
        (SELECT count(*)::int FROM account_deletion_requests WHERE request_id = $2) AS requests`,
      [user.sub, deletion.requestId],
    );
    expect(counts.rows[0]).toEqual({
      users: 1,
      accounts: beforeDeletion.accounts,
      identities: 1,
      sessions: 1,
      tombstones: 1,
      requests: 1,
    });
    expect(await financialSnapshot(user.sub)).toEqual(beforeDeletion);
    const intents = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM mvp_write_intents WHERE holder = $1',
      [user.sub],
    );
    expect(intents.rows[0].count).toBe(beforeIntents.rows[0].count);
    await expect(
      pool.query(
        `INSERT INTO accounts (id, user_id, name, currency)
         VALUES ($1, $2, 'Rejected synthetic account', 'BRL')`,
        [randomUUID(), user.sub],
      ),
    ).rejects.toMatchObject({
      code: '23514',
      constraint: 'account_deletion_fence',
    });
  });

  it('serializes deletion and writes in both lock orders', async () => {
    async function waitForBlockedQuery(pattern: string) {
      const deadline = Date.now() + 5_000;
      while (Date.now() < deadline) {
        const result = await pool.query<{ blocked: boolean }>(
          `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
           WHERE wait_event_type = 'Lock' AND query ILIKE $1) AS blocked`,
          [`%${pattern}%`],
        );
        if (result.rows[0].blocked) return;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      throw new Error(`Timed out waiting for a blocked ${pattern} query`);
    }

    const writerFirst = await register(true);
    const writerDeletion = await deletionProof(writerFirst.accessToken);
    const writer = await pool.connect();
    let transactionOpen = false;
    let acceptance: Promise<{ status: number }> | undefined;
    try {
      await writer.query('BEGIN');
      transactionOpen = true;
      await writer.query(
        `INSERT INTO accounts (id, user_id, name, currency)
         VALUES ($1, $2, 'Synthetic concurrent account', 'BRL')`,
        [randomUUID(), writerFirst.sub],
      );
      acceptance = post(
        '/v1/deletions',
        {
          requestId: writerDeletion.requestId,
          proofId: writerDeletion.proofId,
          confirmed: true,
        },
        writerFirst.accessToken,
      )
        .set('Idempotency-Key', writerDeletion.requestId)
        .set('X-Lenver-Deletion-Proof', writerDeletion.lookupProof)
        .then(({ status }) => ({ status }));
      await waitForBlockedQuery('lenver_lock_holder');
      await writer.query('COMMIT');
      transactionOpen = false;
    } finally {
      if (transactionOpen) await writer.query('ROLLBACK').catch(() => undefined);
      writer.release();
      if (acceptance) await Promise.allSettled([acceptance]);
    }
    if (!acceptance) throw new Error('Deletion acceptance was not started');
    expect((await acceptance).status).toBe(202);
    const status = await request(app.getHttpServer())
      .get(`/v1/deletions/${writerDeletion.requestId}`)
      .set('X-Lenver-Deletion-Proof', writerDeletion.lookupProof)
      .expect(200);
    expect(status.body).toMatchObject({
      requestId: writerDeletion.requestId,
      status: 'accepted',
      dataStatus: 'pending',
    });
    expect(
      (
        await pool.query('SELECT 1 FROM accounts WHERE user_id = $1', [
          writerFirst.sub,
        ])
      ).rowCount,
    ).toBe(1);

    const deletionFirst = await register(true);
    const deletion = await deletionProof(deletionFirst.accessToken);
    const fence = await pool.connect();
    await fence.query('BEGIN');
    await fence.query(
      `SELECT public.accept_account_deletion($1, $2, 'password', $3, $4, $5, $6)`,
      [
        deletionFirst.sub,
        deletionFirst.sid,
        deletion.requestId,
        deletion.proofId,
        deletion.proofHash,
        deletion.lookupHash,
      ],
    );
    const conflictingWrite = pool.query(
      `INSERT INTO accounts (id, user_id, name, currency)
       VALUES ($1, $2, 'Rejected synthetic account', 'BRL')`,
      [randomUUID(), deletionFirst.sub],
    );
    await waitForBlockedQuery('INSERT INTO accounts');
    await fence.query('COMMIT');
    fence.release();
    await expect(conflictingWrite).rejects.toMatchObject({
      code: expect.stringMatching(/^(23514|23503)$/),
    });
    expect(
      (
        await pool.query('SELECT 1 FROM accounts WHERE user_id = $1', [
          deletionFirst.sub,
        ])
      ).rowCount,
    ).toBe(0);
  });
});
