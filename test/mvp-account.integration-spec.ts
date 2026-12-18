import { INestApplication, ValidationPipe } from '@nestjs/common';
import { NestExpressApplication } from '@nestjs/platform-express';
import { createHistoricalTestingModule } from './historical-epoch.fixture';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Pool } from 'pg';
import request from 'supertest';
import type { Request, Response } from 'express';
import { tap } from 'rxjs';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import { AuthService } from '../src/modules/auth/auth.service';
import { RecoveryWriterEvidenceService } from '../src/modules/recovery/recovery-writer-evidence';
import { createRecoveryWriterFixture } from './recovery-writer.fixture';

const databaseUrl = process.env.TEST_DATABASE_URL;
const describeWithDatabase = databaseUrl ? describe : describe.skip;
const coverageStart = '2026-01-01T12:00:00.000001Z';
const opening = { coverageStart, referenceZone: 'America/Sao_Paulo' };
const fixturePassword = 'disposable fake password';

describeWithDatabase('I1-A account (HTTP and PostgreSQL)', () => {
  let pool: Pool;
  let app: INestApplication<App>;
  const financialWriterKey = randomBytes(32);
  let recoveryFixture: ReturnType<typeof createRecoveryWriterFixture>;
  let legacyAuth: string;
  let legacyId: string;
  let legacyMove: Record<string, unknown> & {
    description?: string;
    occurredAt: string;
    clientMutationId: string;
  };
  let legacyReceipt: unknown;
  let legacyRows: unknown;
  const legacyKey = randomUUID();
  const legacyCoffeeKey = randomUUID();
  let legacyCoffee: Record<string, unknown>;
  let legacyCoffeeReceipt: unknown;
  let fixtureIP = 0;

  beforeAll(async () => {
    process.env.DATABASE_URL = databaseUrl;
    process.env.IDENTITY_DATABASE_URL = databaseUrl;
    process.env.PROOF_ISSUER_DATABASE_URL = databaseUrl;
    process.env.JWT_ACCESS_SECRET = 'disposable-i1a-test-secret-long-enough';
    process.env.JWT_ISSUER = 'fintech-integration';
    process.env.JWT_AUDIENCE = 'fintech-integration';
    delete process.env.LENVER_LEGACY_ADOPTION_ENABLED;
    pool = new Pool({ connectionString: databaseUrl });
    const {
      rows: [db],
    } = await pool.query<{ current_database: string; encoding: string }>(
      "SELECT current_database(), current_setting('server_encoding') AS encoding",
    );
    if (!db.current_database.endsWith('_test') || db.encoding !== 'UTF8') {
      throw new Error(
        'Integration tests require a disposable UTF-8 database ending in _test',
      );
    }
    await pool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public');
    const bootstrap = readFileSync('db.sql', 'utf8');
    const mvpStart = bootstrap.indexOf('CREATE TABLE mvp_accounts');
    expect(mvpStart).toBeGreaterThan(0);
    await pool.query(bootstrap.slice(0, mvpStart));
    await pool.query(
      readFileSync(
        'migrations/20261126_compatibility_schema_version.sql',
        'utf8',
      ),
    );
    await pool.query(
      readFileSync('migrations/20261127_identity_session.sql', 'utf8'),
    );

    recoveryFixture = createRecoveryWriterFixture(
      undefined,
      financialWriterKey,
    );
    const module = await createHistoricalTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(RecoveryWriterEvidenceService)
      .useValue(recoveryFixture.evidence)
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
      }),
    );
    app.useGlobalInterceptors({
      intercept(context, next) {
        const exchange = context.switchToHttp();
        return next.handle().pipe(
          tap(() => {
            if (
              exchange.getRequest<Request>().get('X-S06-Response-Loss') === '1'
            ) {
              exchange.getResponse<Response>().destroy();
            }
          }),
        );
      },
    });
    await app.listen(0, '127.0.0.1');

    const legacy = await seedLegacyAccount('Fictícia anterior');
    legacyId = legacy.id;
    legacyMove = {
      accountId: legacyId,
      type: 'expense',
      amountMinor: 5500,
      currency: 'BRL',
      occurredAt: coverageStart,
      clientMutationId: randomUUID(),
    };
    legacyReceipt = await seedLegacyTransaction(legacyKey, legacyMove);
    legacyCoffee = {
      ...legacyMove,
      amountMinor: 1800,
      occurredAt: '2026-11-18T12:00:00Z',
      clientMutationId: randomUUID(),
    };
    legacyCoffeeReceipt = await seedLegacyTransaction(
      legacyCoffeeKey,
      legacyCoffee,
    );
    legacyRows = await readLegacyRows();
    expect(legacyRows).toHaveLength(2);
    await pool.query(
      readFileSync('migrations/20261123_add_mvp_account_base.sql', 'utf8'),
    );
    await pool.query(
      readFileSync(
        'migrations/20261123_enable_mvp_transaction_registration.sql',
        'utf8',
      ),
    );
    await pool.query(
      readFileSync('migrations/20261123_record_mvp_balance_checks.sql', 'utf8'),
    );
    await pool.query(
      readFileSync('migrations/20261123_recover_mvp_expenses.sql', 'utf8'),
    );
    await seedAndUpgradeI3();
    legacyAuth = await loginLegacy(legacy.email);
  });

  async function seedLegacyTransaction(
    key: string,
    terms: Record<string, unknown>,
  ) {
    const id = randomUUID();
    const {
      rows: [write],
    } = await pool.query<{
      userId: string;
      createdAt: string;
      occurredAt: string;
    }>(
      `INSERT INTO transactions (id, user_id, account_id, type, amount_minor, currency, occurred_at)
       SELECT $1, user_id, id, 'expense', $3, 'BRL', $4 FROM accounts WHERE id = $2
       RETURNING user_id AS "userId",
         to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "createdAt",
         to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "occurredAt"`,
      [id, terms.accountId, terms.amountMinor, terms.occurredAt],
    );
    const requestHash = createHash('sha256')
      .update(
        JSON.stringify({
          accountId: terms.accountId,
          categoryId: null,
          type: terms.type,
          amountMinor: terms.amountMinor,
          currency: terms.currency,
          description: null,
          occurredAt: terms.occurredAt,
          clientMutationId: terms.clientMutationId,
        }),
      )
      .digest('hex');
    const receipt = {
      id,
      accountId: terms.accountId,
      categoryId: null,
      type: terms.type,
      amountMinor: terms.amountMinor,
      currency: terms.currency,
      description: null,
      occurredAt: write.occurredAt,
      createdAt: write.createdAt,
    };
    await pool.query(
      'INSERT INTO idempotency_keys (id, user_id, idempotency_key, request_hash, response) VALUES ($1,$2,$3,$4,$5)',
      [randomUUID(), write.userId, key, requestHash, JSON.stringify(receipt)],
    );
    return { ...receipt, amountMinor: String(receipt.amountMinor) };
  }

  async function seedAndUpgradeI3() {
    const account = await seedLegacyAccount('Conta pessoal');
    const { user_id: principalId } = account;
    const cut = '2026-11-18T12:00:00.000001Z';
    const checkId = randomUUID();
    const checkKey = randomUUID();

    // Seed a recovered expense against the I3 schema before creating the I4 view.
    const id = randomUUID();
    const key = randomUUID();
    const connection = await pool.connect();
    try {
      await connection.query('BEGIN');
      // Write through the pre-I5 schema, then verify the live API after upgrading.
      await connection.query(
        'INSERT INTO mvp_accounts (user_id,account_id,base_minor,coverage_start,reference_zone) VALUES ($1,$2,90000,$3,$4)',
        [principalId, account.id, opening.coverageStart, opening.referenceZone],
      );
      await connection.query(
        `INSERT INTO mvp_balance_checks (id,user_id,account_id,observed_minor,reference_at,mvp_revision,mvp_write_key)
         VALUES ($1,$2,$3,87500,$4,2,$5)`,
        [checkId, principalId, account.id, cut, checkKey],
      );
      await connection.query(
        'INSERT INTO idempotency_keys (id,user_id,idempotency_key,request_hash,response) VALUES ($1,$2,$3,$4,$5)',
        [
          randomUUID(),
          principalId,
          checkKey,
          'fixture',
          JSON.stringify({
            id: checkId,
            accountId: account.id,
            revision: '2',
          }),
        ],
      );
      await connection.query(
        `INSERT INTO transactions (id,user_id,account_id,type,amount_minor,currency,
          description,occurred_at,mvp_revision,mvp_write_key,mvp_recovery_id)
          VALUES ($1,$2,$3,'expense',2500,'BRL','Padaria anterior',$4,3,$5,$1)`,
        [id, principalId, account.id, cut, key],
      );
      await connection.query(
        `INSERT INTO mvp_expense_recoveries (id,user_id,account_id,transaction_id,check_id,action,
          declaration,evidence,mvp_revision,mvp_write_key) VALUES ($1,$2,$3,$1,$4,'create','{}','Comprovante',3,$5)`,
        [id, principalId, account.id, checkId, key],
      );
      await connection.query(
        'INSERT INTO idempotency_keys (id,user_id,idempotency_key,request_hash,response) VALUES ($1,$2,$3,$4,$5)',
        [
          randomUUID(),
          principalId,
          key,
          'fixture',
          JSON.stringify({
            id,
            accountId: account.id,
            checkId,
            transactionId: id,
            revision: '3',
            action: 'create',
          }),
        ],
      );
      await connection.query('COMMIT');
    } catch (error) {
      await connection.query('ROLLBACK');
      throw error;
    } finally {
      connection.release();
    }
    await pool.query(
      readFileSync('migrations/20261123_audit_mvp_corrections.sql', 'utf8'),
    );
    await pool.query(
      readFileSync(
        'migrations/20261123_correct_mvp_opening_balance.sql',
        'utf8',
      ),
    );
    for (const migration of [
      'migrations/20261127_identity_method_receipts.sql',
      'migrations/20261128_qualify_v1_relations.sql',
      'migrations/20261130_audit_mvp_attribution.sql',
      'migrations/20261130_resolution_history.sql',
      'migrations/20261202_er03_p04.sql',
      'migrations/20261202_er03_p05.sql',
      'migrations/20261203_v44b_durable_intents.sql',
      'migrations/20261205_v5_legacy_writer_fence.sql',
      'migrations/20261205_v6a_coordinated_deletion.sql',
      'migrations/20261206_v6b_recovery_provenance.sql',
      'migrations/20261206_v6b_identity_suppression_read.sql',
      'migrations/20261206_v6b_replay_account_creation.sql',
      'migrations/20261206_v6b_identity_method_witness.sql',
      'migrations/20261207_v6b_financial_writer_barrier.sql',
      'migrations/20261207_v6b_contextual_writer_barrier.sql',
      'migrations/20261207_v6b_local_writer_hardening.sql',
      'migrations/20261207_v6b_finance_sql_boundary.sql',
      'migrations/20261207_v6b_identity_sql_boundary.sql',
    ]) {
      await pool.query(readFileSync(migration, 'utf8'));
    }
    await pool.query(
      'INSERT INTO public.financial_writer_evidence_key(key_bytes) VALUES ($1)',
      [financialWriterKey],
    );
    const auth = await loginLegacy(account.email);
    await http()
      .get(`/mvp/account/${account.id}/base-versions`)
      .set('Authorization', auth)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject([
          {
            id: account.id,
            authorId: principalId,
            action: 'original',
            revision: '1',
            baseMinor: '90000',
            coverageStart: opening.coverageStart,
          },
        ]),
      );
    await http()
      .get(`/mvp/account/${account.id}/checks`)
      .set('Authorization', auth)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { balanceMinor: '87500', revision: '3' },
          entries: [
            {
              id: checkId,
              originalCalculatedMinor: '90000',
              originalDifferenceMinor: '2500',
              remainingDifferenceMinor: '0',
              resolutionStatus: 'resolved',
            },
          ],
        }),
      );
    await http()
      .get(`/mvp/account/${account.id}/history/${id}/versions`)
      .set('Authorization', auth)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject([
          { id, action: 'original', occurredAt: cut, amountMinor: '2500' },
        ]),
      );
  }

  afterAll(async () => {
    await app?.close();
    await recoveryFixture?.close();
    await pool?.end();
  });

  async function seedLegacyAccount(name: string) {
    const email = `${randomUUID()}@example.test`;
    // Seed historical rows before the J/K provenance migration is available.
    const passwordHash = await app
      .get(AuthService)
      .hashPassword(fixturePassword);
    const userId = randomUUID();
    await pool.query(
      `INSERT INTO users (id, email, password_hash, email_verified_at)
       VALUES ($1, $2, $3, clock_timestamp())`,
      [userId, email, passwordHash],
    );
    const {
      rows: [account],
    } = await pool.query<{ id: string; user_id: string }>(
      `INSERT INTO accounts (id, user_id, name, currency)
       VALUES ($1, $2, $3, 'BRL')
       RETURNING id, user_id`,
      [randomUUID(), userId, name],
    );
    return { ...account, email };
  }

  async function loginLegacy(email: string) {
    const response = await http()
      .post('/auth/login')
      .set('X-Forwarded-For', `192.0.2.${++fixtureIP}`)
      .send({ email, password: fixturePassword })
      .expect(200);
    return `Bearer ${(response.body as { accessToken: string }).accessToken}`;
  }

  it.each([
    '0',
    '90000',
    '-5500',
    '9223372036854775807',
    '-9223372036854775808',
  ])(
    'opens and reads a confirmed exact balance of %s minor units',
    async (baseMinor) => {
      const auth = await register();
      await http()
        .get('/mvp/account')
        .set('Authorization', auth)
        .expect(200)
        .expect(({ body }) =>
          expect(body).toMatchObject({
            status: 'no_account',
            balanceMinor: null,
          }),
        );
      const terms = { ...opening, baseMinor };
      const reviewed = await http()
        .post('/mvp/account-previews')
        .set('Authorization', auth)
        .send(terms)
        .expect(200);
      expect(reviewed.body).toEqual(terms);
      await http().get('/accounts').set('Authorization', auth).expect(200, []);

      const response = await open(auth, randomUUID(), terms).expect(201);
      expect(response.body).toMatchObject({
        status: 'available',
        balanceMinor: baseMinor,
        revision: '1',
        base: terms,
      });
      await http()
        .get('/mvp/account')
        .set('Authorization', auth)
        .expect(200)
        .expect((read) =>
          expect(read.body).toMatchObject({
            account: (response.body as { account: unknown }).account,
            balanceMinor: baseMinor,
            revision: '1',
          }),
        );
    },
  );

  it('serializes different intents and replays the winner using the canonical receipt', async () => {
    const auth = await register();
    const commands = [
      { key: randomUUID(), baseMinor: '100' },
      { key: randomUUID(), baseMinor: '200' },
    ];
    const replies = await Promise.all(
      commands.map(({ key, baseMinor }) =>
        open(auth, key, { ...opening, baseMinor }),
      ),
    );
    expect(replies.map(({ status }) => status).sort()).toEqual([201, 409]);
    const winner = replies.findIndex(({ status }) => status === 201);
    expect(replies[1 - winner].body).toMatchObject({
      code: 'MVP_ACCOUNT_EXISTS',
    });
    const command = commands[winner];
    const terms = { ...opening, baseMinor: command.baseMinor };
    const replay = await open(auth, command.key.toUpperCase(), terms).expect(
      201,
    );
    expect(replay.body).toEqual(replies[winner].body);
    await open(auth, command.key, { ...terms, baseMinor: '1' })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'IDEMPOTENCY_CONFLICT' }),
      );
    await http()
      .get('/accounts')
      .set('Authorization', auth)
      .expect(200)
      .expect(({ body }) => expect(body).toHaveLength(1));
  });

  it('commits a concurrent first submission for the same key once', async () => {
    const auth = await register();
    const key = randomUUID();
    const terms = { ...opening, baseMinor: '0' };
    const [first, second] = await Promise.all([
      open(auth, key, terms).expect(201),
      open(auth, key, terms).expect(201),
    ]);
    expect(first.body).toEqual(second.body);
    const {
      rows: [count],
    } = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM idempotency_keys WHERE idempotency_key = $1',
      [key],
    );
    expect(count.count).toBe(1);
  });

  it('preserves pre-upgrade accounts, movements and receipts, and blocks legacy adoption', async () => {
    expect(await readLegacyRows()).toEqual(legacyRows);
    const { rows: precision } = await pool.query(
      `SELECT occurrence_day, occurrence_zone, latest_occurrence_at, mvp_recovery_id
       FROM transactions WHERE account_id = $1`,
      [legacyId],
    );
    expect(precision).toEqual(
      Array.from({ length: 2 }, () => ({
        occurrence_day: null,
        occurrence_zone: null,
        latest_occurrence_at: null,
        mvp_recovery_id: null,
      })),
    );
    await postMove(legacyAuth, legacyKey, legacyMove)
      .expect(201)
      .expect(({ body }) => expect(body).toEqual(legacyReceipt));
    await postMove(legacyAuth, legacyCoffeeKey, legacyCoffee)
      .expect(201)
      .expect(({ body }) => expect(body).toEqual(legacyCoffeeReceipt));
    await http()
      .get('/mvp/account')
      .set('Authorization', legacyAuth)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          account: null,
          legacyAccounts: [{ id: legacyId }],
          balanceMinor: null,
        }),
      );
    await http()
      .get(`/mvp/account/${legacyId}`)
      .set('Authorization', legacyAuth)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          status: 'base_required',
          base: null,
          balanceMinor: null,
          revision: null,
        }),
      );
    await http()
      .get(`/mvp/account/${legacyId}/history`)
      .set('Authorization', legacyAuth)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { status: 'base_required', balanceMinor: null },
          entries: [
            { amountMinor: '1800', coverage: 'no_base' },
            { amountMinor: '5500', coverage: 'no_base' },
          ],
        }),
      );
    await http()
      .get(`/mvp/account/${legacyId}/history`)
      .query({ startDate: '2026-01-01' })
      .set('Authorization', legacyAuth)
      .expect(400);
    const adopt = {
      ...opening,
      baseMinor: '84500',
      coverageStart: '2026-11-18T11:00:00Z',
      accountId: legacyId,
    };
    await http()
      .post('/mvp/account-previews')
      .set('Authorization', legacyAuth)
      .send(adopt)
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'LEGACY_ADOPTION_BLOCKED' }),
      );
    await open(legacyAuth, randomUUID(), adopt).expect(409);
    await open(legacyAuth, legacyKey, adopt)
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'IDEMPOTENCY_CONFLICT' }),
      );
    expect(await readLegacyRows()).toEqual(legacyRows);
  });

  it('adopts a proven synthetic account, preserves its facts, and fences the legacy writer', async () => {
    process.env.LENVER_LEGACY_ADOPTION_ENABLED = '1';
    try {
      const email = `${randomUUID()}@example.test`;
      const auth = await register(email);
      const {
        rows: [owner],
      } = await pool.query<{ id: string }>(
        'SELECT id FROM users WHERE email = $1',
        [email],
      );
      const accountResponse = await http()
        .post('/accounts')
        .set('Idempotency-Key', randomUUID())
        .set('Authorization', auth)
        .send({ name: 'Conta legada sintética', currency: 'BRL' })
        .expect(201);
      const accountId = (accountResponse.body as { id: string }).id;
      const {
        rows: [accountOwner],
      } = await pool.query<{ user_id: string }>(
        'SELECT user_id FROM accounts WHERE id = $1',
        [accountId],
      );
      expect(accountOwner.user_id).toBe(owner.id);

      const categoryId = randomUUID();
      await pool.query(
        'INSERT INTO categories (id, user_id, name) VALUES ($1, $2, $3)',
        [categoryId, owner.id, 'Categoria sintética'],
      );
      const preBaseKey = randomUUID();
      const coveredKey = randomUUID();
      const preBase = {
        accountId,
        categoryId,
        type: 'expense',
        amountMinor: 5500,
        currency: 'BRL',
        description: 'Despesa anterior à base',
        occurredAt: '2026-11-14T12:00:00Z',
        clientMutationId: randomUUID(),
      };
      const covered = {
        ...preBase,
        amountMinor: 1800,
        description: 'Café após a base',
        occurredAt: '2026-11-18T12:00:00Z',
        clientMutationId: randomUUID(),
      };
      await postMove(auth, preBaseKey, preBase).expect(201);
      await postMove(auth, coveredKey, covered).expect(201);

      const readLegacySnapshot = async () => {
        const { rows } = await pool.query<{
          account: object;
          category: object;
          movement: Record<string, unknown>;
          receipt: object;
        }>(
          `SELECT to_jsonb(a) AS account, to_jsonb(c) AS category,
                  to_jsonb(t) AS movement, to_jsonb(i) AS receipt
           FROM accounts a
           JOIN transactions t ON t.user_id = a.user_id AND t.account_id = a.id
           JOIN categories c ON c.user_id = t.user_id AND c.id = t.category_id
           JOIN idempotency_keys i ON i.user_id = t.user_id
             AND i.idempotency_key = ANY($2::uuid[])
             AND i.response->>'id' = t.id::text
           WHERE a.id = $1 ORDER BY t.occurred_at, t.id`,
          [accountId, [preBaseKey, coveredKey]],
        );
        return rows;
      };
      const before = await readLegacySnapshot();
      expect(before).toHaveLength(2);
      expect(before.map(({ movement }) => movement.category_id)).toEqual([
        categoryId,
        categoryId,
      ]);

      const terms = {
        baseMinor: '84500',
        coverageStart: '2026-11-18T11:00:00Z',
        referenceZone: 'America/Sao_Paulo',
        accountId,
      };
      const history = () =>
        http()
          .get(`/mvp/account/${accountId}/history`)
          .set('Authorization', auth)
          .expect(200);
      expect((await history()).body).toMatchObject({
        summary: { status: 'base_required', balanceMinor: null },
        entries: [
          { id: before[1].movement.id, coverage: 'no_base' },
          { id: before[0].movement.id, coverage: 'no_base' },
        ],
      });
      await pool.query(
        'ALTER TABLE public.transactions DISABLE TRIGGER mvp_transaction_writes_disabled',
      );
      try {
        await http()
          .post('/mvp/account-previews')
          .set('Authorization', auth)
          .send(terms)
          .expect(409)
          .expect(({ body }) =>
            expect(body).toMatchObject({ code: 'LEGACY_ADOPTION_INELIGIBLE' }),
          );
      } finally {
        await pool.query(
          'ALTER TABLE public.transactions ENABLE TRIGGER mvp_transaction_writes_disabled',
        );
      }
      await http()
        .post('/mvp/account-previews')
        .set('Authorization', auth)
        .send(terms)
        .expect(200);

      const otherEmail = `${randomUUID()}@example.test`;
      const otherAuth = await register(otherEmail);
      const otherAccount = await http()
        .post('/accounts')
        .set('Idempotency-Key', randomUUID())
        .set('Authorization', otherAuth)
        .send({ name: 'Conta de outro titular', currency: 'BRL' })
        .expect(201);
      const usdAccountId = randomUUID();
      await pool.query(
        "INSERT INTO accounts (id, user_id, name, currency) VALUES ($1, $2, 'Conta sintética em outra moeda', 'USD')",
        [usdAccountId, owner.id],
      );
      const inconsistentId = randomUUID();
      const missingReceiptId = randomUUID();
      const mismatchedReceiptId = randomUUID();
      await pool.query(
        `INSERT INTO accounts (id, user_id, name, currency)
         VALUES ($1, $4, 'Conta sintética com data indefinida', 'BRL'),
                ($2, $4, 'Conta sintética sem recibo', 'BRL'),
                ($3, $4, 'Conta sintética com recibo divergente', 'BRL')`,
        [inconsistentId, missingReceiptId, mismatchedReceiptId, owner.id],
      );
      const inconsistentMove = await postMove(auth, randomUUID(), {
        ...covered,
        accountId: inconsistentId,
        clientMutationId: randomUUID(),
      }).expect(201);
      await pool.query(
        "UPDATE transactions SET occurred_at = '-infinity' WHERE id = $1",
        [inconsistentMove.body.id],
      );
      const mismatchedKey = randomUUID();
      await postMove(auth, mismatchedKey, {
        ...covered,
        accountId: mismatchedReceiptId,
        clientMutationId: randomUUID(),
      }).expect(201);
      await pool.query(
        `UPDATE idempotency_keys
         SET response = jsonb_set(response, '{occurredAt}', to_jsonb($2::text))
         WHERE idempotency_key = $1`,
        [mismatchedKey, '2026-11-18T10:59:59.000000Z'],
      );
      await pool.query(
        `INSERT INTO transactions (id, user_id, account_id, type, amount_minor, currency, occurred_at)
         VALUES ($1, $2, $3, 'expense', 100, 'BRL', $4)`,
        [randomUUID(), owner.id, missingReceiptId, covered.occurredAt],
      );
      const readFinancialState = async () =>
        (
          await pool.query(
            `WITH holders AS (SELECT id FROM users WHERE email IN ($1, $2))
           SELECT
             (SELECT jsonb_agg(a ORDER BY a.id) FROM accounts a WHERE a.user_id IN (SELECT id FROM holders)) AS accounts,
             (SELECT jsonb_agg(m ORDER BY m.account_id) FROM mvp_accounts m WHERE m.user_id IN (SELECT id FROM holders)) AS bases,
             (SELECT jsonb_agg(t ORDER BY t.id) FROM transactions t WHERE t.user_id IN (SELECT id FROM holders)) AS movements,
             (SELECT jsonb_agg(c ORDER BY c.id) FROM categories c WHERE c.user_id IN (SELECT id FROM holders)) AS categories,
             (SELECT jsonb_agg(i ORDER BY i.id) FROM idempotency_keys i WHERE i.user_id IN (SELECT id FROM holders)) AS receipts`,
            [email, otherEmail],
          )
        ).rows[0];
      const reserve = (key: string, input = terms) =>
        http()
          .post('/mvp/account/reserve')
          .set('Authorization', auth)
          .set('Idempotency-Key', key)
          .send(input);
      const confirm = (key: string, input = terms) =>
        http()
          .post('/mvp/account')
          .set('Authorization', auth)
          .set('Idempotency-Key', key)
          .send(input);
      const financialBefore = await readFinancialState();
      for (const [id, status] of [
        [(otherAccount.body as { id: string }).id, 404],
        [usdAccountId, 409],
        [inconsistentId, 409],
        [missingReceiptId, 409],
        [mismatchedReceiptId, 409],
      ] as const) {
        const input = { ...terms, accountId: id };
        await http()
          .post('/mvp/account-previews')
          .set('Authorization', auth)
          .send(input)
          .expect(status);
        const key = randomUUID();
        await reserve(key, input).expect(200);
        const response = await confirm(key, input).expect(status);
        if (status === 409) {
          expect(response.body).toMatchObject({
            code: 'LEGACY_ADOPTION_INELIGIBLE',
          });
        }
        expect(await readFinancialState()).toEqual(financialBefore);
      }
      const adoptionKey = randomUUID();
      const lookup = (token = auth) =>
        http()
          .post('/mvp/account/receipt')
          .set('Authorization', token)
          .set('Idempotency-Key', adoptionKey)
          .send(terms);
      await confirm(adoptionKey)
        .expect(409)
        .expect(({ body }) =>
          expect(body).toMatchObject({ code: 'INTENT_RESERVATION_REQUIRED' }),
        );
      const reservation = await reserve(adoptionKey).expect(200);
      expect(reservation.body).toMatchObject({
        intent: {
          intentKey: adoptionKey,
          operation: 'mvp.account.open',
          targetId: null,
          terms: { ...terms, coverageStart: '2026-11-18T11:00:00.000000Z' },
          status: 'reserved',
        },
      });
      await reserve(adoptionKey).expect(200, reservation.body);
      await reserve(adoptionKey, { ...terms, accountId: usdAccountId }).expect(
        409,
      );
      await confirm(adoptionKey, { ...terms, accountId: usdAccountId }).expect(
        409,
      );
      expect(await readFinancialState()).toEqual(financialBefore);

      await pool.query(`
        CREATE FUNCTION test_reject_adoption_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'synthetic adoption receipt failure'; END; $$;
        CREATE TRIGGER test_reject_adoption_receipt BEFORE INSERT ON idempotency_keys
        FOR EACH ROW WHEN (NEW.response ? 'base') EXECUTE FUNCTION test_reject_adoption_receipt();
      `);
      try {
        await confirm(adoptionKey).expect(503);
      } finally {
        await pool.query(`
          DROP TRIGGER test_reject_adoption_receipt ON idempotency_keys;
          DROP FUNCTION test_reject_adoption_receipt();
        `);
      }
      expect(await readFinancialState()).toEqual(financialBefore);
      await reserve(adoptionKey).expect(200, reservation.body);
      await lookup().expect(200, { receipt: null });

      const [, first] = await Promise.all([
        expect(
          confirm(adoptionKey).set('X-S06-Response-Loss', '1'),
        ).rejects.toHaveProperty('code', 'ECONNRESET'),
        confirm(adoptionKey).expect(201),
      ]);
      await confirm(adoptionKey).expect(201, first.body);
      expect(first.body).toMatchObject({
        account: { id: accountId, currency: 'BRL' },
        base: {
          baseMinor: '84500',
          coverageStart: '2026-11-18T11:00:00.000000Z',
        },
        balanceMinor: '82700',
        revision: '1',
      });
      await lookup().expect(200, { receipt: first.body });
      await lookup(otherAuth).expect(200, { receipt: null });
      expect((await reserve(adoptionKey).expect(200)).body).toMatchObject({
        intent: { status: 'committed' },
      });
      expect((await history()).body).toMatchObject({
        summary: { balanceMinor: '82700', revision: '1' },
        entries: [
          { id: before[1].movement.id, coverage: 'covered' },
          { id: before[0].movement.id, coverage: 'before_base' },
        ],
      });
      const adopted = await readFinancialState();
      expect(adopted).toMatchObject({
        accounts: financialBefore.accounts,
        categories: financialBefore.categories,
        movements: financialBefore.movements,
        bases: [{ user_id: owner.id, account_id: accountId, revision: 1 }],
      });
      expect(adopted.bases).toHaveLength(1);
      expect(adopted.receipts).toHaveLength(
        financialBefore.receipts.length + 1,
      );
      expect(await readLegacySnapshot()).toEqual(before);
      const {
        rows: [adoptionReceipt],
      } = await pool.query<{ count: number }>(
        'SELECT count(*)::int AS count FROM idempotency_keys WHERE user_id = $1 AND idempotency_key = $2',
        [owner.id, adoptionKey],
      );
      expect(adoptionReceipt.count).toBe(1);

      await postMove(auth, randomUUID(), {
        ...covered,
        clientMutationId: randomUUID(),
      }).expect(400);
      expect(await readFinancialState()).toEqual(adopted);
      await postMove(auth, coveredKey, covered).expect(201);
      expect(await readFinancialState()).toEqual(adopted);
      expect(await readLegacySnapshot()).toEqual(before);
      await postMvp(auth, randomUUID(), {
        accountId,
        type: 'expense',
        amountMinor: '1',
        currency: 'BRL',
        occurredAt: '2026-11-20T12:00:00Z',
        clientMutationId: randomUUID(),
        expectedRevision: '1',
      }).expect(201);
      expect((await history()).body).toMatchObject({
        summary: { balanceMinor: '82699', revision: '2' },
      });
      expect(await readLegacySnapshot()).toEqual(before);
    } finally {
      delete process.env.LENVER_LEGACY_ADOPTION_ENABLED;
    }
  });

  it('serializes S06 adoption against the current legacy API writer', async () => {
    process.env.LENVER_LEGACY_ADOPTION_ENABLED = '1';
    try {
      const auth = await register();
      const { body: account } = await http()
        .post('/accounts')
        .set('Idempotency-Key', randomUUID())
        .set('Authorization', auth)
        .send({ name: 'Conta sintética concorrente', currency: 'BRL' })
        .expect(201);
      const before = {
        ...legacyCoffee,
        accountId: account.id,
        clientMutationId: randomUUID(),
      };
      const beforeKey = randomUUID();
      await postMove(auth, beforeKey, before).expect(201);
      await pool.query(
        `UPDATE idempotency_keys SET response = response || jsonb_build_object(
           'amountMinor', (response->>'amountMinor')::int,
           'occurredAt', left(response->>'occurredAt', 23) || 'Z',
           'createdAt', left(response->>'createdAt', 23) || 'Z'
         ) WHERE idempotency_key = $1`,
        [beforeKey],
      );
      const racingMove = {
        ...before,
        clientMutationId: randomUUID(),
        amountMinor: 200,
      };
      const racingKey = randomUUID();
      const [adoption, writer] = await Promise.all([
        open(auth, randomUUID(), {
          accountId: account.id,
          baseMinor: '84500',
          coverageStart: '2026-11-18T11:00:00Z',
          referenceZone: 'America/Sao_Paulo',
        }).expect(201),
        postMove(auth, racingKey, racingMove),
      ]);
      expect([201, 400]).toContain(writer.status);
      const writerCommitted = writer.status === 201;
      expect(adoption.body).toMatchObject({
        balanceMinor: writerCommitted ? '82500' : '82700',
        revision: '1',
      });
      const { rows } = await pool.query(
        `SELECT
           (SELECT count(*)::int FROM transactions WHERE account_id = $1) AS movements,
           (SELECT count(*)::int FROM idempotency_keys WHERE idempotency_key = $2) AS racing_receipts`,
        [account.id, racingKey],
      );
      expect(rows).toEqual([
        {
          movements: writerCommitted ? 2 : 1,
          racing_receipts: writerCommitted ? 1 : 0,
        },
      ]);
    } finally {
      delete process.env.LENVER_LEGACY_ADOPTION_ENABLED;
    }
  });

  it('fences direct SQL inserts by the restricted finance role during S06 adoption', async () => {
    const email = `${randomUUID()}@example.test`;
    const auth = await register(email);
    const { body: account } = await http()
      .post('/accounts')
      .set('Idempotency-Key', randomUUID())
      .set('Authorization', auth)
      .send({ name: 'Conta sintética SQL', currency: 'BRL' })
      .expect(201);
    const {
      rows: [owner],
    } = await pool.query<{ id: string }>(
      'SELECT id FROM users WHERE email = $1',
      [email],
    );
    const adoption = await pool.connect();
    const writer = await pool.connect();
    try {
      await writer.query('SET ROLE lenver_finance');
      const {
        rows: [effective],
      } = await writer.query(
        `SELECT current_user AS role, pg_backend_pid() AS pid,
                has_table_privilege('public.transactions', 'INSERT') AS can_insert,
                has_table_privilege('public.transactions', 'UPDATE') AS can_update,
                has_table_privilege('public.transactions', 'DELETE') AS can_delete`,
      );
      expect(effective).toMatchObject({
        role: 'lenver_finance',
        can_insert: false,
        can_update: false,
        can_delete: false,
      });
      await expect(
        writer.query(
          `INSERT INTO transactions (id, user_id, account_id, type, amount_minor, currency, occurred_at)
         VALUES ($1, $2, $3, 'expense', 100, 'BRL', $4)`,
          [randomUUID(), owner.id, account.id, legacyCoffee.occurredAt],
        ),
      ).rejects.toMatchObject({ code: '42501' });
      await writer.query('RESET ROLE');
      await adoption.query('BEGIN');
      await adoption.query('SELECT lenver_lock_holder($1)', [owner.id]);
      await adoption.query('SELECT id FROM accounts WHERE id = $1 FOR UPDATE', [
        account.id,
      ]);
      const attempt = writer
        .query(
          `INSERT INTO transactions (id, user_id, account_id, type, amount_minor, currency, occurred_at)
         VALUES ($1, $2, $3, 'expense', 100, 'BRL', $4)`,
          [randomUUID(), owner.id, account.id, legacyCoffee.occurredAt],
        )
        .then(
          () => ({ inserted: true }),
          (error: unknown) => error,
        );
      try {
        const deadline = Date.now() + 2000;
        let blocked = false;
        while (!blocked && Date.now() < deadline) {
          const {
            rows: [observation],
          } = await adoption.query(
            'SELECT pg_backend_pid() = ANY(pg_blocking_pids($1)) AS blocked',
            [effective.pid],
          );
          blocked = observation.blocked === true;
          if (!blocked) await new Promise((resolve) => setTimeout(resolve, 20));
        }
        expect(blocked).toBe(true);
        await adoption.query(
          `INSERT INTO mvp_accounts (user_id, account_id, base_minor, coverage_start, reference_zone)
           VALUES ($1, $2, 84500, '2026-11-18T11:00:00Z', 'America/Sao_Paulo')`,
          [owner.id, account.id],
        );
        await adoption.query('COMMIT');
        expect(await attempt).toMatchObject({
          code: '23514',
          constraint: 'mvp_transaction_writes_disabled',
        });
        const { rowCount } = await pool.query(
          'SELECT 1 FROM transactions WHERE account_id = $1',
          [account.id],
        );
        expect(rowCount).toBe(0);
        await writer.query('BEGIN ISOLATION LEVEL REPEATABLE READ');
        try {
          await expect(
            writer.query(
              `INSERT INTO transactions (id, user_id, account_id, type, amount_minor, currency, occurred_at)
             VALUES ($1, $2, $3, 'expense', 100, 'BRL', $4)`,
              [randomUUID(), owner.id, account.id, legacyCoffee.occurredAt],
            ),
          ).rejects.toMatchObject({ code: '25000' });
        } finally {
          await writer.query('ROLLBACK');
        }
      } finally {
        await adoption.query('ROLLBACK');
        await attempt;
      }
    } finally {
      await writer.query('RESET ROLE');
      writer.release();
      adoption.release();
    }
  });

  it('serializes maintenance writes on the holder and keeps changes atomic', async () => {
    const email = `${randomUUID()}@example.test`;
    const auth = await register(email);
    await http()
      .post('/accounts')
      .set('Idempotency-Key', randomUUID())
      .set('Authorization', auth)
      .send({ name: 'Conta sintética de barreira', currency: 'BRL' })
      .expect(201);
    const {
      rows: [owner],
    } = await pool.query<{ id: string }>(
      'SELECT id FROM users WHERE email = $1',
      [email],
    );
    const adoption = await pool.connect();
    const writer = await pool.connect();
    const insertedId = randomUUID();
    const rolledBackId = randomUUID();
    let attempt: Promise<unknown> | undefined;
    try {
      const {
        rows: [effective],
      } = await writer.query('SELECT pg_backend_pid() AS pid');
      const { rows: uncoveredWriters } = await writer.query(
        `WITH expected(table_name, trigger_name, trigger_type) AS (
           VALUES
             ('public.accounts'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31),
             ('public.transactions'::pg_catalog.regclass, 'a_mvp_acquire_transaction_holder', 7),
             ('public.idempotency_keys'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31),
             ('public.mvp_accounts'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31),
             ('public.mvp_balance_checks'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31),
             ('public.mvp_expense_recoveries'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31),
             ('public.mvp_movement_versions'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31),
             ('public.mvp_base_versions'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31),
             ('public.mvp_attribution_versions'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31),
             ('public.auth_identities'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31),
             ('public.refresh_sessions'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31),
             ('public.identity_method_receipts'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31),
             ('public.identity_email_proofs'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31),
             ('public.identity_password_changes'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31),
             ('public.mvp_contextual_authorizations'::pg_catalog.regclass, 'a_lenver_acquire_holder', 31)
         )
         SELECT expected.table_name::pg_catalog.text AS table_name
         FROM expected
         WHERE NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_trigger t
           WHERE t.tgrelid = expected.table_name
             AND t.tgname = expected.trigger_name
             AND t.tgtype::pg_catalog.int4 = expected.trigger_type
             AND t.tgenabled IN ('O', 'A')
             AND NOT t.tgisinternal
         )
         ORDER BY table_name`,
      );
      expect(uncoveredWriters).toEqual([]);

      await writer.query('BEGIN');
      await adoption.query('BEGIN');
      await adoption.query('SELECT public.lenver_lock_holder($1)', [owner.id]);
      attempt = writer.query(
        `INSERT INTO public.accounts (id, user_id, name, currency)
         VALUES ($1, $2, 'Conta SQL sintética', 'BRL')`,
        [insertedId, owner.id],
      );
      const deadline = Date.now() + 2000;
      let blocked = false;
      while (!blocked && Date.now() < deadline) {
        const {
          rows: [observation],
        } = await adoption.query(
          'SELECT pg_backend_pid() = ANY(pg_blocking_pids($1)) AS blocked',
          [effective.pid],
        );
        blocked = observation.blocked === true;
        if (!blocked) await new Promise((resolve) => setTimeout(resolve, 20));
      }
      expect(blocked).toBe(true);
      await adoption.query('COMMIT');
      await attempt;
      await writer.query('COMMIT');

      await writer.query('BEGIN');
      await adoption.query('BEGIN');
      await adoption.query('SELECT public.lenver_lock_holder($1)', [owner.id]);
      attempt = writer.query(
        "UPDATE public.accounts SET name = 'Conta SQL atualizada' WHERE id = $1",
        [
          (
            await pool.query<{ id: string }>(
              'SELECT id FROM public.accounts WHERE user_id = $1 ORDER BY id LIMIT 1',
              [owner.id],
            )
          ).rows[0].id,
        ],
      );
      const updateDeadline = Date.now() + 2000;
      blocked = false;
      while (!blocked && Date.now() < updateDeadline) {
        const {
          rows: [observation],
        } = await adoption.query(
          'SELECT pg_backend_pid() = ANY(pg_blocking_pids($1)) AS blocked',
          [effective.pid],
        );
        blocked = observation.blocked === true;
        if (!blocked) await new Promise((resolve) => setTimeout(resolve, 20));
      }
      expect(blocked).toBe(true);
      await adoption.query('COMMIT');
      await attempt;
      await writer.query('COMMIT');

      await writer.query('BEGIN');
      await writer.query(
        `INSERT INTO public.accounts (id, user_id, name, currency)
         VALUES ($1, $2, 'Conta SQL revertida', 'BRL')`,
        [rolledBackId, owner.id],
      );
      await writer.query('ROLLBACK');

      await writer.query('RESET ROLE');
      await writer.query(
        `INSERT INTO public.identity_email_proofs
           (user_id, purpose, email, proof_hash, expires_at)
         VALUES ($1, 'verify', $2, repeat('a', 64), now() + interval '5 minutes')`,
        [owner.id, email],
      );
      await writer.query('BEGIN');
      await adoption.query('BEGIN');
      await adoption.query('SELECT public.lenver_lock_holder($1)', [owner.id]);
      attempt = writer.query(
        "DELETE FROM public.identity_email_proofs WHERE user_id = $1 AND purpose = 'verify'",
        [owner.id],
      );
      const deleteDeadline = Date.now() + 2000;
      blocked = false;
      while (!blocked && Date.now() < deleteDeadline) {
        const {
          rows: [observation],
        } = await adoption.query(
          'SELECT pg_backend_pid() = ANY(pg_blocking_pids($1)) AS blocked',
          [effective.pid],
        );
        blocked = observation.blocked === true;
        if (!blocked) await new Promise((resolve) => setTimeout(resolve, 20));
      }
      expect(blocked).toBe(true);
      await adoption.query('COMMIT');
      await attempt;
      await writer.query('ROLLBACK');
      const {
        rows: [proof],
      } = await pool.query(
        "SELECT count(*)::integer AS count FROM public.identity_email_proofs WHERE user_id = $1 AND purpose = 'verify'",
        [owner.id],
      );
      expect(proof.count).toBe(1);
      await writer.query(
        "DELETE FROM public.identity_email_proofs WHERE user_id = $1 AND purpose = 'verify'",
        [owner.id],
      );
      const {
        rows: [deletedProof],
      } = await pool.query(
        "SELECT count(*)::integer AS count FROM public.identity_email_proofs WHERE user_id = $1 AND purpose = 'verify'",
        [owner.id],
      );
      expect(deletedProof.count).toBe(0);

      const { rows } = await pool.query(
        'SELECT id FROM public.accounts WHERE id = ANY($1::pg_catalog.uuid[]) ORDER BY id',
        [[insertedId, rolledBackId]],
      );
      expect(rows).toEqual([{ id: insertedId }]);
    } finally {
      await adoption.query('ROLLBACK').catch(() => undefined);
      await attempt?.catch(() => undefined);
      await writer.query('ROLLBACK').catch(() => undefined);
      await writer.query('RESET ROLE');
      writer.release();
      adoption.release();
    }
  });

  it('rolls back one writer when a direct update races after taking the child row lock', async () => {
    const email = `${randomUUID()}@example.test`;
    const auth = await register(email);
    await http()
      .post('/accounts')
      .set('Idempotency-Key', randomUUID())
      .set('Authorization', auth)
      .send({ name: 'Conta de disputa sintética', currency: 'BRL' })
      .expect(201);
    const {
      rows: [owner],
    } = await pool.query<{ id: string; account_id: string }>(
      `SELECT u.id, a.id AS account_id FROM public.users u
       JOIN public.accounts a ON a.user_id = u.id WHERE u.email = $1 ORDER BY a.id LIMIT 1`,
      [email],
    );
    const coordinator = await pool.connect();
    const writer = await pool.connect();
    let writerAttempt:
      | Promise<{ ok: true } | { ok: false; error: { code?: string } }>
      | undefined;
    try {
      await writer.query("SET deadlock_timeout = '100ms'");
      await coordinator.query("SET deadlock_timeout = '100ms'");
      await coordinator.query('BEGIN');
      await coordinator.query('SELECT public.lenver_lock_holder($1)', [
        owner.id,
      ]);
      const {
        rows: [writerBackend],
      } = await writer.query('SELECT pg_backend_pid() AS pid');
      await writer.query('BEGIN');
      writerAttempt = writer
        .query(
          "UPDATE public.accounts SET name = 'SQL terminou após retry' WHERE id = $1",
          [owner.account_id],
        )
        .then(
          () => ({ ok: true as const }),
          (error: { code?: string }) => ({ ok: false as const, error }),
        );
      const deadline = Date.now() + 2000;
      let blocked = false;
      while (!blocked && Date.now() < deadline) {
        const {
          rows: [observation],
        } = await coordinator.query(
          'SELECT pg_backend_pid() = ANY(pg_blocking_pids($1)) AS blocked',
          [writerBackend.pid],
        );
        blocked = observation.blocked === true;
        if (!blocked) await new Promise((resolve) => setTimeout(resolve, 20));
      }
      expect(blocked).toBe(true);

      const coordinatorAttempt = coordinator
        .query(
          "UPDATE public.accounts SET name = 'Coordenador terminou' WHERE id = $1",
          [owner.account_id],
        )
        .then(
          () => ({ ok: true as const }),
          (error: { code?: string }) => ({ ok: false as const, error }),
        );
      const [writerResult, coordinatorResult] = await Promise.all([
        writerAttempt,
        coordinatorAttempt,
      ]);
      expect(writerResult.ok).not.toBe(coordinatorResult.ok);
      const failedResult = writerResult.ok ? coordinatorResult : writerResult;
      if (!('error' in failedResult))
        throw new Error('Expected one writer to deadlock');
      expect(failedResult.error.code).toBe('40P01');
      await writer.query(writerResult.ok ? 'COMMIT' : 'ROLLBACK');
      await coordinator.query(coordinatorResult.ok ? 'COMMIT' : 'ROLLBACK');

      const {
        rows: [account],
      } = await pool.query<{ name: string }>(
        'SELECT name FROM public.accounts WHERE id = $1',
        [owner.account_id],
      );
      expect(account.name).toBe(
        writerResult.ok ? 'SQL terminou após retry' : 'Coordenador terminou',
      );
    } finally {
      await coordinator.query('ROLLBACK').catch(() => undefined);
      await writerAttempt?.catch(() => undefined);
      await writer.query('ROLLBACK').catch(() => undefined);
      await writer.query('RESET ROLE');
      writer.release();
      coordinator.release();
    }
  });

  it('enforces ownership on activation and reads, and blocks old writers on the active account', async () => {
    const authA = await register();
    const authB = await register();
    const response = await open(authA, randomUUID(), {
      ...opening,
      baseMinor: '1',
    }).expect(201);
    const { account } = response.body as { account: { id: string } };
    await http().get('/mvp/account').expect(401);
    await http()
      .get(`/mvp/account/${account.id}`)
      .set('Authorization', authB)
      .expect(404);
    await open(authB, randomUUID(), {
      ...opening,
      baseMinor: '0',
      accountId: account.id,
    }).expect(404);
    await postMove(authB, randomUUID(), {
      ...legacyMove,
      accountId: account.id,
    }).expect(404);
    await postMove(authA, randomUUID(), {
      ...legacyMove,
      accountId: account.id,
    }).expect(400);
    await http()
      .get('/mvp/account')
      .set('Authorization', authB)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          status: 'no_account',
          legacyAccounts: [],
        }),
      );
    await http()
      .get('/mvp/account')
      .set('Authorization', authA)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({ balanceMinor: '1', revision: '1' }),
      );
  });

  it('rolls back a future base and lets a valid intent open the account', async () => {
    const auth = await register();
    const key = randomUUID();
    await open(auth, key, {
      ...opening,
      baseMinor: '9223372036854775808',
    }).expect(400);
    await open(auth, key, {
      ...opening,
      baseMinor: '0',
      coverageStart: '2099-01-01T00:00:00Z',
    }).expect(400);
    await http().get('/accounts').set('Authorization', auth).expect(200, []);
    await open(auth, key, { ...opening, baseMinor: '0' }).expect(409);
    await http()
      .post('/mvp/intents/close')
      .set('Authorization', auth)
      .set('Idempotency-Key', key)
      .send({ confirmed: true })
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({ status: 'closed_no_effect' }),
      );
    await open(auth, randomUUID(), { ...opening, baseMinor: '0' }).expect(201);
  });

  it('reads inclusive microsecond coverage and large minor units without rounding', async () => {
    // A SQL-only fixture creates qualifying movements before marking the account active.
    // The public account flow never adopts an account with movements.
    const auth = await register();
    const response = await http()
      .get('/mvp/account')
      .set('Authorization', auth)
      .expect(200);
    const { principalId } = response.body as { principalId: string };
    const accountId = randomUUID();
    await pool.query(
      "INSERT INTO accounts (id,user_id,name,currency) VALUES ($1,$2,'Fixture','BRL')",
      [accountId, principalId],
    );
    const atBase = randomUUID();
    await pool.query(
      `
      INSERT INTO transactions (id,user_id,account_id,type,amount_minor,currency,occurred_at)
      VALUES ($1,$4,$5,'income',333,'BRL','2026-01-01T12:00:00Z'),
             ($2,$4,$5,'expense',5500,'BRL',$6),
             ($3,$4,$5,'income',666,'BRL','2099-01-01T00:00:00Z')`,
      [
        randomUUID(),
        atBase,
        randomUUID(),
        principalId,
        accountId,
        coverageStart,
      ],
    );
    await pool.query(
      `INSERT INTO mvp_accounts (user_id,account_id,base_minor,coverage_start,reference_zone)
      VALUES ($1,$2,9007199254800001,$3,$4)`,
      [principalId, accountId, coverageStart, opening.referenceZone],
    );
    await expect(
      pool.query('DELETE FROM transactions WHERE id = $1', [atBase]),
    ).rejects.toMatchObject({ constraint: 'mvp_transaction_writes_disabled' });
    await expect(
      pool.query('UPDATE transactions SET amount_minor = 1 WHERE id = $1', [
        atBase,
      ]),
    ).rejects.toMatchObject({ constraint: 'mvp_transaction_writes_disabled' });
    await http()
      .get('/mvp/account')
      .set('Authorization', auth)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          status: 'available',
          balanceMinor: '9007199254794501',
          revision: '1',
        }),
      );
  });

  it('registers at T0, rejects invalid dates and values, and reads an exact coherent history', async () => {
    const auth = await register();
    const other = await register();
    const opened = await open(auth, randomUUID(), {
      ...opening,
      baseMinor: '90000',
    }).expect(201);
    const accountId = (opened.body as { account: { id: string } }).account.id;
    const move = {
      ...legacyMove,
      accountId,
      expectedRevision: '1',
      description: 'Fictícia no corte',
    };
    const path = `/mvp/account/${accountId}/history`;
    await http().get(path).expect(401);
    await http().get(path).set('Authorization', other).expect(404);
    await postMvp(other, randomUUID(), move).expect(404);
    await postMvp(legacyAuth, randomUUID(), { ...move, accountId: legacyId })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'BASE_REQUIRED' }),
      );

    for (const invalid of [
      { occurredAt: '2026-01-01T12:00:00.000000Z' },
      { occurredAt: '2099-01-01T12:00:00.000000Z' },
      { occurredAt: '2026-01-01T12:00:00.0000001Z' },
      { currency: 'USD' },
      { amountMinor: 0 },
      { amountMinor: 1.1 },
      { amountMinor: 1_000_000_000 },
      { amountMinor: Number.MAX_SAFE_INTEGER + 1 },
    ]) {
      await postMvp(auth, randomUUID(), { ...move, ...invalid }).expect(400);
    }
    await http()
      .get(path)
      .set('Authorization', auth)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { balanceMinor: '90000', revision: '1' },
          entries: [],
        }),
      );
    const key = randomUUID();
    const posted = await postMvp(auth, key, move).expect(201);
    expect(posted.body).toMatchObject({
      occurredAt: coverageStart,
      amountMinor: '5500',
      revision: '2',
    });
    const laterMove = await postMvp(auth, randomUUID(), {
      ...move,
      expectedRevision: '2',
      type: 'income',
      amountMinor: 2500,
      clientMutationId: randomUUID(),
    }).expect(201);
    await postMvp(auth, key, move).expect(201, posted.body);
    const first = await http().get(path).set('Authorization', auth).expect(200);
    const second = await http()
      .get(path)
      .set('Authorization', auth)
      .expect(200);
    expect(first.body).toMatchObject({
      summary: { balanceMinor: '87000', revision: '3' },
      entries: [{ coverage: 'covered' }, { coverage: 'covered' }],
    });
    const entries = (first.body as { entries: Array<{ id: string }> }).entries;
    expect(entries.map(({ id }) => id)).toEqual([
      laterMove.body.id,
      posted.body.id,
    ]);
    expect(second.body).toMatchObject({
      entries,
      summary: { balanceMinor: '87000', revision: '3' },
    });
    await http()
      .get(`/mvp/account/${legacyId}/history`)
      .set('Authorization', legacyAuth)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: {
            status: 'base_required',
            balanceMinor: null,
            revision: null,
          },
          entries: [
            { coverage: 'no_base', amountMinor: '1800' },
            { coverage: 'no_base', amountMinor: '5500' },
          ],
        }),
      );

    await postMvp(auth, randomUUID(), {
      ...move,
      expectedRevision: '3',
      occurredAt: '2026-01-02T02:59:59.999999Z',
      amountMinor: 100,
      description: 'Fim do dia São Paulo',
      clientMutationId: randomUUID(),
    }).expect(201);

    await http()
      .get(path)
      .query({
        search: 'fim do dia',
        startDate: '2026-01-01',
        endDate: '2026-01-01',
        type: 'expense',
      })
      .set('Authorization', auth)
      .expect(200)
      .then(({ body }) => {
        const entries = (body as { entries: Array<{ description: string }> })
          .entries;
        expect(entries.map((entry) => entry.description)).toEqual([
          'Fim do dia São Paulo',
        ]);
      });
    await http()
      .get(path)
      .query({
        search: 'fim do dia',
        startDate: '2026-01-02',
        endDate: '2026-01-02',
      })
      .set('Authorization', auth)
      .expect(200)
      .then(({ body }) => {
        expect((body as { entries: unknown[] }).entries).toEqual([]);
      });
    await http()
      .get(path)
      .query({ search: 'fim%dia' })
      .set('Authorization', auth)
      .expect(200)
      .then(({ body }) => {
        expect((body as { entries: unknown[] }).entries).toEqual([]);
      });
    await http()
      .get(path)
      .query({ startDate: '2026-01-02', endDate: '2026-01-01' })
      .set('Authorization', auth)
      .expect(400);
    await http()
      .get(path)
      .query({ startDate: '2026-02-30' })
      .set('Authorization', auth)
      .expect(400);

    const unfiltered = await http()
      .get(path)
      .set('Authorization', auth)
      .expect(200);
    const firstEntry = (
      unfiltered.body as {
        entries: Array<{ id: string; occurredAt: string }>;
      }
    ).entries[0];
    const filteredCursor = Buffer.from(
      JSON.stringify({
        accountId,
        version: '4',
        asOf: (unfiltered.body as { summary: { asOf: string } }).summary.asOf,
        occurredAt: firstEntry.occurredAt,
        id: firstEntry.id,
      }),
    ).toString('base64url');
    await http()
      .get(path)
      .query({ cursor: filteredCursor, type: 'income' })
      .set('Authorization', auth)
      .expect(400);
  });

  it('serializes same-key replay and rejects an obsolete revision under contention', async () => {
    const auth = await register();
    const opened = await open(auth, randomUUID(), {
      ...opening,
      baseMinor: '0',
    }).expect(201);
    const accountId = (opened.body as { account: { id: string } }).account.id;
    const move = { ...legacyMove, accountId, expectedRevision: '1' };
    const key = randomUUID();
    const [a, replay, competitor] = await Promise.all([
      postMvp(auth, key, move),
      postMvp(auth, key.toUpperCase(), move),
      postMvp(auth, randomUUID(), { ...move, clientMutationId: randomUUID() }),
    ]);
    expect([a.status, competitor.status].sort()).toEqual([201, 409]);
    expect(replay.status).toBe(a.status);
    expect(replay.body).toEqual(a.body);
    expect((a.status === 409 ? a : competitor).body).toMatchObject({
      code: 'STALE_REVISION',
    });
    const winningKey = randomUUID();
    const next = { ...move, expectedRevision: '2' };
    await postMvp(auth, winningKey, next).expect(201);
    await postMvp(auth, winningKey, { ...next, description: 'Mudança' })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'IDEMPOTENCY_CONFLICT' }),
      );
    await postMove(auth, winningKey, { ...legacyMove, accountId }).expect(409);
    await http()
      .get(`/mvp/account/${accountId}/history`)
      .set('Authorization', auth)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { revision: '3', balanceMinor: '-11000' },
          entries: [{}, {}],
        }),
      );
  });

  it('searches normalized literal descriptions across filtered history before limiting the page', async () => {
    const auth = await register();
    const { principalId } = (
      await http().get('/mvp/account').set('Authorization', auth).expect(200)
    ).body as { principalId: string };
    const accountId = randomUUID();
    await pool.query(
      "INSERT INTO accounts (id,user_id,name,currency) VALUES ($1,$2,'Busca P05','BRL')",
      [accountId, principalId],
    );
    await pool.query(
      `INSERT INTO transactions (id,user_id,account_id,type,amount_minor,currency,description,occurred_at,created_at)
       SELECT ('00000000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid,$1,$2,'income',1,'BRL',
         'Outra movimentação ' || n,'2026-01-01T12:00:00.123456Z'::timestamptz,'2026-01-01T14:00:00Z'
       FROM generate_series(1, 51) n`,
      [principalId, accountId],
    );
    const targetId = 'ffffffff-ffff-4fff-bfff-ffffffffffff';
    const originalDescription = 'Pagamento Café   20%_ Final';
    await pool.query(
      `INSERT INTO transactions (id,user_id,account_id,type,amount_minor,currency,description,occurred_at,created_at)
       VALUES ($1,$2,$3,'income',1,'BRL',$4,'2026-01-01T12:00:00.123456Z','2026-01-01T13:00:00Z')`,
      [targetId, principalId, accountId, originalDescription],
    );
    await pool.query(
      `INSERT INTO mvp_accounts (user_id,account_id,base_minor,coverage_start,reference_zone)
       VALUES ($1,$2,0,'2026-01-01T00:00:00Z','America/Sao_Paulo')`,
      [principalId, accountId],
    );
    const {
      rows: [candidateCount],
    } = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM transactions WHERE account_id = $1',
      [accountId],
    );
    expect(candidateCount.count).toBe(52);

    const response = await http()
      .get(`/mvp/account/${accountId}/history`)
      .set('Authorization', auth)
      .query({
        search: '  CAFE\t  20%_  ',
        startDate: '2026-01-01',
        endDate: '2026-01-01',
        type: 'income',
      })
      .expect(200);
    expect(response.body.entries).toHaveLength(1);
    expect(response.body.entries[0]).toMatchObject({
      id: targetId,
      amountMinor: '1',
      description: originalDescription,
      occurredAt: '2026-01-01T12:00:00.123456Z',
    });
    expect(response.body.entries[0]).not.toHaveProperty('civilDay');
    expect(response.body.entries[0]).not.toHaveProperty('hasTime');
    expect(response.body.nextCursor).toBeNull();
  });

  it('replays a receipt with a pre-P05 numeric request hash through the canonical string contract', async () => {
    const auth = await register();
    const opened = await open(auth, randomUUID(), {
      ...opening,
      baseMinor: '0',
    }).expect(201);
    const {
      account: { id: accountId },
      principalId,
    } = opened.body as {
      account: { id: string };
      principalId: string;
    };
    const key = randomUUID();
    const move = {
      ...legacyMove,
      accountId,
      expectedRevision: '1',
      amountMinor: 5500,
    };
    const legacyHash = createHash('sha256')
      .update(
        JSON.stringify([
          'mvp.transactions.register',
          1,
          principalId,
          accountId,
          '1',
          'expense',
          5500,
          'BRL',
          move.description ?? null,
          move.occurredAt,
          move.clientMutationId,
        ]),
      )
      .digest('hex');
    const historical = await pool.connect();
    let original: unknown;
    try {
      await historical.query('BEGIN');
      await historical.query(
        `ALTER TABLE public.idempotency_keys DISABLE TRIGGER mvp_intent_receipt_reservation;
         ALTER TABLE public.idempotency_keys DISABLE TRIGGER mvp_intent_commit_with_receipt`,
      );
      const result = await historical.query<{ response: unknown }>(
        `WITH movement AS (
           INSERT INTO public.transactions
             (id,user_id,account_id,type,amount_minor,currency,description,occurred_at,mvp_revision,mvp_write_key)
           VALUES (gen_random_uuid(),$1,$2,'expense',5500,'BRL',$3,$4,2,$5)
           RETURNING id,type,currency,description,occurred_at,created_at
         )
         INSERT INTO public.idempotency_keys (id,user_id,idempotency_key,request_hash,response)
         SELECT gen_random_uuid(),$1,$5,$6,jsonb_build_object(
           'id',id,'accountId',$2::uuid,'type',type,'amountMinor','5500','currency',currency,
           'description',description,'revision','2',
           'occurredAt',public.lenver_receipt_timestamp(occurred_at),
           'createdAt',public.lenver_receipt_timestamp(created_at)
         ) FROM movement RETURNING response`,
        [
          principalId,
          accountId,
          move.description ?? null,
          move.occurredAt,
          key,
          legacyHash,
        ],
      );
      original = result.rows[0].response;
      await historical.query(
        `ALTER TABLE public.idempotency_keys ENABLE TRIGGER mvp_intent_receipt_reservation;
         ALTER TABLE public.idempotency_keys ENABLE TRIGGER mvp_intent_commit_with_receipt`,
      );
      await historical.query('COMMIT');
    } catch (error) {
      await historical.query('ROLLBACK');
      throw error;
    } finally {
      historical.release();
    }
    const replay = await postMvp(auth, key, {
      ...move,
      amountMinor: '5500',
    }).expect(201);

    expect(replay.body).toEqual(original);
    expect(replay.body.amountMinor).toBe('5500');
    const {
      rows: [state],
    } = await pool.query<{ count: number; revision: string }>(
      `SELECT count(*)::int AS count, revision::text FROM transactions t
       JOIN mvp_accounts m ON m.account_id = t.account_id WHERE t.account_id = $1 GROUP BY m.revision`,
      [accountId],
    );
    expect(state).toEqual({ count: 1, revision: '2' });
  });

  it('rolls back the movement and revision if creating the receipt fails', async () => {
    const auth = await register();
    const opened = await open(auth, randomUUID(), {
      ...opening,
      baseMinor: '90000',
    }).expect(201);
    const {
      account: { id: accountId },
      principalId,
    } = opened.body as {
      account: { id: string };
      principalId: string;
    };
    const move = { ...legacyMove, accountId, expectedRevision: '1' };
    const key = randomUUID();
    // A marked direct insert is insufficient: COMMIT requires its matching receipt.
    await expect(
      pool.query(
        `INSERT INTO transactions (id,user_id,account_id,type,amount_minor,currency,occurred_at,mvp_write_key,mvp_revision)
       VALUES ($1,$2,$3,'expense',5500,'BRL',$4,$5,2)`,
        [randomUUID(), principalId, accountId, coverageStart, key],
      ),
    ).rejects.toThrow(
      /requires its own receipt|violates foreign key constraint/,
    );
    await pool.query(`
      CREATE FUNCTION test_fail_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'injected receipt failure'; END; $$;
      CREATE TRIGGER test_fail_receipt BEFORE INSERT ON idempotency_keys
      FOR EACH ROW WHEN (NEW.response ? 'occurredAt') EXECUTE FUNCTION test_fail_receipt();
    `);
    try {
      await postMvp(auth, key, move).expect(503);
    } finally {
      await pool.query(
        'DROP TRIGGER test_fail_receipt ON idempotency_keys; DROP FUNCTION test_fail_receipt()',
      );
    }
    await http()
      .get(`/mvp/account/${accountId}/history`)
      .set('Authorization', auth)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { balanceMinor: '90000', revision: '1' },
          entries: [],
        }),
      );
    expect(
      (
        await pool.query(
          'SELECT 1 FROM idempotency_keys WHERE idempotency_key = $1',
          [key],
        )
      ).rowCount,
    ).toBe(0);
    const retry = await postMvp(auth, key, move).expect(201);
    await postMvp(auth, key, move).expect(201, retry.body);
  });

  it.each([true, false])(
    'pages tied timestamps and invalidates a changed snapshot (MVP active: %s)',
    async (active) => {
      const auth = await register();
      const identity = await http()
        .get('/mvp/account')
        .set('Authorization', auth)
        .expect(200);
      const { principalId } = identity.body as { principalId: string };
      const accountId = randomUUID();
      const client = await pool.connect();
      try {
        // Use the legacy SQL fixture to test pagination over earlier data.
        await client.query('BEGIN');
        await client.query(
          "INSERT INTO accounts (id,user_id,name,currency) VALUES ($1,$2,'Fictícia','BRL')",
          [accountId, principalId],
        );
        await client.query(
          `
        INSERT INTO transactions (id,user_id,account_id,type,amount_minor,currency,occurred_at)
        SELECT gen_random_uuid(),$1,$2,'expense',1,'BRL',$3 FROM generate_series(1,51)
      `,
          [principalId, accountId, coverageStart],
        );
        if (active) {
          await client.query(
            `INSERT INTO mvp_accounts (user_id,account_id,base_minor,coverage_start,reference_zone)
           VALUES ($1,$2,90000,$3,$4)`,
            [principalId, accountId, coverageStart, opening.referenceZone],
          );
        }
        await client.query('COMMIT');
      } finally {
        client.release();
      }
      const getPage = () =>
        http()
          .get(`/mvp/account/${accountId}/history`)
          .set('Authorization', auth);
      type Page = {
        summary: { asOf: string };
        entries: Array<{ id: string }>;
        nextCursor: string;
      };
      const first = (await getPage().expect(200)).body as Page;
      expect(first.entries).toHaveLength(50);
      const next = (
        await getPage().query({ cursor: first.nextCursor }).expect(200)
      ).body as Page;
      expect(next.entries).toHaveLength(1);
      expect(next.entries[0].id).not.toBe(first.entries[49].id);
      expect(next.entries[0].id > first.entries[49].id).toBe(true);
      expect(next.summary.asOf).toBe(first.summary.asOf);
      if (active) {
        await postMvp(auth, randomUUID(), {
          ...legacyMove,
          accountId,
          expectedRevision: '1',
        }).expect(201);
      } else {
        await postMove(auth, randomUUID(), { ...legacyMove, accountId }).expect(
          201,
        );
      }
      await getPage()
        .query({ cursor: first.nextCursor })
        .expect(409)
        .expect(({ body }) =>
          expect(body).toMatchObject({ code: 'STALE_REVISION' }),
        );
    },
  );

  async function readLegacyRows() {
    const { rows } = await pool.query<Record<string, unknown>>(
      `
      SELECT to_jsonb(a) AS account, to_jsonb(t) - ARRAY['mvp_write_key', 'mvp_revision', 'occurrence_day', 'occurrence_zone',
        'latest_occurrence_at', 'mvp_recovery_id'] AS movement, to_jsonb(i) AS receipt
      FROM accounts a
      JOIN transactions t ON t.user_id = a.user_id AND t.account_id = a.id
      JOIN idempotency_keys i ON i.user_id = a.user_id AND i.idempotency_key = ANY($2::uuid[])
        AND i.response->>'id' = t.id::text
      WHERE a.id = $1 ORDER BY t.occurred_at, t.id`,
      [legacyId, [legacyKey, legacyCoffeeKey]],
    );
    return rows;
  }

  function http() {
    return request(app.getHttpServer());
  }

  function reserveBeforeAwait(write: request.Test, reserve: request.Test) {
    const submit = write.then.bind(write);
    Object.defineProperty(write, 'then', {
      configurable: true,
      value: (onFulfilled: unknown, onRejected: unknown) =>
        reserve
          .then((response) => {
            if (response.status >= 500)
              throw new Error(
                `Intent reservation failed (${response.status}): ${JSON.stringify(response.body)}`,
              );
            return submit();
          })
          .then(onFulfilled as never, onRejected as never),
    });
    return write;
  }

  function protectedPost(
    path: string,
    auth: string,
    key: string,
    terms: object,
  ) {
    const reserve = http()
      .post(`${path}/reserve`)
      .set('Authorization', auth)
      .set('Idempotency-Key', key)
      .send(terms);
    const write = http()
      .post(path)
      .set('Authorization', auth)
      .set('Idempotency-Key', key)
      .send(terms);
    return reserveBeforeAwait(write, reserve);
  }

  async function register(email = `${randomUUID()}@example.test`) {
    const response = await http()
      .post('/auth/register')
      .set('X-Forwarded-For', `192.0.2.${++fixtureIP}`)
      .send({
        email,
        password: fixturePassword,
      })
      .expect(201);
    await pool.query(
      'UPDATE users SET email_verified_at = now() WHERE email = $1',
      [email],
    );
    return `Bearer ${(response.body as { accessToken: string }).accessToken}`;
  }

  function open(auth: string, key: string, terms: Record<string, unknown>) {
    return protectedPost('/mvp/account', auth, key, terms);
  }

  function postMove(auth: string, key: string, terms: Record<string, unknown>) {
    return protectedPost('/transactions', auth, key, terms);
  }

  function postMvp(auth: string, key: string, terms: Record<string, unknown>) {
    return protectedPost('/mvp/transactions', auth, key, terms);
  }
});
