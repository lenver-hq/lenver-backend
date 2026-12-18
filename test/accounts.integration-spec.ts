import { INestApplication, ValidationPipe } from '@nestjs/common';
import { createHistoricalTestingModule } from './historical-epoch.fixture';
import { generateKeyPairSync, randomBytes, randomUUID } from 'crypto';
import { mkdtempSync, readFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { Pool } from 'pg';
import request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import { DatabaseService } from '../src/common/database/database.service';
import { PostgresRecoveryProvenanceObserver } from '../src/modules/recovery/recovery-postgres-observer';
import { RecoveryWriterEvidenceService } from '../src/modules/recovery/recovery-writer-evidence';
import { LocalRecoveryEvidenceStore } from '../src/modules/recovery/recovery-evidence';

const databaseUrl = process.env.TEST_DATABASE_URL;
const describeWithDatabase = databaseUrl ? describe : describe.skip;

interface AuthResponse {
  accessToken: string;
}

interface AccountResponse {
  id: string;
  name: string;
  currency: string;
  createdAt: string;
}

describeWithDatabase('Accounts API (PostgreSQL integration)', () => {
  let app: INestApplication<App>;
  let pool: Pool;
  let firstAccessToken: string;
  let secondAccessToken: string;
  let fixtureEvidenceRoot: string;
  let fixtureEvidenceDb: DatabaseService;

  beforeAll(async () => {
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

    for (const migration of [
      'migrations/20261207_v6b_financial_writer_barrier.sql',
      'migrations/20261207_v6b_contextual_writer_barrier.sql',
      'migrations/20261207_v6b_local_writer_hardening.sql',
      'migrations/20261207_v6b_finance_sql_boundary.sql',
      'migrations/20261207_v6b_identity_sql_boundary.sql',
    ]) {
      await pool.query(readFileSync(migration, 'utf8'));
    }
    const financialWriterKey = randomBytes(32);
    await pool.query(
      'INSERT INTO public.financial_writer_evidence_key(key_bytes) VALUES ($1)',
      [financialWriterKey],
    );

    fixtureEvidenceRoot = mkdtempSync(join(tmpdir(), 'lenver-accounts-jk-'));
    const evidenceKeys = generateKeyPairSync('ed25519');
    const pinKeys = generateKeyPairSync('ed25519');
    const store = new LocalRecoveryEvidenceStore({
      evidencePath: join(fixtureEvidenceRoot, 'events', 'records.jsonl'),
      trustedHeadPath: join(fixtureEvidenceRoot, 'head', 'trusted.json'),
      pinnedHeadPath: join(fixtureEvidenceRoot, 'pin', 'pinned.json'),
      environmentId: `lenver-accounts-test-${randomUUID()}`,
      publicKey: evidenceKeys.publicKey,
      privateKey: evidenceKeys.privateKey,
      pinnedHeadPublicKey: pinKeys.publicKey,
      pinnedHeadPrivateKey: pinKeys.privateKey,
    });
    fixtureEvidenceDb = new DatabaseService();
    const observer = new PostgresRecoveryProvenanceObserver(fixtureEvidenceDb);
    const evidence = new RecoveryWriterEvidenceService({
      store,
      provenance: (client) => observer.observe(client),
      referenceKey: randomBytes(32),
      financialWriterKey,
    });
    const module = await createHistoricalTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(RecoveryWriterEvidenceService)
      .useValue(evidence)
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
      .send({ email: 'accounts-first@example.com', password: 'correct horse' })
      .expect(201);
    const second = await request(app.getHttpServer())
      .post('/auth/register')
      .send({ email: 'accounts-second@example.com', password: 'correct horse' })
      .expect(201);

    await pool.query(
      "UPDATE users SET email_verified_at = now() WHERE email IN ('accounts-first@example.com','accounts-second@example.com')",
    );
    firstAccessToken = authBody(first.body).accessToken;
    secondAccessToken = authBody(second.body).accessToken;
  });

  it('returns an empty list before account creation', async () => {
    await request(app.getHttpServer())
      .get('/accounts')
      .set('Authorization', `Bearer ${firstAccessToken}`)
      .expect(200)
      .expect([]);
  });

  it('creates multiple accounts and lists only the authenticated user accounts', async () => {
    const first = await createAccount(firstAccessToken, 'Main');
    const second = await createAccount(firstAccessToken, 'Savings');
    const foreign = await createAccount(secondAccessToken, 'Other');

    const firstList = await request(app.getHttpServer())
      .get('/accounts')
      .set('Authorization', `Bearer ${firstAccessToken}`)
      .expect(200);
    const secondList = await request(app.getHttpServer())
      .get('/accounts')
      .set('Authorization', `Bearer ${secondAccessToken}`)
      .expect(200);

    const firstAccounts = accountList(firstList.body);
    const secondAccounts = accountList(secondList.body);

    expect(firstAccounts).toEqual([first, second]);
    expect(secondAccounts).toEqual([foreign]);
    expect(firstAccounts.every((account) => !('userId' in account))).toBe(true);
    await request(app.getHttpServer())
      .get('/mvp/intents/pending')
      .set('Authorization', `Bearer ${firstAccessToken}`)
      .expect(200, { intents: [] });
  });

  it.each([
    [{ name: '', currency: 'BRL' }],
    [{ name: '   ', currency: 'BRL' }],
    [{ name: 'Invalid', currency: 'USD' }],
    [
      {
        name: 'Invalid',
        currency: 'BRL',
        userId: '20000000-0000-4000-8000-000000000010',
      },
    ],
  ])('rejects invalid account creation %j', async (body) => {
    await request(app.getHttpServer())
      .post('/accounts')
      .set('Idempotency-Key', randomUUID())
      .set('Authorization', `Bearer ${firstAccessToken}`)
      .send(body)
      .expect(400);
  });

  it('does not create categories or transactions', async () => {
    const categories = await pool.query<{ count: number }>(
      'SELECT COUNT(*)::int AS count FROM categories',
    );
    const transactions = await pool.query<{ count: number }>(
      'SELECT COUNT(*)::int AS count FROM transactions',
    );

    expect(categories.rows[0].count).toBe(0);
    expect(transactions.rows[0].count).toBe(0);
  });

  it('rejects unauthenticated listing and creation', async () => {
    await request(app.getHttpServer()).get('/accounts').expect(401);
    await request(app.getHttpServer())
      .post('/accounts')
      .send({ name: 'No auth', currency: 'BRL' })
      .expect(401);
  });

  afterAll(async () => {
    await app?.close();
    await fixtureEvidenceDb?.onModuleDestroy();
    await pool?.end();
    if (fixtureEvidenceRoot)
      rmSync(fixtureEvidenceRoot, { recursive: true, force: true });
  });

  async function createAccount(token: string, name: string) {
    const response = await request(app.getHttpServer())
      .post('/accounts')
      .set('Idempotency-Key', randomUUID())
      .set('Authorization', `Bearer ${token}`)
      .send({ name, currency: 'BRL' })
      .expect(201);
    return accountBody(response.body);
  }
});

function authBody(value: unknown): AuthResponse {
  if (!isRecord(value) || typeof value.accessToken !== 'string') {
    throw new Error('Expected an authentication response');
  }

  return { accessToken: value.accessToken };
}

function accountList(value: unknown): AccountResponse[] {
  if (!Array.isArray(value)) {
    throw new Error('Expected an account list');
  }

  return value.map(accountBody);
}

function accountBody(value: unknown): AccountResponse {
  if (
    !isRecord(value) ||
    typeof value.id !== 'string' ||
    typeof value.name !== 'string' ||
    typeof value.currency !== 'string' ||
    typeof value.createdAt !== 'string'
  ) {
    throw new Error('Expected an account response');
  }

  return {
    id: value.id,
    name: value.name,
    currency: value.currency,
    createdAt: value.createdAt,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}
