import { INestApplication, ValidationPipe } from '@nestjs/common';
import { createHistoricalTestingModule } from './historical-epoch.fixture';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import {
  recoveryEpochContext,
  type RecoveryEpoch,
} from '../src/common/database/recovery-epoch-context';
import {
  DatabaseService,
  IdentityDatabaseService,
} from '../src/common/database/database.service';
import { AppleTokenService } from '../src/modules/auth/apple-token.service';
import type { AuthResponse } from '../src/modules/auth/auth.types';
import { IdentityEmailDelivery } from '../src/modules/auth/identity-email-delivery';
import { digestDocument } from '../src/modules/recovery/recovery-evidence';
import {
  RECOVERY_EPOCH_AUTHORITY,
  RecoveryEpochService,
  type RecoveryEpochAuthority,
} from '../src/modules/recovery/recovery-epoch';
import { recoveryReplayDigest } from '../src/modules/recovery/recovery-epoch-replay';
import { readPostgresRecoveryProvenance } from '../src/modules/recovery/recovery-postgres-observer';
import { RecoveryWriterEvidenceService } from '../src/modules/recovery/recovery-writer-evidence';
import { REQUIRED_RECOVERY_WRITER_DIGEST } from '../src/modules/recovery/recovery-writers';
import { createRecoveryWriterFixture } from './recovery-writer.fixture';

const databaseUrl = process.env.TEST_DATABASE_URL;
const describeWithDatabase = databaseUrl ? describe : describe.skip;

describeWithDatabase('V1 upgraded schema under the restricted runtime', () => {
  let app: INestApplication<App>;
  let pool: Pool;
  let database: DatabaseService;
  let identity: IdentityDatabaseService;
  let writerFixture: ReturnType<typeof createRecoveryWriterFixture>;
  let activeEpoch: RecoveryEpoch | undefined;
  let verificationCode: string;

  async function releaseSyntheticEpoch() {
    const provenance = await readPostgresRecoveryProvenance(pool);
    const seal = await writerFixture.append({
      ...provenance,
      eventId: randomUUID(),
      eventType: 'COVERAGE_SEAL',
      writerCoverageDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
      occurredAt: new Date().toISOString(),
    });
    const replayPlan = {
      tombstones: [],
      blockedHolders: [],
      revokedAppleMethods: [],
    };
    const epochBase = {
      epoch: '41',
      sourceGeneration: provenance.sourceGeneration,
      schemaMarker: provenance.schemaMarker,
    };
    const replayDigest = recoveryReplayDigest(epochBase, {
      evidenceDigest: seal.digest,
      ...replayPlan,
    });
    await pool.query(
      'SELECT public.reapply_recovery_epoch($1,$2,$3,$4,$5,$6,$7)',
      [
        epochBase.epoch,
        provenance.sourceGeneration,
        provenance.schemaMarker,
        replayDigest,
        '[]',
        [],
        [],
      ],
    );
    const releaseDigest = digestDocument({
      kind: 'synthetic-compatibility-epoch-release',
      ...epochBase,
      replayDigest,
      evidenceDigest: seal.digest,
    });
    await pool.query('SELECT public.release_recovery_marker($1,$2,$3,$4,$5)', [
      epochBase.epoch,
      provenance.sourceGeneration,
      provenance.schemaMarker,
      replayDigest,
      releaseDigest,
    ]);
    activeEpoch = {
      ...epochBase,
      replayDigest,
      evidenceDigest: seal.digest,
      recoveryBindingDigest: digestDocument({
        kind: 'synthetic-compatibility-epoch-binding',
        ...epochBase,
        replayDigest,
        evidenceDigest: seal.digest,
        releaseDigest,
      }),
      sealSequence: seal.sequence,
      fenceActive: () => true,
    };
  }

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
    await pool.query(`
      CREATE ROLE finance_login LOGIN;
      CREATE ROLE identity_login LOGIN;
      CREATE ROLE proof_issuer_login LOGIN;
      GRANT lenver_finance TO finance_login;
      GRANT lenver_identity TO identity_login;
      GRANT lenver_proof_issuer TO proof_issuer_login;
    `);
    const credential = (login: string) => {
      const url = new URL(runtimeUrl);
      url.username = login;
      url.password = '';
      url.searchParams.set('options', '-c search_path=pg_catalog');
      return url.href;
    };
    process.env.DATABASE_URL = credential('finance_login');
    process.env.IDENTITY_DATABASE_URL = credential('identity_login');
    process.env.PROOF_ISSUER_DATABASE_URL = credential('proof_issuer_login');
    process.env.APPLE_REFRESH_TOKEN_ENCRYPTION_KEY = Buffer.alloc(
      32,
      42,
    ).toString('base64url');
    const writerKey = randomBytes(32);
    await pool.query(
      'INSERT INTO public.financial_writer_evidence_key(key_bytes) VALUES ($1)',
      [writerKey],
    );
    writerFixture = createRecoveryWriterFixture(undefined, writerKey);
    const epochAuthority: RecoveryEpochAuthority = {
      async withCurrent(work) {
        const current = activeEpoch;
        if (!current)
          throw new Error('Synthetic recovery epoch is not released');
        return recoveryEpochContext.run(current, () => work(current));
      },
    };

    const module = await createHistoricalTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(RECOVERY_EPOCH_AUTHORITY)
      .useValue(epochAuthority)
      .overrideProvider(RecoveryEpochService)
      .useValue(
        new RecoveryEpochService(epochAuthority, writerFixture.evidence),
      )
      .overrideProvider(RecoveryWriterEvidenceService)
      .useValue(writerFixture.evidence)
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
    identity = app.get(IdentityDatabaseService);
  });

  it('recognizes the upgraded marker while readiness stays fenced', async () => {
    await expect(database.authority('lenver_finance')).resolves.toEqual(
      expect.any(String),
    );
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
        session_user: 'finance_login',
        current_user: 'finance_login',
        path: 'pg_catalog',
        has_temp_schema: true,
        can_create_public: false,
        marker_shadowed: true,
      },
    ]);
    await request(app.getHttpServer())
      .get('/ready')
      .expect(503, { status: 'not_ready' });
    await expect(
      database.query(
        'UPDATE public.lenver_schema_version SET version = version',
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await releaseSyntheticEpoch();
    const released = await pool.query<{
      epoch: string;
      replay_digest: string;
      reconciliation_required: boolean;
    }>(
      `SELECT p.epoch::text, p.replay_digest, e.reconciliation_required
       FROM public.recovery_epoch_projection p
       CROSS JOIN public.lenver_environment e
       WHERE p.singleton AND e.singleton`,
    );
    expect(released.rows).toEqual([
      {
        epoch: '41',
        replay_digest: activeEpoch?.replayDigest,
        reconciliation_required: false,
      },
    ]);
  });

  it('applies PostgreSQL statement_timeout to a slow read', async () => {
    await expect(
      database.queryWithTimeout('SELECT pg_sleep(0.2)', 10),
    ).rejects.toMatchObject({ code: '57014' });
  });

  it('enforces identity, canonical receipts, suspension and revocation with a temporary schema', async () => {
    const createTemporaryShadows = async () => {
      await database.query(
        `CREATE TEMPORARY TABLE IF NOT EXISTS users (id uuid, password_hash text);
         CREATE TEMPORARY TABLE IF NOT EXISTS auth_identities (user_id uuid);
         CREATE TEMPORARY TABLE IF NOT EXISTS idempotency_keys AS
           SELECT * FROM public.idempotency_keys WITH NO DATA;
         CREATE TEMPORARY TABLE IF NOT EXISTS identity_method_receipts (id uuid);
         CREATE TEMPORARY TABLE IF NOT EXISTS mvp_accounts AS
           SELECT * FROM public.mvp_accounts WITH NO DATA;
         CREATE TEMPORARY TABLE IF NOT EXISTS refresh_sessions (id uuid);
         TRUNCATE TABLE pg_temp.users, pg_temp.auth_identities,
           pg_temp.idempotency_keys, pg_temp.identity_method_receipts,
           pg_temp.mvp_accounts, pg_temp.refresh_sessions;`,
      );
      // Authentication uses its own pool, with a separate temporary schema.
      await identity.query(
        `CREATE TEMPORARY TABLE IF NOT EXISTS users (id uuid, password_hash text);
         CREATE TEMPORARY TABLE IF NOT EXISTS auth_identities (user_id uuid);
         CREATE TEMPORARY TABLE IF NOT EXISTS identity_method_receipts (id uuid);
         CREATE TEMPORARY TABLE IF NOT EXISTS refresh_sessions (id uuid);
         TRUNCATE TABLE pg_temp.users, pg_temp.auth_identities,
           pg_temp.identity_method_receipts, pg_temp.refresh_sessions;`,
      );
      const { rows: identityShadows } = await identity.query(
        `SELECT current_setting('search_path') AS path,
         to_regclass('users') = to_regclass('pg_temp.users') AS users_shadowed,
         to_regclass('auth_identities') = to_regclass('pg_temp.auth_identities') AS identities_shadowed,
         to_regclass('identity_method_receipts') = to_regclass('pg_temp.identity_method_receipts') AS identity_receipts_shadowed,
         to_regclass('refresh_sessions') = to_regclass('pg_temp.refresh_sessions') AS sessions_shadowed`,
      );
      expect(identityShadows).toEqual([
        {
          path: 'pg_catalog',
          users_shadowed: true,
          identities_shadowed: true,
          identity_receipts_shadowed: true,
          sessions_shadowed: true,
        },
      ]);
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
    await identity.query(
      'INSERT INTO pg_temp.users (id, password_hash) VALUES ($1, NULL)',
      [methodlessUserId],
    );
    await identity.query(
      'INSERT INTO pg_temp.auth_identities (user_id) VALUES ($1)',
      [methodlessUserId],
    );
    await expect(
      identity.query('INSERT INTO public.users (id) VALUES ($1)', [
        methodlessUserId,
      ]),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      pool.query('INSERT INTO public.users (id) VALUES ($1)', [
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

    const opening = {
      baseMinor: '90000',
      coverageStart: '2026-11-14T12:00:00Z',
      referenceZone: 'America/Sao_Paulo',
    };
    const openingKey = randomUUID();
    await post('/mvp/account/reserve', opening, openingKey).expect(200);
    const opened = await post('/mvp/account', opening, openingKey).expect(201);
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
    await post('/mvp/transactions/reserve', movement, key).expect(200);
    const applied = await post('/mvp/transactions', movement, key).expect(201);
    const replay = await post('/mvp/transactions', movement, key).expect(201);
    expect(replay.body).toEqual(applied.body);
    const owner = await database.query<{ user_id: string }>(
      'SELECT user_id FROM public.mvp_accounts WHERE account_id = $1',
      [accountId],
    );
    const userId = owner.rows[0].user_id;
    const untrackedAccountEmail = `${randomUUID()}@example.test`;
    await http
      .post('/v1/auth/register')
      .send({
        email: untrackedAccountEmail,
        password: 'synthetic revision-boundary test password',
      })
      .expect(201);
    const untrackedAccountOwner = await pool.query<{ id: string }>(
      'SELECT id FROM public.users WHERE email = $1',
      [untrackedAccountEmail],
    );
    const untrackedUserId = untrackedAccountOwner.rows[0].id;
    const untrackedAccountId = randomUUID();
    const untrackedAccountClient = await pool.connect();
    try {
      await untrackedAccountClient.query('BEGIN');
      try {
        await untrackedAccountClient.query(
          `INSERT INTO public.accounts (id, user_id, name, currency)
           VALUES ($1, $2, 'Disposable account', 'BRL')`,
          [untrackedAccountId, untrackedUserId],
        );
        await expect(
          untrackedAccountClient.query(
            `INSERT INTO public.mvp_accounts
               (user_id, account_id, base_minor, coverage_start, reference_zone, revision)
             VALUES ($1, $2, 90000, '2026-11-14T12:00:00Z', 'America/Sao_Paulo', 42)`,
            [untrackedUserId, untrackedAccountId],
          ),
        ).rejects.toMatchObject({
          code: '23514',
          message: 'A new account requires its first confirmed base',
        });
      } finally {
        await untrackedAccountClient.query('ROLLBACK');
      }
    } finally {
      untrackedAccountClient.release();
    }
    const rejectedInitialAccount = await database.query(
      'SELECT id FROM public.accounts WHERE user_id = $1 AND id = $2',
      [untrackedUserId, untrackedAccountId],
    );
    expect(rejectedInitialAccount.rows).toEqual([]);
    const counts = await pool.query(
      `SELECT
        (SELECT count(*)::int FROM public.transactions WHERE account_id = $1) AS movements,
        (SELECT count(*)::int FROM public.idempotency_keys WHERE idempotency_key = $2) AS receipts,
        (SELECT count(*)::int FROM public.identity_method_receipts WHERE operation_id = $3) AS identity_receipts`,
      [accountId, key, operationId],
    );
    expect(counts.rows).toEqual([
      { movements: 1, receipts: 1, identity_receipts: 1 },
    ]);
    const checkClient = await pool.connect();
    const checkId = randomUUID();
    try {
      await checkClient.query('BEGIN');
      await checkClient.query(
        `CREATE TEMPORARY TABLE idempotency_keys AS SELECT * FROM public.idempotency_keys WITH NO DATA;
         SET LOCAL search_path = pg_catalog`,
      );
      await checkClient.query(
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
      await checkClient.query(
        `INSERT INTO public.mvp_balance_checks
           (id, user_id, account_id, observed_minor, reference_at, mvp_revision, mvp_write_key)
         VALUES ($1, $2, $3, 89980, '2026-11-16T00:00:00Z', 3, $4)`,
        [checkId, userId, accountId, key],
      );
      await expect(checkClient.query('COMMIT')).rejects.toMatchObject({
        code: '23514',
        constraint: 'mvp_check_receipt_required',
      });
    } finally {
      await checkClient.query('ROLLBACK');
      checkClient.release();
    }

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
    const suspension = {
      ...suspend,
      expectedRevision: revision,
      previewToken,
      confirmed: true,
    };
    const suspensionKey = randomUUID();
    await post(
      '/mvp/audited-changes/reserve',
      suspension,
      suspensionKey,
    ).expect(200);
    const suspensionResponse = await post(
      '/mvp/audited-changes',
      suspension,
      suspensionKey,
    ).expect(409);
    expect(suspensionResponse.body).toMatchObject({
      code: 'CONTEXTUAL_REAUTHENTICATION_REQUIRED',
    });
    const writeKey = randomUUID();
    const baseVersionId = randomUUID();
    const nextRevision = (BigInt(revision) + 1n).toString();
    const directClient = await pool.connect();
    try {
      await directClient.query('BEGIN');
      try {
        await expect(
          directClient.query(
            `INSERT INTO public.mvp_base_versions
               (id, user_id, account_id, revision, action, base_minor,
                coverage_start, reference_zone, reason, created_at, write_key)
             VALUES ($1, $2, $3, $4, 'suspend_base', 90000,
                     '2026-11-14T12:00:00Z', 'America/Sao_Paulo', $5, now(), $6)`,
            [
              baseVersionId,
              userId,
              accountId,
              nextRevision,
              'Direct SQL reauthentication regression',
              writeKey,
            ],
          ),
        ).rejects.toMatchObject({
          code: '23514',
          constraint: 'mvp_base_reauthentication_required',
        });
      } finally {
        await directClient.query('ROLLBACK');
      }
    } finally {
      directClient.release();
    }
    const directAttempt = await database.query(
      `SELECT a.revision::text,
         (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $3) AS receipts,
         (SELECT count(*)::int FROM public.mvp_base_versions WHERE user_id = $1 AND account_id = $2 AND write_key = $3) AS versions
       FROM public.mvp_accounts a WHERE a.user_id = $1 AND a.account_id = $2`,
      [userId, accountId, writeKey],
    );
    expect(directAttempt.rows).toEqual([
      { revision, receipts: 0, versions: 0 },
    ]);
    const revisionClient = await pool.connect();
    try {
      await revisionClient.query('BEGIN');
      try {
        await expect(
          revisionClient.query(
            'UPDATE public.mvp_accounts SET revision = revision - 1 WHERE user_id = $1 AND account_id = $2',
            [userId, accountId],
          ),
        ).rejects.toMatchObject({
          code: '23514',
          constraint: 'mvp_account_revision_monotonic',
        });
      } finally {
        await revisionClient.query('ROLLBACK');
      }
    } finally {
      revisionClient.release();
    }
    const skippedRevisionClient = await pool.connect();
    try {
      await skippedRevisionClient.query('BEGIN');
      try {
        await expect(
          skippedRevisionClient.query(
            'UPDATE public.mvp_accounts SET revision = revision + 2 WHERE user_id = $1 AND account_id = $2',
            [userId, accountId],
          ),
        ).rejects.toMatchObject({
          code: '23514',
          constraint: 'mvp_account_revision_monotonic',
        });
      } finally {
        await skippedRevisionClient.query('ROLLBACK');
      }
    } finally {
      skippedRevisionClient.release();
    }
    const unbackedRevisionClient = await pool.connect();
    try {
      await unbackedRevisionClient.query('BEGIN');
      try {
        await unbackedRevisionClient.query(
          'UPDATE public.mvp_accounts SET revision = revision + 1 WHERE user_id = $1 AND account_id = $2',
          [userId, accountId],
        );
        await expect(
          unbackedRevisionClient.query('COMMIT'),
        ).rejects.toMatchObject({
          code: '23514',
          constraint: 'mvp_account_revision_without_operation',
        });
      } finally {
        await unbackedRevisionClient.query('ROLLBACK');
      }
    } finally {
      unbackedRevisionClient.release();
    }
    const projectionClient = await database.getClient();
    try {
      await projectionClient.query('BEGIN');
      try {
        await expect(
          projectionClient.query(
            'UPDATE public.mvp_accounts SET base_suspended = true WHERE user_id = $1 AND account_id = $2',
            [userId, accountId],
          ),
        ).rejects.toMatchObject({ code: '42501' });
      } finally {
        await projectionClient.query('ROLLBACK');
      }
    } finally {
      projectionClient.release();
    }
    const unchangedBase = await database.query(
      `SELECT revision::text, base_suspended FROM public.mvp_accounts
       WHERE user_id = $1 AND account_id = $2`,
      [userId, accountId],
    );
    expect(unchangedBase.rows).toEqual([{ revision, base_suspended: false }]);
    const baseVersions = await database.query(
      `SELECT action, revision::text FROM public.mvp_base_versions
       WHERE user_id = $1 AND account_id = $2 ORDER BY revision`,
      [userId, accountId],
    );
    expect(baseVersions.rows).toEqual([{ action: 'original', revision: '1' }]);
    await createTemporaryShadows();

    const refreshTokenHash = createHash('sha256')
      .update(refreshToken)
      .digest('hex');
    const shadowedSession = await identity.query(
      `INSERT INTO pg_temp.refresh_sessions (id)
       VALUES ($1)`,
      [randomUUID()],
    );
    expect(shadowedSession.rowCount).toBe(1);
    await post('/v1/auth/logout', { refreshToken }).expect(204);
    const revokedSession = await identity.query<{ revoked: boolean }>(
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
    await writerFixture?.close();
    await pool?.end();
  });
});
