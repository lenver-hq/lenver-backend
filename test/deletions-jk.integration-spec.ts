import {
  INestApplication,
  ServiceUnavailableException,
  ValidationPipe,
} from '@nestjs/common';
import { createHistoricalTestingModule } from './historical-epoch.fixture';
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Pool } from 'pg';
import request from 'supertest';
import type { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import { assertSyntheticStagingConfiguration } from '../src/common/synthetic-staging';
import { AuthService } from '../src/modules/auth/auth.service';
import { AppleDeletionRevocationService } from '../src/modules/deletions/apple-deletion-revocation.service';
import { AppleTokenService } from '../src/modules/auth/apple-token.service';
import { AppleRefreshTokenCipherService } from '../src/modules/auth/apple-refresh-token-cipher.service';
import { RecoveryWriterEvidenceService } from '../src/modules/recovery/recovery-writer-evidence';
import { RecoveryAdmissionService } from '../src/modules/recovery/recovery-admission';
import { RecoveryEpochService } from '../src/modules/recovery/recovery-epoch';
import type { RecoveryEpochAuthority } from '../src/modules/recovery/recovery-epoch';
import type { RecoveryEpoch } from '../src/common/database/recovery-epoch-context';
import {
  beginAuthorizedTransaction,
  recoveryEpochContext,
} from '../src/common/database/recovery-epoch-context';
import {
  linkRecoveryEvents,
  type RecoverySnapshotRow,
} from '../src/modules/recovery/recovery-event-links';
import { digestDocument } from '../src/modules/recovery/recovery-evidence';
import { recoveryReplayDigest } from '../src/modules/recovery/recovery-epoch-replay';
import { readPostgresRecoveryProvenance } from '../src/modules/recovery/recovery-postgres-observer';
import { RECOVERY_EPOCH_AUTHORITY } from '../src/modules/recovery/recovery-epoch';
import { REQUIRED_RECOVERY_WRITER_DIGEST } from '../src/modules/recovery/recovery-writers';
import {
  DeletionsService,
  type DeletionAcceptanceWitness,
} from '../src/modules/deletions/deletions.service';
import {
  DatabaseService,
  DeletionWorkerDatabaseService,
  IdentityDatabaseService,
  ProofIssuerDatabaseService,
} from '../src/common/database/database.service';
import { createRecoveryWriterFixture } from './recovery-writer.fixture';

const databaseUrl = process.env.TEST_DELETION_JK_DATABASE_URL;
const describeDatabase = databaseUrl ? describe : describe.skip;
const secret = 'synthetic-deletion-jk-signing-fixture';
const password = 'synthetic deletion proof password';
const issuer = 'deletion-jk-test';
const proofPath = '/v1/deletions/reauthentication';
jest.setTimeout(20_000);

describeDatabase('Coordinated deletion and independent evidence', () => {
  let pool: Pool;
  let app: INestApplication<App>;
  let evidence: ReturnType<typeof createRecoveryWriterFixture>;
  let ip = 0;
  let passwordHash: string;
  let provisioned = false;
  let activeEpoch: RecoveryEpoch | undefined;
  const runtimeGroups = [
    'finance',
    'identity',
    'proof_issuer',
    'deletion_worker',
  ];
  const runtimePasswords = new Map(
    runtimeGroups.map((group) => [
      `${group}_login`,
      randomBytes(32).toString('hex'),
    ]),
  );

  function roleUrl(login: string) {
    const role = new URL(databaseUrl!);
    role.username = login;
    role.password = runtimePasswords.get(login)!;
    return role.href;
  }

  beforeAll(async () => {
    const url = new URL(databaseUrl!);
    if (
      !url.pathname.endsWith('_test') ||
      !['localhost', '127.0.0.1'].includes(url.hostname)
    ) {
      throw new Error('Expected disposable local _test PostgreSQL');
    }
    process.env.DATABASE_URL = roleUrl('finance_login');
    process.env.IDENTITY_DATABASE_URL = roleUrl('identity_login');
    process.env.PROOF_ISSUER_DATABASE_URL = roleUrl('proof_issuer_login');
    process.env.DELETION_WORKER_DATABASE_URL = roleUrl('deletion_worker_login');
    process.env.JWT_ACCESS_SECRET = secret;
    process.env.JWT_ISSUER = issuer;
    process.env.JWT_AUDIENCE = issuer;
    process.env.APPLE_REFRESH_TOKEN_ENCRYPTION_KEY = Buffer.alloc(
      32,
      31,
    ).toString('base64url');
    pool = new Pool({ connectionString: url.href });
    await pool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public');
    for (const file of [
      'db.sql',
      'migrations/20261202_er03_p04.sql',
      'migrations/20261202_er03_p05.sql',
      'migrations/20261203_v44b_durable_intents.sql',
      'migrations/20261205_v5_legacy_writer_fence.sql',
      'migrations/20261205_v6a_coordinated_deletion.sql',
      'migrations/20261206_v6b_recovery_provenance.sql',
      'migrations/20261206_v6b_identity_suppression_read.sql',
      'migrations/20261206_v6b_identity_method_witness.sql',
      'migrations/20261206_v6b_replay_account_creation.sql',
      'migrations/20261206_v6b_deletion_proof_witness.sql',
      'migrations/20261206_v6b_deletion_acceptance_witness.sql',
      'migrations/20261207_v6b_deletion_worker_recovery.sql',
      'migrations/20261207_v6b_financial_writer_barrier.sql',
      'migrations/20261207_v6b_contextual_writer_barrier.sql',
      'migrations/20261207_v6b_local_writer_hardening.sql',
      'migrations/20261207_v6b_finance_sql_boundary.sql',
      'migrations/20261207_v6b_identity_sql_boundary.sql',
      'migrations/20261217_v6b_recovery_epoch.sql',
      'migrations/20261217_v6b_recovery_reopen.sql',
      'migrations/20261225_mvp_ofx_imports.sql',
      'migrations/20261231_apple_account_deletion_revocation.sql',
    ]) {
      await pool.query(readFileSync(file, 'utf8'));
    }
    for (const group of runtimeGroups) {
      const login = `${group}_login`;
      await pool.query(
        `CREATE ROLE ${login} LOGIN PASSWORD '${runtimePasswords.get(login)}' IN ROLE lenver_${group}`,
      );
    }
    provisioned = true;
    const deletionWorkerKey = randomBytes(32);
    await pool.query(
      'INSERT INTO public.deletion_worker_evidence_key(key_bytes) VALUES ($1)',
      [deletionWorkerKey],
    );
    const financialWriterKey = randomBytes(32);
    await pool.query(
      'INSERT INTO public.financial_writer_evidence_key(key_bytes) VALUES ($1)',
      [financialWriterKey],
    );
    evidence = createRecoveryWriterFixture(
      deletionWorkerKey,
      financialWriterKey,
    );
    const provenance = await readPostgresRecoveryProvenance(pool);
    const seal = await evidence.append({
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
        '41',
        provenance.sourceGeneration,
        provenance.schemaMarker,
        replayDigest,
        '[]',
        [],
        [],
      ],
    );
    const releaseDigest = digestDocument({
      kind: 'synthetic-jk-epoch-release',
      ...epochBase,
      replayDigest,
      evidenceDigest: seal.digest,
    });
    await pool.query('SELECT public.release_recovery_marker($1,$2,$3,$4,$5)', [
      '41',
      provenance.sourceGeneration,
      provenance.schemaMarker,
      replayDigest,
      releaseDigest,
    ]);
    const recoveryBindingDigest = digestDocument({
      kind: 'synthetic-jk-epoch-binding',
      ...epochBase,
      replayDigest,
      evidenceDigest: seal.digest,
      releaseDigest,
    });
    activeEpoch = {
      ...epochBase,
      replayDigest,
      evidenceDigest: seal.digest,
      recoveryBindingDigest,
      sealSequence: seal.sequence,
      fenceActive: () => true,
    };
    const epochAuthority: RecoveryEpochAuthority = {
      async withCurrent(work) {
        const snapshot = activeEpoch;
        if (!snapshot) throw new Error('Fixture epoch authority unavailable');
        return recoveryEpochContext.run(snapshot, () => work(snapshot));
      },
    };
    const recoveryEpochService = new RecoveryEpochService(
      epochAuthority,
      evidence.evidence,
    );
    const module = await createHistoricalTestingModule({ imports: [AppModule] })
      .overrideProvider(RecoveryWriterEvidenceService)
      .useValue(evidence.evidence)
      .overrideProvider(RECOVERY_EPOCH_AUTHORITY)
      .useValue(epochAuthority)
      .overrideProvider(RecoveryEpochService)
      .useValue(recoveryEpochService)
      .overrideProvider(DeletionWorkerDatabaseService)
      .useFactory({
        factory: () => {
          const service = new DeletionWorkerDatabaseService();
          jest.spyOn(service, 'authority').mockResolvedValue('historical-test');
          return service;
        },
      })
      .compile();
    app = module.createNestApplication({ logger: false });
    (
      app.getHttpAdapter().getInstance() as {
        set(key: string, value: number): void;
      }
    ).set('trust proxy', 1);
    app.useGlobalPipes(
      new ValidationPipe({
        transform: true,
        whitelist: true,
        forbidNonWhitelisted: true,
      }),
    );
    await app.listen(0, '127.0.0.1');
    app.get(DeletionsService).onModuleDestroy();
    passwordHash = await app.get(AuthService).hashPassword(password);
  });

  afterAll(async () => {
    await app?.close();
    await evidence?.close();
    if (provisioned) {
      await pool.query(
        'DROP ROLE finance_login, identity_login, proof_issuer_login, deletion_worker_login',
      );
    }
    await pool?.end();
  });

  beforeEach(async () => {
    await pool.query(`UPDATE public.account_deletion_requests
      SET next_attempt_at = clock_timestamp() + interval '1 day'
      WHERE status <> 'completed'`);
  });

  it('starts the synthetic lane against the authorized TLS target and runtime roles', async () => {
    const envNames = [
      'LENVER_SYNTHETIC_STAGING',
      'LENVER_SYNTHETIC_STAGING_DATABASE_TARGET',
      'LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_TARGET',
      'LENVER_SYNTHETIC_STAGING_DATABASE_ID',
      'LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_ID',
      'LENVER_SYNTHETIC_STAGING_EMAILS',
      'DELETION_WORKER_DATABASE_URL',
    ] as const;
    const original = new Map(envNames.map((name) => [name, process.env[name]]));
    const target = new URL(databaseUrl!);
    target.username = '';
    target.password = '';
    target.searchParams.set('sslmode', 'verify-full');
    process.env.LENVER_SYNTHETIC_STAGING = '1';
    process.env.LENVER_SYNTHETIC_STAGING_DATABASE_TARGET = target.href;
    const productionTarget = new URL(target);
    productionTarget.pathname = '/lenver_no_production_connection_test';
    process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_TARGET =
      productionTarget.href;
    process.env.LENVER_SYNTHETIC_STAGING_DATABASE_ID = 'synthetic-fixture';
    process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_ID =
      'unused-fixture';
    process.env.LENVER_SYNTHETIC_STAGING_EMAILS = 'allowed@example.test';
    const runtimeUrls = [
      'DATABASE_URL',
      'IDENTITY_DATABASE_URL',
      'PROOF_ISSUER_DATABASE_URL',
    ] as const;
    const originalRuntimeUrls = runtimeUrls.map(
      (name) => [name, process.env[name]!] as const,
    );
    for (const [name, value] of originalRuntimeUrls) {
      const url = new URL(value);
      url.searchParams.set('sslmode', 'verify-full');
      process.env[name] = url.href;
    }
    delete process.env.DELETION_WORKER_DATABASE_URL;

    let syntheticApp: INestApplication<App> | undefined;
    try {
      expect(assertSyntheticStagingConfiguration()).toBe(true);
      const module = await createHistoricalTestingModule({
        imports: [AppModule],
      })
        .overrideProvider(RecoveryWriterEvidenceService)
        .useValue(evidence.evidence)
        .compile();
      syntheticApp = module.createNestApplication({ logger: false });
      await syntheticApp.listen(0, '127.0.0.1');

      expect(
        syntheticApp.get(RecoveryAdmissionService).isSyntheticLaneRequested(),
      ).toBe(true);
      const poolSsl = (service: DatabaseService) =>
        (
          service as unknown as {
            pool?: {
              options: {
                ssl?: {
                  rejectUnauthorized?: boolean;
                  checkServerIdentity?: unknown;
                };
              };
            };
          }
        ).pool?.options.ssl;
      const expectVerifiedTls = (service: DatabaseService) => {
        const ssl = poolSsl(service);
        expect(ssl?.rejectUnauthorized).toBe(true);
        expect(typeof ssl?.checkServerIdentity).toBe('function');
      };
      expectVerifiedTls(syntheticApp.get(DatabaseService));
      expectVerifiedTls(syntheticApp.get(IdentityDatabaseService));
      expectVerifiedTls(syntheticApp.get(ProofIssuerDatabaseService));
      await expect(
        syntheticApp.get(DeletionWorkerDatabaseService).getClient(),
      ).rejects.toThrow('Database connection is not configured');
    } finally {
      await syntheticApp?.close();
      for (const [name, value] of originalRuntimeUrls)
        process.env[name] = value;
      for (const [name, value] of original) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });

  async function holder() {
    const userId = randomUUID();
    const email = `${userId}@example.test`;
    await pool.query(
      `INSERT INTO public.users (id, email, password_hash, email_verified_at)
       VALUES ($1, $2, $3, clock_timestamp())`,
      [userId, email, passwordHash],
    );
    const loginResponse = await request(app.getHttpServer())
      .post('/v1/auth/login')
      .set('X-Forwarded-For', `192.0.2.${++ip}`)
      .send({ email, password })
      .expect(200);
    const loginBody = loginResponse.body as { accessToken: string };
    const familyId = app
      .get(AuthService)
      .verifyAccessToken(loginBody.accessToken).familyId;
    const encode = (value: object) =>
      Buffer.from(JSON.stringify(value)).toString('base64url');
    const bearer = (ttl = 900) => {
      const now = Math.floor(Date.now() / 1000);
      const exp = now + ttl;
      const header = encode({ alg: 'HS256', typ: 'JWT' });
      const payload = encode({
        sub: userId,
        iss: issuer,
        aud: issuer,
        iat: now,
        exp,
        jti: randomUUID(),
        auth_method: 'password',
        sid: familyId,
        authority_epoch: activeEpoch?.epoch,
      });
      const message = `${header}.${payload}`;
      const signature = createHmac('sha256', secret)
        .update(message)
        .digest('base64url');
      return { token: `${message}.${signature}`, exp };
    };
    return { userId, familyId, email, bearer };
  }

  function reauthenticate(token: string, requestId: string) {
    return request(app.getHttpServer())
      .post(proofPath)
      .set('Authorization', `Bearer ${token}`)
      .set('X-Forwarded-For', `192.0.2.${++ip}`)
      .send({ requestId, password });
  }

  function accept(
    token: string,
    requestId: string,
    proofId: string,
    lookupProof: string,
  ) {
    return request(app.getHttpServer())
      .post('/v1/deletions')
      .set('Authorization', `Bearer ${token}`)
      .set('X-Forwarded-For', `192.0.2.${++ip}`)
      .set('Idempotency-Key', requestId)
      .set('X-Lenver-Deletion-Proof', lookupProof)
      .send({ requestId, proofId, confirmed: true });
  }

  function status(requestId: string, lookupProof: string) {
    return request(app.getHttpServer())
      .get(`/v1/deletions/${requestId}`)
      .set('X-Lenver-Deletion-Proof', lookupProof);
  }

  it('recovers the same committed proof concurrently without cross-holder reuse', async () => {
    const first = await holder();
    const other = await holder();
    const original = first.bearer();
    const requestId = randomUUID();
    const confirm = jest
      .spyOn(evidence.evidence, 'confirm')
      .mockRejectedValueOnce(new ServiceUnavailableException());
    await reauthenticate(original.token, requestId).expect(503);
    confirm.mockRestore();
    const rows = await pool.query<{ id: string; session_expires_at: Date }>(
      `SELECT id, session_expires_at FROM public.mvp_contextual_authorizations
       WHERE holder = $1 AND family = $2 AND intent = $3`,
      [first.userId, first.familyId, requestId],
    );
    expect(rows.rowCount).toBe(1);
    expect(rows.rows[0].session_expires_at.getTime()).toBe(original.exp * 1000);
    const [left, right, isolated] = await Promise.all([
      reauthenticate(original.token, requestId).expect(201),
      reauthenticate(original.token, requestId).expect(201),
      reauthenticate(other.bearer().token, requestId).expect(201),
    ]);
    expect(left.body).toEqual({ proofId: rows.rows[0].id, expiresIn: 300 });
    expect(right.body).toEqual(left.body);
    expect(isolated.body).not.toEqual(left.body);
    const records = (await evidence.readRecords()).filter((record) =>
      record.operationRef?.startsWith('deletions.reauthenticate:'),
    );
    expect(records.map((record) => record.eventType).sort()).toEqual([
      'EFFECT_COMMITTED',
      'EFFECT_COMMITTED',
      'INTENT_RESERVED',
      'INTENT_RESERVED',
    ]);
    const raw = JSON.stringify(records);
    for (const secretValue of [
      password,
      first.email,
      original.token,
      requestId,
      rows.rows[0].id,
    ]) {
      expect(raw).not.toContain(secretValue);
    }
  });

  it('rolls back rows on insert failure and reuses the original intent on retry', async () => {
    const user = await holder();
    const token = user.bearer().token;
    const requestId = randomUUID();
    const before = (await evidence.readRecords()).length;
    await pool.query(`
      ALTER TABLE public.mvp_contextual_authorizations
      ADD CONSTRAINT synthetic_deletion_proof_reject
      CHECK (intent <> '${requestId}'::uuid) NOT VALID`);
    try {
      await reauthenticate(token, requestId).expect(503);
      const proof = await pool.query(
        'SELECT 1 FROM public.mvp_contextual_authorizations WHERE intent = $1',
        [requestId],
      );
      expect(proof.rowCount).toBe(0);
      const records = (await evidence.readRecords()).slice(before);
      expect(records.map((record) => record.eventType)).toEqual([
        'INTENT_RESERVED',
      ]);
    } finally {
      await pool.query(`
        ALTER TABLE public.mvp_contextual_authorizations
        DROP CONSTRAINT synthetic_deletion_proof_reject`);
    }
    await reauthenticate(token, requestId).expect(201);
    const records = (await evidence.readRecords()).slice(before);
    expect(records.map((record) => record.eventType)).toEqual([
      'INTENT_RESERVED',
      'EFFECT_COMMITTED',
    ]);
    expect(records[0].operationRef).toBe(records[1].operationRef);
  });

  it('allows only the proof issuer to use the scoped witness and denies table reads', async () => {
    const permissions = await pool.query<{
      role: string;
      witness: boolean;
      tableRead: boolean;
      suppressionRefs: boolean;
    }>(`
      SELECT name AS role,
             has_function_privilege(name, 'public.latest_account_deletion_proof(uuid,uuid,text,uuid,text)', 'EXECUTE') AS witness,
             has_any_column_privilege(name, 'public.mvp_contextual_authorizations', 'SELECT') AS "tableRead",
             has_function_privilege(name, 'public.lenver_identity_suppression_refs(uuid,uuid,text)', 'EXECUTE') AS "suppressionRefs"
      FROM unnest(ARRAY['finance_login','identity_login','proof_issuer_login']) AS roles(name)
      ORDER BY name
    `);
    expect(permissions.rows).toEqual([
      {
        role: 'finance_login',
        witness: false,
        tableRead: false,
        suppressionRefs: false,
      },
      {
        role: 'identity_login',
        witness: false,
        tableRead: false,
        suppressionRefs: true,
      },
      {
        role: 'proof_issuer_login',
        witness: true,
        tableRead: false,
        suppressionRefs: true,
      },
    ]);

    const holderA = await holder();
    const holderB = await holder();
    const identityPool = new Pool({
      connectionString: roleUrl('identity_login'),
    });
    const identity = await identityPool.connect();
    try {
      await recoveryEpochContext.run(activeEpoch!, async () => {
        await beginAuthorizedTransaction(identity);
        try {
          const own = await identity.query(
            'SELECT method, value FROM public.lenver_identity_suppression_refs($1, $2, $3)',
            [holderA.userId, holderA.familyId, 'password'],
          );
          expect(own.rows).toEqual([
            { method: 'password', value: holderA.email },
          ]);
          await expect(
            identity.query(
              'SELECT method, value FROM public.lenver_identity_suppression_refs($1, $2, $3)',
              [holderB.userId, holderA.familyId, 'password'],
            ),
          ).rejects.toMatchObject({
            code: '42501',
            constraint: 'lenver_identity_session_required',
          });
        } finally {
          await identity.query('ROLLBACK');
        }
      });
    } finally {
      identity.release();
      await identityPool.end();
    }
  });

  it('issues a fresh proof after the original bearer deadline without extending it', async () => {
    const user = await holder();
    const original = user.bearer(3);
    const requestId = randomUUID();
    const left = await reauthenticate(original.token, requestId).expect(201);
    await new Promise((resolve) =>
      setTimeout(resolve, Math.max(0, original.exp * 1000 - Date.now()) + 50),
    );
    await reauthenticate(original.token, requestId).expect(401);
    const right = await reauthenticate(user.bearer().token, requestId).expect(
      201,
    );
    expect(right.body).not.toEqual(left.body);
    const proof = await pool.query<{ valid: boolean }>(
      `SELECT LEAST(session_expires_at, issued_at + interval '5 minutes')
          > clock_timestamp() AS valid
       FROM public.mvp_contextual_authorizations WHERE holder = $1 AND intent = $2
       ORDER BY issued_at`,
      [user.userId, requestId],
    );
    expect(proof.rows.map((entry) => entry.valid)).toEqual([false, true]);
  });

  it('reads pending confirmation without mutating J/K after the bearer is revoked', async () => {
    const user = await holder();
    const unrelated = await holder();
    const subject = `synthetic-${randomUUID()}`;
    await pool.query(
      `INSERT INTO public.auth_identities (id, user_id, provider, provider_subject)
       VALUES ($1,$2,'apple',$3)`,
      [randomUUID(), user.userId, subject],
    );
    const token = user.bearer().token;
    const requestId = randomUUID();
    const lookupProof = randomBytes(32).toString('base64url');
    const proofId = (await reauthenticate(token, requestId).expect(201)).body
      .proofId as string;
    const record = evidence.evidence.recordDeletionEvent.bind(
      evidence.evidence,
    );
    const confirm = jest
      .spyOn(evidence.evidence, 'recordDeletionEvent')
      .mockImplementation(async (input, client) => {
        if (input.eventType === 'DELETION_ACCEPTED')
          throw new ServiceUnavailableException();
        await record(input, client);
      });
    try {
      await accept(token, requestId, proofId, lookupProof).expect(503);
    } finally {
      confirm.mockRestore();
    }
    const committed = await pool.query<{
      tombstones: number;
      live_sessions: number;
      proof: number;
    }>(
      `SELECT (SELECT count(*)::int FROM public.account_deletion_tombstones WHERE holder_id = $1) AS tombstones,
              (SELECT count(*)::int FROM public.refresh_sessions WHERE user_id = $1 AND revoked_at IS NULL) AS live_sessions,
              (SELECT count(*)::int FROM public.mvp_contextual_authorizations WHERE id = $2) AS proof`,
      [user.userId, proofId],
    );
    expect(committed.rows[0]).toEqual({
      tombstones: 1,
      live_sessions: 0,
      proof: 0,
    });
    await accept(token, requestId, proofId, lookupProof).expect(401);
    await request(app.getHttpServer())
      .get('/v1/auth/session')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);
    await status(requestId, randomBytes(32).toString('base64url')).expect(403);
    await status(randomUUID(), lookupProof).expect(403);
    const beforeStatus = await evidence.readRecords();
    const [left, right] = await Promise.all([
      status(requestId, lookupProof).expect(200),
      status(requestId, lookupProof).expect(200),
    ]);
    await status(randomUUID(), lookupProof).expect(403);
    expect(await evidence.readRecords()).toEqual(beforeStatus);
    // Resolve the pending acceptance explicitly through the independent
    // fixture, so the later cases do not inherit the unresolved barrier.
    const lookupHash = createHash('sha256')
      .update(Buffer.from(lookupProof, 'base64url'))
      .digest('hex');
    const {
      rows: [witness],
    } = await pool.query<DeletionAcceptanceWitness>(
      'SELECT * FROM public.account_deletion_acceptance_witness($1,$2)',
      [requestId, lookupHash],
    );
    const service = app.get<DeletionsService>(DeletionsService);
    await service['confirmAcceptance'](
      witness,
      witness.result as NonNullable<DeletionAcceptanceWitness['result']>,
    );
    await request(app.getHttpServer())
      .get('/v1/auth/session')
      .set('Authorization', `Bearer ${unrelated.bearer().token}`)
      .expect(200);
    await request(app.getHttpServer())
      .post('/v1/auth/register')
      .set('X-Forwarded-For', `192.0.2.${++ip}`)
      .send({ email: user.email, password })
      .expect(403);
    await request(app.getHttpServer())
      .post('/v1/auth/login')
      .set('X-Forwarded-For', `192.0.2.${++ip}`)
      .send({ email: user.email, password })
      .expect(403);
    expect(left.body).toMatchObject({
      requestId,
      status: 'accepted',
      providerStatus: 'pending',
    });
    expect(right.body).toEqual(left.body);
    const operationRef = evidence.evidence.operationReference(
      'deletions.accept',
      [user.userId, requestId],
    );
    const records = (await evidence.readRecords()).filter(
      (event) => event.operationRef === operationRef,
    );
    expect(records.map((event) => event.eventType)).toEqual([
      'DELETION_REQUEST_PREPARED',
      'DELETION_IDENTITY_PREPARED',
      'DELETION_IDENTITY_PREPARED',
      'DELETION_ACCEPTED',
      'SESSION_REVOKED',
      'IDENTITY_SUPPRESSED',
      'IDENTITY_SUPPRESSED',
    ]);
    const raw = JSON.stringify(records);
    for (const value of [
      subject,
      user.email,
      lookupProof,
      requestId,
      proofId,
    ]) {
      expect(raw).not.toContain(value);
    }
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await expect(
        evidence.evidence.assertIdentityNotSuppressed(client, [
          { method: 'password', value: user.email.toUpperCase() },
        ]),
      ).rejects.toMatchObject({ status: 403 });
      await expect(
        evidence.evidence.assertIdentityNotSuppressed(client, [
          { method: 'apple', value: subject },
        ]),
      ).rejects.toMatchObject({ status: 403 });
      await expect(
        evidence.evidence.assertIdentityNotSuppressed(client, [
          { method: 'password', value: unrelated.email },
        ]),
      ).resolves.toBeUndefined();
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
  });

  it('rolls back the proof consumption and revocation if acceptance cannot commit', async () => {
    const user = await holder();
    const token = user.bearer().token;
    const requestId = randomUUID();
    const lookupProof = randomBytes(32).toString('base64url');
    const proofId = (await reauthenticate(token, requestId).expect(201)).body
      .proofId as string;
    await pool.query(`
      ALTER TABLE public.account_deletion_tombstones ADD CONSTRAINT synthetic_deletion_tombstone_reject
        CHECK (request_id <> '${requestId}'::uuid) NOT VALID
    `);
    try {
      await accept(token, requestId, proofId, lookupProof).expect(503);
      await status(requestId, lookupProof).expect(403);
      const untouched = await pool.query<{
        live_sessions: number;
        proof: number;
        requests: number;
      }>(
        `SELECT (SELECT count(*)::int FROM public.refresh_sessions WHERE user_id = $1 AND revoked_at IS NULL) AS live_sessions,
                (SELECT count(*)::int FROM public.mvp_contextual_authorizations WHERE id = $2) AS proof,
                (SELECT count(*)::int FROM public.account_deletion_requests WHERE request_id = $3) AS requests`,
        [user.userId, proofId, requestId],
      );
      expect(untouched.rows[0]).toEqual({
        live_sessions: 1,
        proof: 1,
        requests: 0,
      });
      const operationRef = evidence.evidence.operationReference(
        'deletions.accept',
        [user.userId, requestId],
      );
      const pending = (await evidence.readRecords()).filter(
        (event) => event.operationRef === operationRef,
      );
      expect(pending.map((event) => event.eventType)).toEqual([
        'DELETION_REQUEST_PREPARED',
        'DELETION_IDENTITY_PREPARED',
      ]);
      await request(app.getHttpServer())
        .get('/v1/auth/session')
        .set('Authorization', `Bearer ${token}`)
        .expect(403);
    } finally {
      await pool.query(
        'ALTER TABLE public.account_deletion_tombstones DROP CONSTRAINT synthetic_deletion_tombstone_reject',
      );
    }
    await accept(token, requestId, proofId, lookupProof).expect(202);
  });

  it('keeps deletion workers closed when the epoch authority is unavailable', async () => {
    const user = await holder();
    const requestId = randomUUID();
    const token = user.bearer().token;
    const proofId = (
      (await reauthenticate(token, requestId).expect(201)).body as {
        proofId: string;
      }
    ).proofId;
    await accept(
      token,
      requestId,
      proofId,
      randomBytes(32).toString('base64url'),
    ).expect(202);

    const worker = app.get<DeletionsService>(DeletionsService) as unknown as {
      processOne(): Promise<void>;
    };
    const authorizedEpoch = activeEpoch;
    activeEpoch = undefined;
    try {
      await worker.processOne();
      const withoutAuthority = await pool.query<{
        status: string;
        data_status: string;
        attempts: number;
      }>(
        'SELECT status, data_status, attempts FROM public.account_deletion_requests WHERE request_id = $1',
        [requestId],
      );
      expect(withoutAuthority.rows).toEqual([
        { status: 'accepted', data_status: 'pending', attempts: 0 },
      ]);
      expect(
        (await evidence.readRecords()).some(
          (record) =>
            record.operationRef ===
              evidence.evidence.operationReference('deletions.accept', [
                user.userId,
                requestId,
              ]) && record.eventType === 'DELETION_PURGE_PREPARED',
        ),
      ).toBe(false);
    } finally {
      activeEpoch = authorizedEpoch;
    }
  });

  it('coordinates holder deletion with imported and manually linked OFX movements', async () => {
    const user = await holder();
    const token = user.bearer().token;
    const postAs = (path: string, key = randomUUID()) =>
      request(app.getHttpServer())
        .post(path)
        .set('Authorization', `Bearer ${token}`)
        .set('X-Forwarded-For', `192.0.2.${++ip}`)
        .set('Idempotency-Key', key);

    const openingKey = randomUUID();
    const opening = {
      baseMinor: '10000',
      coverageStart: '2026-01-01T00:00:00Z',
      referenceZone: 'UTC',
    };
    await postAs('/mvp/account/reserve', openingKey).send(opening).expect(200);
    const opened = await postAs('/mvp/account', openingKey)
      .send(opening)
      .expect(201);
    const accountId = opened.body.account.id as string;

    const manualKey = randomUUID();
    const manual = {
      accountId,
      type: 'expense',
      amountMinor: '500',
      currency: 'BRL',
      description: 'Synthetic movement for OFX link',
      occurredAt: '2026-01-03T12:00:00Z',
      clientMutationId: randomUUID(),
      expectedRevision: '1',
    };
    await postAs('/mvp/transactions/reserve', manualKey)
      .send(manual)
      .expect(200);
    const manualReceipt = await postAs('/mvp/transactions', manualKey)
      .send(manual)
      .expect(201);

    const ofx = `<?xml version="1.0" encoding="UTF-8"?>
      <OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>
      <CURDEF>BRL</CURDEF><BANKACCTFROM><BANKID>DELETE-SYNTHETIC-BANK</BANKID>
      <ACCTID>DELETE-SYNTHETIC-ACCOUNT</ACCTID><ACCTTYPE>CHECKING</ACCTTYPE></BANKACCTFROM>
      <BANKTRANLIST>
        <STMTTRN><TRNTYPE>DEBIT</TRNTYPE><DTPOSTED>20260103</DTPOSTED>
          <TRNAMT>-5.00</TRNAMT><FITID>DELETE-SYNTHETIC-LINK</FITID><NAME>Linked synthetic</NAME></STMTTRN>
        <STMTTRN><TRNTYPE>CREDIT</TRNTYPE><DTPOSTED>20260104</DTPOSTED>
          <TRNAMT>2.50</TRNAMT><FITID>DELETE-SYNTHETIC-IMPORT</FITID><NAME>Imported synthetic</NAME></STMTTRN>
      </BANKTRANLIST><LEDGERBAL><BALAMT>100.00</BALAMT></LEDGERBAL>
      </STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>`;
    const input = { accountId, ofx };
    const preview = await postAs('/mvp/ofx-imports/preview')
      .send(input)
      .expect(200);
    expect(preview.body.items[0].candidates).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ id: manualReceipt.body.id }),
      ]),
    );
    const importKey = randomUUID();
    const imported = await postAs('/mvp/ofx-imports/confirm', importKey)
      .send({
        ...input,
        previewToken: preview.body.previewToken,
        decisions: [
          {
            row: 1,
            action: 'link',
            movementId: manualReceipt.body.id,
          },
          { row: 2, action: 'import' },
        ],
      })
      .expect(200);
    expect(
      imported.body.items.map((item: { status: string }) => item.status),
    ).toEqual(['linked', 'imported']);
    expect(imported.body.items[0].movementId).toBe(manualReceipt.body.id);

    const beforeDeletion = await pool.query<{
      movements: number;
      identities: number;
      sources: number;
    }>(
      `SELECT (SELECT count(*)::int FROM public.transactions WHERE user_id=$1) AS movements,
              (SELECT count(*)::int FROM public.mvp_ofx_identities WHERE user_id=$1) AS identities,
              (SELECT count(*)::int FROM public.mvp_ofx_sources WHERE user_id=$1) AS sources`,
      [user.userId],
    );
    expect(beforeDeletion.rows[0]).toEqual({
      movements: 2,
      identities: 2,
      sources: 1,
    });

    const requestId = randomUUID();
    const lookupProof = randomBytes(32).toString('base64url');
    const proofId = (await reauthenticate(token, requestId).expect(201)).body
      .proofId as string;
    await accept(token, requestId, proofId, lookupProof).expect(202);

    const admission = app.get(RecoveryAdmissionService);
    const coverage = jest
      .spyOn(admission, 'isWriterCovered')
      .mockImplementation(async (writer) => writer === 'deletions.worker');
    try {
      const worker = app.get(DeletionsService) as unknown as {
        processOne(): Promise<void>;
      };
      await worker.processOne();
    } finally {
      coverage.mockRestore();
    }

    const witness = await pool.query<{
      status: string;
      data_status: string;
      holder_present: boolean;
      remaining_data: number;
      tombstone_completed: boolean;
    }>(
      `SELECT status, data_status, holder_present, remaining_data::int,
              tombstone_completed
       FROM public.account_deletion_worker_witness($1)`,
      [requestId],
    );
    expect(witness.rows).toEqual([
      {
        status: 'completed',
        data_status: 'complete',
        holder_present: false,
        remaining_data: 0,
        tombstone_completed: true,
      },
    ]);
    const remaining = await pool.query<{
      movements: number;
      identities: number;
      sources: number;
      receipts: number;
      intents: number;
    }>(
      `SELECT (SELECT count(*)::int FROM public.transactions WHERE user_id=$1) AS movements,
              (SELECT count(*)::int FROM public.mvp_ofx_identities WHERE user_id=$1) AS identities,
              (SELECT count(*)::int FROM public.mvp_ofx_sources WHERE user_id=$1) AS sources,
              (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id=$1) AS receipts,
              (SELECT count(*)::int FROM public.mvp_write_intents WHERE holder=$1) AS intents`,
      [user.userId],
    );
    expect(remaining.rows[0]).toEqual({
      movements: 0,
      identities: 0,
      sources: 0,
      receipts: 0,
      intents: 0,
    });
  });

  it('rejects worker steps without a current attestation for the same transaction and scope', async () => {
    const user = await holder();
    const requestId = randomUUID();
    const token = user.bearer().token;
    const proofId = (await reauthenticate(token, requestId).expect(201)).body
      .proofId as string;
    await accept(
      token,
      requestId,
      proofId,
      randomBytes(32).toString('base64url'),
    ).expect(202);

    const worker = app.get(DeletionWorkerDatabaseService);
    const { rows: workerIdentity } = await worker.query<{
      session_user: string;
    }>('SELECT session_user');
    expect(workerIdentity).toEqual([{ session_user: 'deletion_worker_login' }]);
    const stepSql =
      'SELECT public.apply_account_deletion_worker_step($1,$2,$3,$4,$5,$6,$7)';
    const untrusted = [
      requestId,
      user.userId,
      'purge',
      null,
      Date.now() + 15_000,
      '0'.repeat(64),
      Buffer.alloc(32),
    ];
    await expect(worker.query(stepSql, untrusted)).rejects.toMatchObject({
      code: '42501',
    });
    const client = await worker.getClient();
    try {
      await client.query('BEGIN');
      const {
        rows: [{ binding }],
      } = await client.query<{ binding: string }>(
        `SELECT concat_ws('|', current_database(),
          extract(epoch FROM pg_postmaster_start_time())::text,
          pg_backend_pid(), pg_current_xact_id()) AS binding`,
      );
      await expect(
        evidence.evidence.authorizeDeletionWorkerStep(
          binding,
          requestId,
          user.userId,
          'confirm_purge',
        ),
      ).rejects.toBeInstanceOf(ServiceUnavailableException);
      await expect(
        evidence.evidence.authorizeDeletionWorkerStep(
          binding,
          requestId,
          user.userId,
          'purge',
        ),
      ).rejects.toBeInstanceOf(ServiceUnavailableException);
      await expect(worker.query(stepSql, untrusted)).rejects.toMatchObject({
        code: '42501',
      });
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
    const {
      rows: [result],
    } = await pool.query(
      'SELECT status, data_status, attempts FROM public.account_deletion_requests WHERE request_id = $1',
      [requestId],
    );
    expect(result).toEqual({
      status: 'accepted',
      data_status: 'pending',
      attempts: 0,
    });
    const operationRef = evidence.evidence.operationReference(
      'deletions.accept',
      [user.userId, requestId],
    );
    expect(
      (await evidence.readRecords()).some(
        (record) =>
          record.operationRef === operationRef &&
          record.eventType === 'DELETION_PURGE_PREPARED',
      ),
    ).toBe(false);
  });

  it('proves local purge before response and expires only definitive lookup status', async () => {
    const blocked = await holder();
    const blockedToken = blocked.bearer().token;
    const blockedRequestId = randomUUID();
    const blockedLookup = randomBytes(32).toString('base64url');
    const blockedProof = (
      await reauthenticate(blockedToken, blockedRequestId).expect(201)
    ).body.proofId as string;
    const record = evidence.evidence.recordDeletionEvent.bind(
      evidence.evidence,
    );
    const interrupted = jest
      .spyOn(evidence.evidence, 'recordDeletionEvent')
      .mockImplementation(async (input, client) => {
        if (input.eventType === 'SESSION_REVOKED')
          throw new ServiceUnavailableException();
        await record(input, client);
      });
    try {
      await accept(
        blockedToken,
        blockedRequestId,
        blockedProof,
        blockedLookup,
      ).expect(503);
    } finally {
      interrupted.mockRestore();
    }

    const user = await holder();
    const token = user.bearer().token;
    const requestId = randomUUID();
    const lookupProof = randomBytes(32).toString('base64url');
    const proofId = (await reauthenticate(token, requestId).expect(201)).body
      .proofId as string;
    await accept(token, requestId, proofId, lookupProof).expect(202);

    const worker = app.get(DeletionsService);
    worker.onModuleDestroy();
    const admission = app.get(RecoveryAdmissionService);
    const covered = jest
      .spyOn(admission, 'isWriterCovered')
      .mockImplementation(
        async (writer) =>
          writer === 'deletions.worker' || writer === 'deletions.status-expiry',
      );
    const runWorker = () =>
      (worker as unknown as { processOne: () => Promise<void> }).processOne();
    const concurrentWorker = new DeletionsService(
      app.get(IdentityDatabaseService),
      app.get(ProofIssuerDatabaseService),
      app.get(AuthService),
      admission,
      evidence.evidence,
      app.get(DeletionWorkerDatabaseService),
      app.get(RecoveryEpochService),
    );
    const runConcurrentWorker = () =>
      (
        concurrentWorker as unknown as { processOne: () => Promise<void> }
      ).processOne();
    try {
      const blocker = await pool.connect();
      let workers: Promise<unknown> | undefined;
      try {
        await blocker.query('BEGIN');
        await blocker.query(
          'SELECT 1 FROM public.account_deletion_tombstones WHERE request_id = $1 FOR UPDATE',
          [requestId],
        );
        workers = Promise.all([runWorker(), runConcurrentWorker()]);
        const deadline = Date.now() + 5_000;
        let waiting = 0;
        do {
          const activity = await pool.query<{ count: number }>(
            `SELECT count(*)::int AS count FROM pg_stat_activity
             WHERE usename = 'deletion_worker_login' AND wait_event_type = 'Lock'
               AND query LIKE 'SELECT public.apply_account_deletion_worker_step%'`,
          );
          waiting = activity.rows[0].count;
          if (waiting < 2)
            await new Promise((resolve) => setTimeout(resolve, 25));
        } while (waiting < 2 && Date.now() < deadline);
        expect(waiting).toBe(2);
      } finally {
        await blocker.query('ROLLBACK');
        blocker.release();
        await workers;
      }
      const blockedState = await pool.query(
        'SELECT data_status FROM public.account_deletion_requests WHERE request_id = $1',
        [blockedRequestId],
      );
      expect(blockedState.rows).toEqual([{ data_status: 'pending' }]);
      const blockedOperation = evidence.evidence.operationReference(
        'deletions.accept',
        [blocked.userId, blockedRequestId],
      );
      expect(
        (await evidence.readRecords()).some(
          (record) =>
            record.operationRef === blockedOperation &&
            record.eventType === 'DELETION_PURGE_PREPARED',
        ),
      ).toBe(false);
      const witness = await pool.query(
        'SELECT * FROM public.account_deletion_worker_witness($1)',
        [requestId],
      );
      expect(witness.rows[0]).toMatchObject({
        holder_id: user.userId,
        provider_required: false,
        data_status: 'complete',
        provider_status: 'not_applicable',
        status: 'completed',
        holder_present: false,
        live_sessions: '0',
        remaining_data: '0',
        tombstone_completed: true,
      });
      const acceptanceRef = evidence.evidence.operationReference(
        'deletions.accept',
        [user.userId, requestId],
      );
      const workerEvents = (await evidence.readRecords()).filter(
        (event) => event.operationRef === acceptanceRef,
      );
      expect(workerEvents.map((event) => event.eventType)).toContain(
        'DELETION_PURGE_PREPARED',
      );
      expect(workerEvents.map((event) => event.eventType)).toContain(
        'DELETION_DATA_PURGED',
      );
      expect(
        workerEvents.filter(
          (event) => event.eventType === 'DELETION_DATA_PURGED',
        ),
      ).toHaveLength(1);
      const attempts = await pool.query<{ attempts: number }>(
        'SELECT attempts FROM public.account_deletion_requests WHERE request_id = $1',
        [requestId],
      );
      expect(attempts.rows[0].attempts).toBe(1);

      const terminalAt = new Date(Date.now() - 31 * 24 * 60 * 60 * 1000);
      await pool.query(
        'UPDATE public.account_deletion_requests SET terminal_at = $1 WHERE request_id = $2',
        [terminalAt, requestId],
      );
      const appendEvent = evidence.evidence.recordDeletionEvent.bind(
        evidence.evidence,
      );
      let loseExpiryAcknowledgement = true;
      const expirySpy = jest
        .spyOn(evidence.evidence, 'recordDeletionEvent')
        .mockImplementation(async (event) => {
          await appendEvent(event);
          if (
            event.eventType === 'DELETION_STATUS_EXPIRED' &&
            loseExpiryAcknowledgement
          ) {
            loseExpiryAcknowledgement = false;
            throw new Error('synthetic lost post-commit acknowledgement');
          }
        });
      await runWorker();
      const statusRow = await pool.query(
        'SELECT 1 FROM public.account_deletion_requests WHERE request_id = $1',
        [requestId],
      );
      const tombstone = await pool.query(
        'SELECT 1 FROM public.account_deletion_tombstones WHERE request_id = $1',
        [requestId],
      );
      expect(statusRow.rowCount).toBe(0);
      expect(tombstone.rowCount).toBe(1);
      const pendingExpiry = await pool.query<{
        status_expired_at: Date;
        status_expiry_recorded_at: Date | null;
      }>(
        'SELECT status_expired_at, status_expiry_recorded_at FROM public.account_deletion_tombstones WHERE request_id = $1',
        [requestId],
      );
      expect(pendingExpiry.rows[0].status_expired_at).not.toBeNull();
      expect(pendingExpiry.rows[0].status_expiry_recorded_at).toBeNull();
      await runWorker();
      expirySpy.mockRestore();
      const acknowledgedExpiry = await pool.query<{
        status_expiry_recorded_at: Date | null;
      }>(
        'SELECT status_expiry_recorded_at FROM public.account_deletion_tombstones WHERE request_id = $1',
        [requestId],
      );
      expect(
        acknowledgedExpiry.rows[0].status_expiry_recorded_at,
      ).not.toBeNull();
      const expiryRef = evidence.evidence.operationReference(
        'deletions.status_expiry',
        [user.userId, requestId, terminalAt.toISOString()],
      );
      const expiryEvents = (await evidence.readRecords()).filter(
        (event) => event.operationRef === expiryRef,
      );
      expect(expiryEvents.map((event) => event.eventType)).toEqual([
        'DELETION_STATUS_EXPIRY_PREPARED',
        'DELETION_STATUS_EXPIRED',
      ]);
      await status(requestId, lookupProof).expect(403);
    } finally {
      jest.restoreAllMocks();
      covered.mockRestore();
    }
  });

  it.each([['revoked'], ['no_credential'], ['unconfirmed']] as const)(
    'projects Apple outcome %s with sealed evidence and token disposal',
    async (expected) => {
      const user = await holder();
      const requestId = randomUUID();
      const lookupProof = randomBytes(32).toString('base64url');
      const identityId = randomUUID();
      const providerCiphertext =
        expected === 'no_credential'
          ? null
          : app
              .get(AppleRefreshTokenCipherService)
              .encrypt('synthetic-refresh', identityId);
      await pool.query(
        `INSERT INTO public.auth_identities
        (id, user_id, provider, provider_subject, provider_refresh_token_ciphertext)
       VALUES ($1, $2, 'apple', $3, $4)`,
        [identityId, user.userId, `apple:${user.userId}`, providerCiphertext],
      );
      const token = user.bearer().token;
      const proofId = (await reauthenticate(token, requestId).expect(201)).body
        .proofId as string;
      await accept(token, requestId, proofId, lookupProof).expect(202);

      const env = {
        clientId: process.env.APPLE_CLIENT_ID,
        appleEnvironment: process.env.LENVER_APPLE_ENVIRONMENT,
      };
      process.env.APPLE_CLIENT_ID = 'com.ferrari.lenver.staging';
      process.env.LENVER_APPLE_ENVIRONMENT = 'staging';
      const worker = app.get(DeletionsService) as unknown as {
        processOne(): Promise<void>;
      };
      const providerWorker = app.get(AppleDeletionRevocationService);
      const issue = jest.spyOn(
        app.get(AppleTokenService),
        'revokeStagingRefreshToken',
      );
      const admission = jest
        .spyOn(app.get(RecoveryAdmissionService), 'isWriterCovered')
        .mockImplementation(async (writer) => writer === 'deletions.worker');
      const runProvider = () =>
        recoveryEpochContext.run(activeEpoch!, () =>
          providerWorker.processDue(),
        );
      const makeDue = () =>
        pool.query(
          'UPDATE public.account_deletion_requests SET next_attempt_at = clock_timestamp() WHERE request_id = $1',
          [requestId],
        );
      const readState = async () =>
        (await status(requestId, lookupProof).expect(200)).body;
      try {
        await worker.processOne();
        expect(await readState()).toMatchObject({
          dataStatus: 'complete',
          providerStatus: 'pending',
        });
        const {
          rows: [{ environment }],
        } = await pool.query<{ environment: string }>(
          'SELECT public.lenver_contextual_environment() AS environment',
        );
        await providerWorker.assertConfigured(environment);
        if (expected === 'revoked') {
          issue
            .mockResolvedValueOnce('temporary_failure')
            .mockResolvedValueOnce('indeterminate')
            .mockResolvedValueOnce('revoked');
          await runProvider();
          expect(await readState()).toMatchObject({
            status: 'partial',
            providerStatus: 'temporary_failure',
          });
          await runProvider();
          expect(issue).toHaveBeenCalledTimes(1);
          await makeDue();
          await runProvider();
          expect(await readState()).toMatchObject({
            status: 'partial',
            providerStatus: 'indeterminate',
          });
          await makeDue();

          // Interrupt after independent publication and before projecting to SQL.
          const evidenceService = evidence.evidence;
          const authorize =
            evidenceService.authorizeDeletionWorkerStep.bind(evidenceService);
          const interrupted = jest
            .spyOn(evidenceService, 'authorizeDeletionWorkerStep')
            .mockImplementation(async (...args) => {
              if (args[3] === 'apple_revoked')
                throw new Error('interrupted before projection');
              return authorize(...args);
            });
          try {
            await expect(runProvider()).rejects.toThrow(
              'interrupted before projection',
            );
          } finally {
            interrupted.mockRestore();
          }
          expect(await readState()).toMatchObject({
            status: 'partial',
            providerStatus: 'indeterminate',
          });
        } else if (expected === 'unconfirmed') {
          issue.mockResolvedValue('temporary_failure');
          await runProvider();
          // Simulate a purge acknowledged more than 24 hours ago.
          await pool.query(
            "UPDATE public.account_deletion_tombstones SET purge_evidence_recorded_at = clock_timestamp() - interval '25 hours' WHERE request_id = $1",
            [requestId],
          );
        }
        await Promise.all([runProvider(), runProvider()]);
        const response = await readState();
        expect(response).toMatchObject({
          status: 'completed',
          dataStatus: 'complete',
          providerStatus: expected,
        });
        expect(issue).toHaveBeenCalledTimes(
          expected === 'revoked' ? 3 : expected === 'unconfirmed' ? 1 : 0,
        );
        const result = await pool.query(
          `SELECT r.provider_refresh_token_ciphertext IS NULL AND r.provider_refresh_token_identity_id IS NULL AS discarded,
                t.apple_provider_status, t.apple_provider_event_digest
           FROM public.account_deletion_requests r JOIN public.account_deletion_tombstones t USING (request_id)
          WHERE r.request_id = $1`,
          [requestId],
        );
        const ref = evidence.evidence.operationReference('deletions.accept', [
          user.userId,
          requestId,
        ]);
        const events = (await evidence.readRecords()).filter(
          (event) =>
            event.operationRef === ref &&
            [
              'DELETION_APPLE_REVOKED',
              'DELETION_APPLE_NO_CREDENTIAL',
              'DELETION_APPLE_UNCONFIRMED',
            ].includes(event.eventType),
        );
        expect(events).toHaveLength(1);
        expect(events[0].eventType).toBe(
          `DELETION_APPLE_${expected.toUpperCase()}`,
        );
        expect(result.rows[0]).toEqual({
          discarded: true,
          apple_provider_status: expected,
          apple_provider_event_digest: events[0].digest,
        });
        await runProvider();
        expect(issue).toHaveBeenCalledTimes(
          expected === 'revoked' ? 3 : expected === 'unconfirmed' ? 1 : 0,
        );

        const snapshotClient = await pool.connect();
        const snapshot = await (async () => {
          try {
            await snapshotClient.query(
              "BEGIN READ ONLY; SET LOCAL TIME ZONE 'UTC'",
            );
            const { rows } = await snapshotClient.query<RecoverySnapshotRow>(
              `SELECT 'account_deletion_requests' AS dataset, 'request' AS "rowRef",
                t.holder_id AS holder, (to_jsonb(r) - ARRAY['lookup_proof_hash', 'provider_refresh_token_ciphertext'])
                  || jsonb_build_object('provider_refresh_token_ciphertext_present', false) AS data
           FROM public.account_deletion_requests r JOIN public.account_deletion_tombstones t USING (request_id)
          WHERE r.request_id = $1
         UNION ALL
         SELECT 'account_deletion_tombstones', 'tombstone', t.holder_id, to_jsonb(t)
           FROM public.account_deletion_tombstones t WHERE t.request_id = $1`,
              [requestId],
            );
            await snapshotClient.query('COMMIT');
            return rows;
          } finally {
            snapshotClient.release();
          }
        })();
        const records = (await evidence.readRecords()).filter(
          (event) => event.operationRef === ref,
        );
        const project = (rows: RecoverySnapshotRow[]) =>
          linkRecoveryEvents(records, rows, evidence.referenceKey, new Map());
        expect(project(snapshot)).toEqual(
          records.map((event) =>
            expect.objectContaining({
              eventId: event.eventId,
              state: 'PRESERVED',
            }),
          ),
        );
        const stale = snapshot.map((row) =>
          row.dataset === 'account_deletion_requests'
            ? {
                ...row,
                data: {
                  ...row.data,
                  status: 'partial',
                  provider_status: 'indeterminate',
                  terminal_at: null,
                },
              }
            : {
                ...row,
                data: {
                  ...row.data,
                  apple_provider_status: null,
                  apple_provider_terminal_at: null,
                  apple_provider_event_digest: null,
                  apple_provider_had_credential: null,
                },
              },
        );
        expect(
          project(stale).find((event) => event.eventId === events[0].eventId)
            ?.state,
        ).toBe('INCONCLUSIVE');
      } finally {
        issue.mockRestore();
        admission.mockRestore();
        if (env.clientId === undefined) delete process.env.APPLE_CLIENT_ID;
        else process.env.APPLE_CLIENT_ID = env.clientId;
        if (env.appleEnvironment === undefined)
          delete process.env.LENVER_APPLE_ENVIRONMENT;
        else process.env.LENVER_APPLE_ENVIRONMENT = env.appleEnvironment;
      }
    },
  );

  it('purges Apple data locally while retaining encrypted revocation evidence as pending', async () => {
    const user = await holder();
    const requestId = randomUUID();
    const lookupProof = randomBytes(32).toString('base64url');
    const identityId = randomUUID();
    const cipher = app.get(AppleRefreshTokenCipherService);
    const refreshToken = 'synthetic-apple-revocation-token';
    const providerCiphertext = cipher.encrypt(refreshToken, identityId);
    await pool.query(
      `INSERT INTO public.auth_identities
         (id, user_id, provider, provider_subject, provider_refresh_token_ciphertext, last_provider_validation_at)
       VALUES ($1, $2, 'apple', $3, $4, clock_timestamp())`,
      [identityId, user.userId, `apple:${user.userId}`, providerCiphertext],
    );
    const token = user.bearer().token;
    const proofId = (await reauthenticate(token, requestId).expect(201)).body
      .proofId as string;
    await accept(token, requestId, proofId, lookupProof).expect(202);

    const worker = app.get(DeletionsService);
    worker.onModuleDestroy();
    const admission = app.get(RecoveryAdmissionService);
    const covered = jest
      .spyOn(admission, 'isWriterCovered')
      .mockImplementation(async (writer) => writer === 'deletions.worker');
    try {
      await (
        worker as unknown as { processOne: () => Promise<void> }
      ).processOne();
      const result = await pool.query<{
        status: string;
        data_status: string;
        provider_status: string;
        provider_refresh_token_ciphertext: string;
        provider_refresh_token_identity_id: string;
        terminal_at: Date | null;
      }>(
        `SELECT status, data_status, provider_status, provider_refresh_token_ciphertext,
                provider_refresh_token_identity_id, terminal_at
         FROM public.account_deletion_requests WHERE request_id = $1`,
        [requestId],
      );
      const { provider_refresh_token_ciphertext: envelope, ...state } =
        result.rows[0];
      expect(state).toEqual({
        status: 'partial',
        data_status: 'complete',
        provider_status: 'pending',
        provider_refresh_token_identity_id: identityId,
        terminal_at: null,
      });
      expect(envelope === providerCiphertext).toBe(true);
      expect(
        cipher.decrypt(envelope, state.provider_refresh_token_identity_id) ===
          refreshToken,
      ).toBe(true);
      const witness = await pool.query(
        'SELECT * FROM public.account_deletion_worker_witness($1)',
        [requestId],
      );
      expect(witness.rows[0]).toMatchObject({
        provider_required: true,
        provider_evidence_preserved: true,
        holder_present: false,
        live_sessions: '0',
        remaining_data: '0',
        tombstone_completed: true,
      });
      expect(
        (
          await pool.query(
            'SELECT 1 FROM public.auth_identities WHERE user_id = $1',
            [user.userId],
          )
        ).rowCount,
      ).toBe(0);
      expect(
        (
          await pool.query(
            'SELECT 1 FROM public.refresh_sessions WHERE user_id = $1',
            [user.userId],
          )
        ).rowCount,
      ).toBe(0);
      await status(requestId, lookupProof)
        .expect(200)
        .expect(({ body }) => {
          expect(body).toMatchObject({
            status: 'partial',
            dataStatus: 'complete',
            providerStatus: 'pending',
          });
          expect(JSON.stringify(body)).not.toContain(providerCiphertext);
        });
      const events = (await evidence.readRecords()).filter(
        (event) =>
          event.operationRef ===
          evidence.evidence.operationReference('deletions.accept', [
            user.userId,
            requestId,
          ]),
      );
      expect(events.map(({ eventType }) => eventType)).toContain(
        'DELETION_DATA_PURGED',
      );
      expect(
        events.some(({ eventType }) => eventType.includes('PROVIDER_REVOKED')),
      ).toBe(false);
    } finally {
      covered.mockRestore();
    }
  });

  it('retries J/K confirmation after local purge commit without repeating the effect', async () => {
    const user = await holder();
    const requestId = randomUUID();
    const lookupProof = randomBytes(32).toString('base64url');
    const token = user.bearer().token;
    const proofId = (await reauthenticate(token, requestId).expect(201)).body
      .proofId as string;
    await accept(token, requestId, proofId, lookupProof).expect(202);

    const worker = app.get(DeletionsService);
    worker.onModuleDestroy();
    const admission = app.get(RecoveryAdmissionService);
    const covered = jest
      .spyOn(admission, 'isWriterCovered')
      .mockImplementation(async (writer) => writer === 'deletions.worker');
    const appendEvent = evidence.evidence.recordDeletionEvent.bind(
      evidence.evidence,
    );
    let loseAcknowledgement = true;
    const append = jest
      .spyOn(evidence.evidence, 'recordDeletionEvent')
      .mockImplementation(async (event) => {
        await appendEvent(event);
        if (event.eventType === 'DELETION_DATA_PURGED' && loseAcknowledgement) {
          loseAcknowledgement = false;
          throw new Error('synthetic lost post-commit acknowledgement');
        }
      });
    const runWorker = () =>
      (worker as unknown as { processOne: () => Promise<void> }).processOne();
    try {
      await runWorker();
      const pending = await pool.query<{ status: string; data_status: string }>(
        'SELECT status, data_status FROM public.account_deletion_requests WHERE request_id = $1',
        [requestId],
      );
      expect(pending.rows[0]).toEqual({
        status: 'processing',
        data_status: 'complete',
      });
      await runWorker();
      const completed = await pool.query<{ status: string; attempts: number }>(
        'SELECT status, attempts FROM public.account_deletion_requests WHERE request_id = $1',
        [requestId],
      );
      expect(completed.rows[0]).toEqual({ status: 'completed', attempts: 1 });
      const operationRef = evidence.evidence.operationReference(
        'deletions.accept',
        [user.userId, requestId],
      );
      const events = (await evidence.readRecords()).filter(
        (event) =>
          event.operationRef === operationRef &&
          event.eventType === 'DELETION_DATA_PURGED',
      );
      expect(events).toHaveLength(1);
      expect(
        (
          await pool.query('SELECT 1 FROM public.users WHERE id = $1', [
            user.userId,
          ])
        ).rowCount,
      ).toBe(0);
    } finally {
      append.mockRestore();
      covered.mockRestore();
    }
  });
});
