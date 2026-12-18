import {
  beginAuthorizedTransaction,
  recoveryEpochContext,
} from '../src/common/database/recovery-epoch-context';
import { createCustodyFixture } from '../src/modules/recovery/recovery-custody.spec-helper';
import { REQUIRED_RECOVERY_WRITER_DIGEST } from '../src/modules/recovery/recovery-writers';
import { type INestApplication, ValidationPipe } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Pool, type PoolClient } from 'pg';
import request from 'supertest';
import type { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import { DatabaseService } from '../src/common/database/database.service';
import type { RecoveryEpoch } from '../src/common/database/recovery-epoch-context';
import { AuthService } from '../src/modules/auth/auth.service';
import { DeletionsService } from '../src/modules/deletions/deletions.service';
import {
  RecoveryAdmissionService,
  isReplayableReconciliation,
} from '../src/modules/recovery/recovery-admission';
import { RecoveryAdmissionGuard } from '../src/modules/recovery/recovery-admission.guard';
import {
  RECOVERY_EPOCH_AUTHORITY,
  type RecoveryEpochAuthority,
} from '../src/modules/recovery/recovery-epoch';
import {
  reapplyRecoveryEpoch,
  recoveryReplayDigest,
  verifyRecoveryReplayPlan,
  type RecoveryReplayPlan,
  type RecoveryReplayAuthority,
} from '../src/modules/recovery/recovery-epoch-replay';
import { readPostgresRecoveryProvenance } from '../src/modules/recovery/recovery-postgres-observer';
import { RecoveryWriterEvidenceService } from '../src/modules/recovery/recovery-writer-evidence';
import {
  canonicalJson,
  digestDocument,
  hmacRecoveryReference,
  keyIdFor,
  signDocument,
  verifiedIdentityReference,
} from '../src/modules/recovery/recovery-evidence';
import {
  observeRecoveryCheckpoint,
  verifyObservationCheckpoint,
} from '../src/modules/recovery/recovery-observation';
import {
  recoveryEvidenceBindingDigest,
  type SignedRecoveryFence,
} from '../src/modules/recovery/recovery-custody-authority';
import {
  RecoveryReopenOperator,
  recoveryReleaseParameters,
  type RecoveryTransitionAuthority,
} from '../src/modules/recovery/recovery-reopen';
import { createRecoveryWriterFixture } from './recovery-writer.fixture';

const url = process.env.TEST_RECOVERY_EPOCH_DATABASE_URL;
const referenceUrl = process.env.TEST_RECOVERY_EPOCH_REFERENCE_DATABASE_URL;
const describeDatabase = url ? describe : describe.skip;
const password = 'synthetic authority epoch password';

describeDatabase('Recovery epoch · conventional PostgreSQL', () => {
  let owner: Pool;
  let referencePool: Pool;
  let app: INestApplication<App>;
  let evidence: ReturnType<typeof createRecoveryWriterFixture>;
  let current: RecoveryEpoch | undefined;
  let afterAdmission: (() => void) | undefined;
  let liveEpoch: RecoveryEpoch;
  let provenance: Awaited<ReturnType<typeof readPostgresRecoveryProvenance>>;
  let ip = 0;
  const email = 'epoch-current@example.test';
  const otherEmail = 'epoch-deleted@example.test';
  const user = randomUUID();
  const deleted = randomUUID();
  const blocked = randomUUID();
  const deletedRequest = randomUUID();
  const appleMethod = randomUUID();
  const lookupProof = randomBytes(32);
  const legacyToken = randomBytes(32).toString('base64url');
  const legacyFamily = randomUUID();
  const accepted = new Date().toISOString();
  const plan: RecoveryReplayPlan = {
    evidenceDigest: 'f'.repeat(64),
    tombstones: [],
    blockedHolders: [],
    revokedAppleMethods: [],
  };

  function epoch(value: string, expectedPlan = plan): RecoveryEpoch {
    const { sourceGeneration, schemaMarker } = provenance;
    const target = { epoch: value, sourceGeneration, schemaMarker };
    return {
      ...target,
      evidenceDigest: expectedPlan.evidenceDigest,
      replayDigest: recoveryReplayDigest(target, expectedPlan),
    };
  }

  function replay(target: RecoveryEpoch, expectedPlan = plan) {
    const authority: RecoveryReplayAuthority = {
      withVerifiedReplay: (work) => work(target, expectedPlan),
    };
    return reapplyRecoveryEpoch(authority, owner);
  }

  async function clearFixtureFence() {
    await owner.query(
      'UPDATE public.lenver_environment SET reconciliation_required = false WHERE singleton',
    );
  }

  const login = (address = email) =>
    request(app.getHttpServer())
      .post('/v1/auth/login')
      .set('X-Forwarded-For', `192.0.2.${++ip}`)
      .send({ email: address, password });
  const refresh = (token: string) =>
    request(app.getHttpServer())
      .post('/v1/auth/refresh')
      .set('X-Forwarded-For', `192.0.2.${++ip}`)
      .send({ refreshToken: token });
  const session = (accessToken: string) =>
    request(app.getHttpServer())
      .get('/v1/auth/session')
      .set('Authorization', `Bearer ${accessToken}`);
  const status = (proof: string, requestId = deletedRequest) =>
    request(app.getHttpServer())
      .get(`/v1/deletions/${requestId}`)
      .set('x-lenver-deletion-proof', proof);
  const account = (accessToken: string, key: string) =>
    request(app.getHttpServer())
      .post('/accounts')
      .set('Authorization', `Bearer ${accessToken}`)
      .set('Idempotency-Key', key)
      .send({ name: 'Conta de teste', currency: 'BRL' });

  beforeAll(async () => {
    const database = new URL(url!);
    const referenceDatabase = new URL(referenceUrl ?? '');
    if (
      database.hostname !== '127.0.0.1' ||
      database.pathname !== '/lenver_inventory_test' ||
      referenceDatabase.hostname !== '127.0.0.1' ||
      referenceDatabase.pathname !== '/lenver_epoch_test' ||
      database.port === referenceDatabase.port
    )
      throw new Error('Expected two disposable local PostgreSQL generations');
    owner = new Pool({ connectionString: database.href });
    referencePool = new Pool({ connectionString: referenceDatabase.href });
    const runtimeRoles = [
      ['finance', 'DATABASE_URL'],
      ['identity', 'IDENTITY_DATABASE_URL'],
      ['proof_issuer', 'PROOF_ISSUER_DATABASE_URL'],
      ['deletion_worker', 'DELETION_WORKER_DATABASE_URL'],
    ] as const;
    for (const databasePool of [referencePool, owner])
      for (const [group] of runtimeRoles)
        await databasePool.query(`DROP ROLE IF EXISTS epoch_${group}_login`);
    const migrations = [
      '20261202_er03_p04.sql',
      '20261202_er03_p05.sql',
      '20261203_v44b_durable_intents.sql',
      '20261205_v5_legacy_writer_fence.sql',
      '20261205_v6a_coordinated_deletion.sql',
      '20261206_v6b_recovery_provenance.sql',
      '20261206_v6b_identity_suppression_read.sql',
      '20261206_v6b_identity_method_witness.sql',
      '20261206_v6b_replay_account_creation.sql',
      '20261206_v6b_deletion_proof_witness.sql',
      '20261206_v6b_deletion_acceptance_witness.sql',
      '20261207_v6b_deletion_worker_recovery.sql',
      '20261207_v6b_financial_writer_barrier.sql',
      '20261207_v6b_contextual_writer_barrier.sql',
      '20261207_v6b_local_writer_hardening.sql',
      '20261207_v6b_finance_sql_boundary.sql',
      '20261207_v6b_identity_sql_boundary.sql',
      '20261217_v6b_recovery_epoch.sql',
      '20261217_v6b_recovery_reopen.sql',
    ];
    for (const databasePool of [referencePool, owner]) {
      await databasePool.query(
        'DROP SCHEMA public CASCADE; CREATE SCHEMA public',
      );
      await databasePool.query(readFileSync('db.sql', 'utf8'));
      for (const migration of migrations)
        await databasePool.query(
          readFileSync(`migrations/${migration}`, 'utf8'),
        );
    }
    for (const [group, env] of runtimeRoles) {
      const role = `epoch_${group}_login`;
      await owner.query(`CREATE ROLE ${role} LOGIN IN ROLE lenver_${group}`);
      const runtime = new URL(database);
      runtime.username = role;
      process.env[env] = runtime.href;
    }
    process.env.JWT_ACCESS_SECRET = 'synthetic-authority-epoch-signing-fixture';
    process.env.JWT_ISSUER = 'epoch-test';
    process.env.JWT_AUDIENCE = 'epoch-test';
    const financialKey = randomBytes(32);
    const deletionWorkerKey = randomBytes(32);
    await owner.query(
      'INSERT INTO public.financial_writer_evidence_key(key_bytes) VALUES ($1)',
      [financialKey],
    );
    await owner.query(
      'INSERT INTO public.deletion_worker_evidence_key(key_bytes) VALUES ($1)',
      [deletionWorkerKey],
    );
    const referenceKey = randomBytes(32);
    evidence = createRecoveryWriterFixture(
      deletionWorkerKey,
      financialKey,
      referenceKey,
    );
    // The in-process epoch source and bypassed general admission are explicit
    // lab fixtures. The real Nest, J/K writer and restricted SQL paths run.
    const source: RecoveryEpochAuthority = {
      async withCurrent(work) {
        const snapshot = current;
        if (!snapshot) throw new Error('Fixture authority unavailable');
        const result = await work(snapshot);
        const notify = afterAdmission;
        afterAdmission = undefined;
        notify?.();
        return result;
      },
    };
    const module = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(RECOVERY_EPOCH_AUTHORITY)
      .useValue(source)
      .overrideProvider(RecoveryAdmissionService)
      .useValue({
        isOpen: () => Promise.resolve(Boolean(current)),
        isSyntheticLaneRequested: () => false,
        withSyntheticEpoch: (_route: string, work: () => Promise<unknown>) =>
          work(),
        isRouteAdmitted: (route: string) =>
          Promise.resolve(!route.startsWith('GET /v1/deletions/')),
        isWriterCovered: (writer: string) =>
          Promise.resolve(
            writer === 'deletions.worker' ||
              writer === 'deletions.status-expiry',
          ),
      })
      .overrideProvider(RecoveryWriterEvidenceService)
      .useValue(evidence.evidence)
      .compile();
    app = module.createNestApplication({ logger: false });
    (
      app.getHttpAdapter().getInstance() as {
        set(key: string, value: number): void;
      }
    ).set('trust proxy', 1);
    app.useGlobalGuards(app.get(RecoveryAdmissionGuard));
    app.useGlobalPipes(
      new ValidationPipe({ transform: true, whitelist: true }),
    );
    await app.listen(0, '127.0.0.1');
    app.get(DeletionsService).onModuleDestroy();
    const passwordHash = await app.get(AuthService).hashPassword(password);
    await owner.query(
      `INSERT INTO public.users (id, email, password_hash, email_verified_at)
       VALUES ($1,$2,$3,now()), ($4,$5,$3,now()), ($6,'blocked@example.test',$3,now())`,
      [user, email, passwordHash, deleted, otherEmail, blocked],
    );
    await owner.query(
      `INSERT INTO public.auth_identities
         (id,user_id,provider,provider_subject,provider_refresh_token_ciphertext)
       VALUES ($1,$2,'apple','synthetic-epoch-subject','synthetic-historical-ciphertext')`,
      [appleMethod, blocked],
    );
    for (const databasePool of [referencePool, owner]) {
      if (databasePool === owner) continue;
      await databasePool.query(
        `INSERT INTO public.users (id, email, password_hash, email_verified_at)
         VALUES ($1,$2,'fixture-hash',now()), ($3,$4,'fixture-hash',now()), ($5,'blocked@example.test','fixture-hash',now())`,
        [user, email, deleted, otherEmail, blocked],
      );
      await databasePool.query(
        `INSERT INTO public.auth_identities
           (id,user_id,provider,provider_subject,provider_refresh_token_ciphertext)
         VALUES ($1,$2,'apple','synthetic-epoch-subject','synthetic-historical-ciphertext')`,
        [appleMethod, blocked],
      );
    }
    provenance = await readPostgresRecoveryProvenance(owner);
    const seal = await evidence.append({
      ...provenance,
      eventId: randomUUID(),
      eventType: 'COVERAGE_SEAL',
      writerCoverageDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
      occurredAt: new Date().toISOString(),
    });
    plan.evidenceDigest = seal.digest;
  });

  afterAll(async () => {
    await app?.close();
    await evidence?.close();
    if (owner)
      await owner.query(
        'DROP ROLE IF EXISTS epoch_finance_login, epoch_identity_login, epoch_proof_issuer_login, epoch_deletion_worker_login',
      );
    await referencePool?.end();
    await owner?.end();
  });

  it('fails closed for missing authority, incompatible replay and the redundant marker', async () => {
    await login().expect(503);
    await request(app.getHttpServer()).get('/ready').expect(503);
    current = epoch('1');
    await login().expect(503);
    await expect(
      replay({ ...current, replayDigest: 'a'.repeat(64) }),
    ).rejects.toThrow('digest');
    await replay(current);
    await replay(current);
    await login().expect(503);
    await clearFixtureFence();
    current = { ...current, sourceGeneration: '0:0' };
    await login().expect(503);
    current = { ...epoch('1'), evidenceDigest: '0'.repeat(64) };
    await login().expect(503);
    current = epoch('1');
    await request(app.getHttpServer()).get('/ready').expect(200);
  });

  it('issues and rotates sessions, then invalidates old sessions and proofs on replay', async () => {
    const first = (await login().expect(200)).body as {
      accessToken: string;
      refreshToken: string;
    };
    expect(
      app.get(AuthService).verifyAccessToken(first.accessToken).authorityEpoch,
    ).toBe('1');
    await session(first.accessToken).expect(200);
    const next = (await refresh(first.refreshToken).expect(200))
      .body as typeof first;
    await session(next.accessToken).expect(200);
    const oldProof = randomUUID();
    await owner.query(
      `INSERT INTO public.mvp_contextual_authorizations
          (id,holder,family,method,session_expires_at,intent,revision,request_hash,terms)
       VALUES ($1,$2,$3,'password',now() + interval '5 minutes',$4,1,$5,$6)`,
      [
        oldProof,
        user,
        app.get(AuthService).verifyAccessToken(next.accessToken).familyId,
        deletedRequest,
        'b'.repeat(64),
        { action: 'delete_account', requestId: deletedRequest },
      ],
    );
    // The restored family has no epoch, as in a pre-migration snapshot.
    const client = await owner.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        'ALTER TABLE public.refresh_sessions DISABLE TRIGGER stamp_session_recovery_epoch',
      );
      await client.query(
        `INSERT INTO public.refresh_sessions (id,user_id,family_id,token_hash,expires_at,family_expires_at)
         VALUES ($1,$2,$3,$4,now() + interval '1 hour',now() + interval '1 hour')`,
        [
          randomUUID(),
          user,
          legacyFamily,
          createHash('sha256').update(legacyToken).digest('hex'),
        ],
      );
      await client.query(
        'ALTER TABLE public.refresh_sessions ENABLE TRIGGER stamp_session_recovery_epoch',
      );
      await client.query('COMMIT');
    } finally {
      client.release();
    }
    const epochTwoPlan: RecoveryReplayPlan = {
      ...plan,
      tombstones: [],
      blockedHolders: [],
      revokedAppleMethods: [],
    };
    liveEpoch = epoch('2', epochTwoPlan);
    await replay(liveEpoch, epochTwoPlan);
    current = liveEpoch;
    await clearFixtureFence();
    await session(next.accessToken).expect(401);
    await refresh(next.refreshToken).expect(401);
    await refresh(legacyToken).expect(401);
    const { rows } = await owner.query(
      `SELECT (SELECT count(*)::int FROM public.mvp_contextual_authorizations WHERE id = $1) AS old_proofs,
         (SELECT revoked_at IS NOT NULL AND provider_refresh_token_ciphertext IS NULL
          FROM public.auth_identities WHERE id = $2) AS provider_removed`,
      [oldProof, appleMethod],
    );
    expect(rows).toEqual([{ old_proofs: 0, provider_removed: false }]);

    // Model a historical snapshot returning both the old projection and its
    // apparently active refresh row after the independent authority advanced.
    await owner.query(
      'UPDATE public.recovery_epoch_projection SET epoch = 1, replay_digest = $1',
      [epoch('1').replayDigest],
    );
    await owner.query(
      'UPDATE public.refresh_sessions SET revoked_at = NULL WHERE authority_epoch = 1 AND token_hash = $1',
      [createHash('sha256').update(next.refreshToken).digest('hex')],
    );
    await login().expect(503);
    await refresh(next.refreshToken).expect(503);
    await replay(liveEpoch, epochTwoPlan);
    await clearFixtureFence();
    await refresh(next.refreshToken).expect(401);
    await login().expect(200);
  });

  it('denies a financial write when the epoch changes after the HTTP guard', async () => {
    const body = (await login().expect(200)).body as {
      accessToken: string;
    };
    const key = randomUUID();
    afterAdmission = () => {
      current = epoch('3');
    };
    try {
      await account(body.accessToken, key).expect(401);
      expect(
        await owner.query(
          'SELECT 1 FROM public.account_creation_receipts WHERE idempotency_key = $1',
          [key],
        ),
      ).toMatchObject({ rowCount: 0 });
    } finally {
      current = liveEpoch;
    }
  });

  it('serializes epoch replay behind an in-flight financial commit', async () => {
    const body = (await login().expect(200)).body as {
      accessToken: string;
    };
    const key = randomUUID();
    const database = app.get<DatabaseService>(DatabaseService);
    const connect = database.getClient.bind(
      database,
    ) as DatabaseService['getClient'];
    let arrived!: () => void;
    let finish!: () => void;
    const beforeCommit = new Promise<void>((resolve) => {
      arrived = resolve;
    });
    const hold = new Promise<void>((resolve) => {
      finish = resolve;
    });
    const spy = jest
      .spyOn(database, 'getClient')
      .mockImplementation(async () => {
        const client = await connect();
        const originalQuery = client.query.bind(client) as PoolClient['query'];
        const query = originalQuery as (
          text: string,
          values?: unknown[],
        ) => Promise<unknown>;
        client.query = ((text: string, values?: unknown[]) => {
          if (text === 'COMMIT') {
            arrived();
            return hold.then(() => query(text, values));
          }
          return query(text, values);
        }) as PoolClient['query'];
        const release = client.release.bind(client) as PoolClient['release'];
        client.release = (error) => {
          client.query = originalQuery;
          client.release = release;
          release(error);
        };
        return client;
      });
    const write = account(body.accessToken, key)
      .expect(201)
      .then((response) => response.body as { id: string });
    try {
      await Promise.race([
        beforeCommit,
        write.then(() => {
          throw new Error('Missing financial COMMIT');
        }),
      ]);
      const rotation = epoch('3');
      const contender = await owner.connect();
      try {
        await contender.query('BEGIN');
        await contender.query("SET LOCAL lock_timeout = '150ms'");
        await expect(
          contender.query(
            'SELECT public.reapply_recovery_epoch($1,$2,$3,$4,$5,$6,$7)',
            [
              rotation.epoch,
              rotation.sourceGeneration,
              rotation.schemaMarker,
              rotation.replayDigest,
              '[]',
              [],
              [],
            ],
          ),
        ).rejects.toMatchObject({ code: '55P03' });
      } finally {
        await contender.query('ROLLBACK');
        contender.release();
      }
      finish();
      const result: unknown = await write;
      spy.mockRestore();
      expect((await account(body.accessToken, key).expect(201)).body).toEqual(
        result,
      );
      expect(
        await owner.query(
          'SELECT 1 FROM public.account_creation_receipts WHERE idempotency_key = $1',
          [key],
        ),
      ).toMatchObject({ rowCount: 1 });
      await replay(rotation);
      current = rotation;
      await clearFixtureFence();
      await session(body.accessToken).expect(401);
    } finally {
      finish();
      spy.mockRestore();
      await write.catch(() => undefined);
    }
  });

  it('serves only original-proof status while fenced, without adding J/K events or changing the row', async () => {
    const statusHolderId = randomUUID();
    const statusRequestId = randomUUID();
    const statusClient = await owner.connect();
    try {
      await statusClient.query('BEGIN');
      await statusClient.query('SET LOCAL session_replication_role = replica');
      await statusClient.query(
        `INSERT INTO public.users (id,email,password_hash,email_verified_at,deletion_requested_at)
         VALUES ($1,$2,'fixture-status-holder',$3,$3)`,
        [statusHolderId, `status-${statusHolderId}@example.test`, accepted],
      );
      await statusClient.query(
        `INSERT INTO public.account_deletion_requests
          (request_id,holder_id,lookup_proof_hash,status,data_status,provider_status,provider_required,accepted_at,updated_at)
         VALUES ($1,$2,$3,'accepted','pending','not_applicable',false,$4,$4)`,
        [
          statusRequestId,
          statusHolderId,
          createHash('sha256').update(lookupProof).digest('hex'),
          accepted,
        ],
      );
      await statusClient.query(
        `INSERT INTO public.account_deletion_tombstones
         (holder_id,request_id,accepted_at) VALUES ($1,$2,$3)`,
        [statusHolderId, statusRequestId, accepted],
      );
      await statusClient.query('COMMIT');
    } catch (error) {
      await statusClient.query('ROLLBACK');
      throw error;
    } finally {
      statusClient.release();
    }
    current = undefined;
    const readRow = () =>
      owner.query(
        'SELECT * FROM public.account_deletion_requests WHERE request_id = $1',
        [statusRequestId],
      );
    const before = (await readRow()).rows;
    const records = await evidence.readRecords();
    await status(randomBytes(32).toString('base64url'), statusRequestId).expect(
      403,
    );
    const [left, right] = await Promise.all([
      status(lookupProof.toString('base64url'), statusRequestId).expect(200),
      status(lookupProof.toString('base64url'), statusRequestId).expect(200),
    ]);
    expect(left.body).toMatchObject({
      status: 'accepted',
      requestId: statusRequestId,
    });
    expect(right.body).toEqual(left.body);
    expect((await readRow()).rows).toEqual(before);
    expect(await evidence.readRecords()).toEqual(records);
    const cleanupClient = await owner.connect();
    try {
      await cleanupClient.query('BEGIN');
      await cleanupClient.query('SET LOCAL session_replication_role = replica');
      await cleanupClient.query(
        'DELETE FROM public.account_deletion_tombstones WHERE request_id = $1',
        [statusRequestId],
      );
      await cleanupClient.query(
        'DELETE FROM public.account_deletion_requests WHERE request_id = $1',
        [statusRequestId],
      );
      await cleanupClient.query('DELETE FROM public.users WHERE id = $1', [
        statusHolderId,
      ]);
      await cleanupClient.query('COMMIT');
    } catch (error) {
      await cleanupClient.query('ROLLBACK');
      throw error;
    } finally {
      cleanupClient.release();
    }
  });
  it('binds an independently sealed fenced replay to the database and denies a restored projection', async () => {
    const destination = await readPostgresRecoveryProvenance(owner);
    const fixture = createCustodyFixture(destination, destination, '4');
    const evidenceDigest = fixture.currentGrant().evidenceDigest;
    const replayPlan = { ...plan, evidenceDigest };
    const expected = epoch('4', replayPlan);
    const fenced = fixture.signGrant({
      state: 'FENCED',
      replayDigest: expected.replayDigest,
    });
    fixture.setGrant(fenced);
    const authority = fixture.authority();
    await expect(
      authority.withCurrent(() => Promise.resolve()),
    ).rejects.toThrow('incompatible');
    fixture.setGrant(
      fixture.signGrant({
        revision: '2',
        state: 'RECONCILING',
        replayDigest: expected.replayDigest,
      }),
    );
    await reapplyRecoveryEpoch(authority.forOperatorReplay(replayPlan), owner);
    await clearFixtureFence();
    fixture.setGrant(
      fixture.signGrant({ revision: '3', replayDigest: expected.replayDigest }),
    );
    const openedAuthority = fixture.authority();
    const useDatabase = () =>
      openedAuthority.withCurrent((scope) =>
        recoveryEpochContext.run(scope, async () => {
          const db = app.get(DatabaseService);
          const client = await db.getClient();
          try {
            await beginAuthorizedTransaction(client);
            const { rows } = await client.query<{ epoch: string }>(
              "SELECT current_setting('lenver.authority_epoch') AS epoch",
            );
            return rows[0].epoch;
          } finally {
            await client.query('ROLLBACK');
            client.release();
          }
        }),
      );
    await expect(useDatabase()).resolves.toBe('4');
    await owner.query(
      'UPDATE public.recovery_epoch_projection SET epoch = 3 WHERE singleton',
    );
    await expect(useDatabase()).rejects.toMatchObject({ status: 503 });
    await expect(
      openedAuthority.withCurrent((scope) => Promise.resolve(scope.epoch)),
    ).resolves.toBe('4');
    fixture.setGrant(fenced);
    await expect(useDatabase()).rejects.toThrow('regressed');
  });

  it('reuses a connection after the recovery epoch bind is rolled back', async () => {
    const reusePool = new Pool({
      connectionString: process.env.DATABASE_URL,
      max: 1,
    });
    try {
      const client = await reusePool.connect();
      const backendPid = (client as PoolClient & { processID: number })
        .processID;
      try {
        await expect(
          recoveryEpochContext.run(
            {
              epoch: '4',
              sourceGeneration: provenance.sourceGeneration,
              schemaMarker: provenance.schemaMarker,
              replayDigest: 'f'.repeat(64),
              evidenceDigest: plan.evidenceDigest,
            },
            () => beginAuthorizedTransaction(client),
          ),
        ).rejects.toMatchObject({ status: 503 });
      } finally {
        client.release();
      }

      const reused = await reusePool.connect();
      try {
        expect((reused as PoolClient & { processID: number }).processID).toBe(
          backendPid,
        );
        await expect(reused.query('SELECT 1 AS value')).resolves.toMatchObject({
          rows: [{ value: 1 }],
        });
      } finally {
        reused.release();
      }
    } finally {
      await reusePool.end();
    }
  });

  it('reopens across PostgreSQL generations, reconciles after replay, and resumes writers and deletion workers', async () => {
    const referenceKey = evidence.referenceKey;
    const resetClient = await owner.connect();
    try {
      await resetClient.query('BEGIN');
      await resetClient.query('SET LOCAL session_replication_role = replica');
      await resetClient.query(
        'DELETE FROM public.transactions WHERE user_id = $1',
        [user],
      );
      await resetClient.query(
        'DELETE FROM public.idempotency_keys WHERE user_id = $1',
        [user],
      );
      await resetClient.query(
        'DELETE FROM public.identity_recovery_receipts WHERE user_id = $1',
        [user],
      );
      await resetClient.query(
        'DELETE FROM public.account_creation_receipts WHERE user_id = $1',
        [user],
      );
      await resetClient.query(
        'DELETE FROM public.accounts WHERE user_id = $1',
        [user],
      );
      await resetClient.query('COMMIT');
    } catch (error) {
      await resetClient.query('ROLLBACK');
      throw error;
    } finally {
      resetClient.release();
    }
    const accountId = randomUUID();
    const historicAccountId = randomUUID();
    const historicTransactionId = randomUUID();
    const historicReceiptId = randomUUID();
    const historicKey = randomUUID();
    const legacySessionId = randomUUID();
    const historicalFamilyId = randomUUID();
    const historicalLegacyToken = randomBytes(32).toString('base64url');
    const tokenHash = createHash('sha256')
      .update(historicalLegacyToken)
      .digest('hex');
    const acceptedAt = new Date(Date.now() - 60_000).toISOString();
    const expiresAt = new Date(
      Date.parse(acceptedAt) + 86_400_000,
    ).toISOString();
    const identitySubject = 'synthetic-epoch-subject';

    for (const databasePool of [referencePool, owner]) {
      await databasePool.query('BEGIN');
      await databasePool.query('SET LOCAL session_replication_role = replica');
      await databasePool.query(
        `INSERT INTO public.accounts (id,user_id,name,currency,created_at)
         VALUES ($1,$2,'Recovery readback','BRL',$5), ($3,$4,'Historical account','BRL',$5)`,
        [accountId, user, historicAccountId, deleted, acceptedAt],
      );
      await databasePool.query(
        `INSERT INTO public.mvp_accounts
           (user_id,account_id,base_minor,coverage_start,reference_zone,confirmed_at)
         VALUES ($1,$2,84500,$3,'America/Sao_Paulo',$4)`,
        [user, accountId, acceptedAt, acceptedAt],
      );
      await databasePool.query(
        `INSERT INTO public.transactions
           (id,user_id,account_id,type,amount_minor,currency,occurred_at,created_at)
         VALUES ($1,$2,$3,'expense',300,'BRL',$4,$4)`,
        [historicTransactionId, deleted, historicAccountId, acceptedAt],
      );
      await databasePool.query(
        `INSERT INTO public.idempotency_keys
           (id,user_id,idempotency_key,request_hash,response,created_at)
         VALUES ($1,$2,$3,$4,$5,$6)`,
        [
          historicReceiptId,
          deleted,
          historicKey,
          'a'.repeat(64),
          { id: historicTransactionId, accountId: historicAccountId },
          acceptedAt,
        ],
      );
      await databasePool.query(
        `INSERT INTO public.account_deletion_requests
           (request_id,holder_id,lookup_proof_hash,status,data_status,
            provider_status,provider_required,accepted_at,updated_at,next_attempt_at)
         VALUES ($1,$2,$3,'accepted','pending','not_applicable',false,$4,$4,$4)`,
        [deletedRequest, deleted, 'b'.repeat(64), acceptedAt],
      );
      await databasePool.query(
        `INSERT INTO public.refresh_sessions
           (id,user_id,family_id,token_hash,expires_at,family_expires_at,revoked_at)
         VALUES ($1,$2,$3,$4,$5,$5,$6)`,
        [
          legacySessionId,
          deleted,
          historicalFamilyId,
          tokenHash,
          expiresAt,
          databasePool === referencePool ? acceptedAt : null,
        ],
      );
      await databasePool.query(
        `UPDATE public.users SET created_at = $1, email_verified_at = $1
         WHERE id = ANY($2::uuid[])`,
        [acceptedAt, [user, deleted, blocked]],
      );
      await databasePool.query(
        'UPDATE public.auth_identities SET created_at = $1 WHERE id = $2',
        [acceptedAt, appleMethod],
      );
      if (databasePool === referencePool) {
        await databasePool.query(
          'UPDATE public.users SET deletion_requested_at = $1 WHERE id = $2',
          [acceptedAt, deleted],
        );
        await databasePool.query(
          `INSERT INTO public.account_deletion_tombstones
             (holder_id,request_id,accepted_at) VALUES ($1,$2,$3)`,
          [deleted, deletedRequest, acceptedAt],
        );
        await databasePool.query(
          `UPDATE public.auth_identities
           SET revoked_at = $1, provider_refresh_token_ciphertext = NULL
           WHERE id = $2`,
          [acceptedAt, appleMethod],
        );
      }
      await databasePool.query('COMMIT');
    }

    const origin = await readPostgresRecoveryProvenance(referencePool);
    const destination = await readPostgresRecoveryProvenance(owner);
    expect(destination.sourceGeneration).not.toBe(origin.sourceGeneration);
    await evidence.resetEvidence();

    const operationRef = evidence.evidence.operationReference(
      'deletions.accept',
      [deleted, deletedRequest],
    );
    const holderRef = hmacRecoveryReference(deleted, referenceKey);
    const requestDigest = hmacRecoveryReference(
      JSON.stringify(['delete_account', deletedRequest]),
      referenceKey,
    );
    const eventRef = (record: {
      eventId: string;
      digest: string;
      holderRef?: string;
      operationRef?: string;
      requestDigest?: string;
    }) => ({
      eventId: record.eventId,
      eventDigest: record.digest,
      holderRef: record.holderRef ?? '',
      operationRef: record.operationRef ?? '',
      requestDigest: record.requestDigest ?? '',
    });
    await evidence.append({
      ...origin,
      eventId: randomUUID(),
      eventType: 'DELETION_REQUEST_PREPARED',
      occurredAt: acceptedAt,
      authorityEpoch: '5',
      operationRef,
      holderRef,
      requestDigest,
      effectDigest: hmacRecoveryReference(canonicalJson([]), referenceKey),
    });
    await evidence.append({
      ...origin,
      eventId: randomUUID(),
      eventType: 'DELETION_ACCEPTED',
      occurredAt: acceptedAt,
      authorityEpoch: '5',
      operationRef,
      holderRef,
      requestDigest,
      effectDigest: hmacRecoveryReference(
        canonicalJson({ acceptedAt, providerRequired: false }),
        referenceKey,
      ),
    });
    await evidence.append({
      ...origin,
      eventId: randomUUID(),
      eventType: 'SESSION_REVOKED',
      occurredAt: acceptedAt,
      authorityEpoch: '5',
      operationRef,
      holderRef,
      requestDigest,
      effectDigest: hmacRecoveryReference(
        canonicalJson({ acceptedAt, scope: 'all-families' }),
        referenceKey,
      ),
    });
    const blockedIdentityRef = verifiedIdentityReference(
      'apple',
      identitySubject,
      referenceKey,
    );
    const providerOperationRef = `deletions.provider_revoke:${hmacRecoveryReference(appleMethod, referenceKey).split(':').at(-1)}`;
    await evidence.append({
      ...origin,
      eventId: randomUUID(),
      eventType: 'PROVIDER_REVOCATION_CONFIRMED',
      occurredAt: acceptedAt,
      authorityEpoch: '5',
      operationRef: providerOperationRef,
      holderRef: hmacRecoveryReference(blocked, referenceKey),
      requestDigest: hmacRecoveryReference(appleMethod, referenceKey),
      identityRef: blockedIdentityRef,
      effectDigest: hmacRecoveryReference(
        canonicalJson({ revoked: true }),
        referenceKey,
      ),
    });
    const workerSeal = await evidence.append({
      ...origin,
      eventId: randomUUID(),
      eventType: 'COVERAGE_SEAL',
      occurredAt: acceptedAt,
      writerCoverageDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
      authorityEpoch: '5',
    });

    const environmentId = 'synthetic-custody';
    const originId = 'synthetic-origin';
    const destinationId = 'synthetic-target';
    const fixture = createCustodyFixture(destination, origin, '5');
    const custodyPrepared = fixture.append({
      ...origin,
      eventId: randomUUID(),
      eventType: 'DELETION_REQUEST_PREPARED',
      occurredAt: acceptedAt,
      authorityEpoch: '5',
      operationRef,
      holderRef,
      requestDigest,
      effectDigest: hmacRecoveryReference(canonicalJson([]), referenceKey),
    });
    const custodyAccepted = fixture.append({
      ...origin,
      eventId: randomUUID(),
      eventType: 'DELETION_ACCEPTED',
      occurredAt: acceptedAt,
      authorityEpoch: '5',
      operationRef,
      holderRef,
      requestDigest,
      effectDigest: hmacRecoveryReference(
        canonicalJson({ acceptedAt, providerRequired: false }),
        referenceKey,
      ),
    });
    const custodySession = fixture.append({
      ...origin,
      eventId: randomUUID(),
      eventType: 'SESSION_REVOKED',
      occurredAt: acceptedAt,
      authorityEpoch: '5',
      operationRef,
      holderRef,
      requestDigest,
      effectDigest: hmacRecoveryReference(
        canonicalJson({ acceptedAt, scope: 'all-families' }),
        referenceKey,
      ),
    });
    const custodyProvider = fixture.append({
      ...origin,
      eventId: randomUUID(),
      eventType: 'PROVIDER_REVOCATION_CONFIRMED',
      occurredAt: acceptedAt,
      authorityEpoch: '5',
      operationRef: providerOperationRef,
      holderRef: hmacRecoveryReference(blocked, referenceKey),
      requestDigest: hmacRecoveryReference(appleMethod, referenceKey),
      identityRef: blockedIdentityRef,
      effectDigest: hmacRecoveryReference(
        canonicalJson({ revoked: true }),
        referenceKey,
      ),
    });
    void custodyPrepared;
    const { sealSequence, evidenceDigest } = fixture.checkpoint('5', origin);
    const replayPlan: RecoveryReplayPlan = {
      evidenceDigest,
      tombstones: [
        {
          holder_id: deleted,
          request_id: deletedRequest,
          accepted_at: acceptedAt,
          provider_required: false,
          evidence: eventRef(custodyAccepted),
        },
      ],
      blockedHolders: [
        {
          holder_id: deleted,
          holderRef,
          evidence: [eventRef(custodyAccepted), eventRef(custodySession)],
        },
      ],
      revokedAppleMethods: [
        {
          method_id: appleMethod,
          identityRef: blockedIdentityRef,
          evidence: eventRef(custodyProvider),
        },
      ],
    };
    const { signature: initialSignature, ...baseFence } =
      fixture.currentGrant();
    void initialSignature;
    const fenced = fixture.signGrant({
      ...baseFence,
      state: 'FENCED',
      revision: '1',
      epoch: '5',
      restoreId: 'synthetic-restore-5',
      originId,
      destinationId,
      origin,
      destination,
      sealSequence,
      evidenceDigest,
      observationDigest: undefined,
      reconciliationDigest: undefined,
      replayDigest: undefined,
      replayAppliedDigest: undefined,
      finalObservationDigest: undefined,
      finalReconciliationDigest: undefined,
      reopen: undefined,
    });
    fixture.setGrant(fenced);

    const observeKey = generateKeyPairSync('ed25519');
    const reconcileKey = generateKeyPairSync('ed25519');
    const reviewerKey = generateKeyPairSync('ed25519');
    const approverKey = generateKeyPairSync('ed25519');
    const readbackKey = generateKeyPairSync('ed25519');
    const readbackConnection = new Pool({ connectionString: url });
    const writerConnection = new Pool({ connectionString: url, max: 1 });
    const writerRole = await writerConnection.connect();
    await writerRole.query('SET ROLE lenver_recovery_release_operator');
    let available = true;
    let readbackMode: 'fail' | 'crash' | 'success' = 'success';
    let loseCasResponse = false;
    const readbackBindingDigests = new Set<string>();
    let transitionTail = Promise.resolve();
    const runtime = fixture.authority(async (grant) => {
      const { rows } = await readbackConnection.query<{ released: boolean }>(
        'SELECT public.recovery_marker_released($1,$2,$3,$4,$5) AS released',
        recoveryReleaseParameters(grant),
      );
      return rows[0]?.released === true;
    });
    const transitions: RecoveryTransitionAuthority = {
      async withExclusive(scope, run) {
        if (scope !== environmentId)
          throw new Error('Wrong fixture environment');
        const previous = transitionTail;
        let finish!: () => void;
        transitionTail = new Promise<void>((resolve) => {
          finish = resolve;
        });
        await previous;
        try {
          return await run({
            current: () =>
              available
                ? Promise.resolve(fixture.currentGrant())
                : Promise.reject(new Error('Fixture authority interrupted')),
            compareAndSet(expected, mutation) {
              try {
                expect(digestDocument(expected)).toBe(
                  digestDocument(fixture.currentGrant()),
                );
                const { signature, ...body } = expected;
                void signature;
                const update = fixture.signGrant({
                  ...body,
                  ...mutation,
                  revision: String(BigInt(expected.revision) + 1n),
                });
                fixture.setGrant(update);
                if (loseCasResponse) {
                  loseCasResponse = false;
                  throw new Error('synthetic lost CAS response');
                }
                return Promise.resolve(update);
              } catch (error) {
                return Promise.reject(
                  error instanceof Error ? error : new Error(String(error)),
                );
              }
            },
          });
        } finally {
          finish();
        }
      },
    };
    const decisionScope = (
      grant: SignedRecoveryFence,
      key: typeof readbackKey.publicKey,
      expired = false,
    ) => ({
      fenceDigest: digestDocument(grant),
      keyId: keyIdFor(key),
      issuedAt: new Date(
        Date.now() - (expired ? 120_000 : 1_000),
      ).toISOString(),
      expiresAt: new Date(
        Date.now() + (expired ? -1_000 : 90_000),
      ).toISOString(),
    });
    const restoreCheckpoint = (cut: typeof origin) =>
      Promise.resolve({
        checkpoint: {
          environmentId,
          restoreId: fixture.currentGrant().restoreId,
          restoreDetected: true,
          originId,
          destinationId,
          evidenceRef: 'synthetic-controlled-two-generation-restore',
          schemaChecksum: digestDocument({ schemaMarker: cut.schemaMarker }),
          reference: origin,
          destination: cut,
          forkPosition: origin.sourcePosition,
          evidenceSequence: sealSequence,
          evidenceDigest,
          lineage: [{ ...origin, throughSequence: sealSequence }],
        },
        origin: referencePool,
        destination: owner,
      });
    const observeEvidence = async (decision: 'RECONCILING' | 'RECONCILED') => {
      const observed = await observeRecoveryCheckpoint({
        verifyCheckpoint: async () =>
          restoreCheckpoint(await readPostgresRecoveryProvenance(owner)),
        evidenceStore: fixture.custody,
        referenceKey,
        privateKey: observeKey.privateKey,
        publicKey: observeKey.publicKey,
      });
      const manifest = signDocument(
        {
          documentVersion: 2 as const,
          decision,
          environmentId,
          restoreId: fixture.currentGrant().restoreId,
          sourceGeneration: observed.observation.sourceGeneration,
          sourcePosition: observed.observation.sourcePosition,
          schemaMarker: observed.observation.schemaMarker,
          evidenceSequence: sealSequence,
          evidenceDigest,
          observationDigest: digestDocument(observed.observation),
          referenceInventory: observed.referenceInventory,
          destinationInventory: observed.destinationInventory,
          items: observed.events.map((event) => ({
            eventId: event.eventId,
            operationRef: event.operationRef,
            holderRef: event.holderRef ?? undefined,
            state: event.state,
          })),
          reconciledAt: new Date().toISOString(),
          keyId: keyIdFor(reconcileKey.publicKey),
        },
        reconcileKey.privateKey,
      );
      return {
        observation: observed.observation,
        manifest,
        plan: replayPlan,
        findings: observed.inventories.findings,
        events: observed.events,
      };
    };
    const operatorOptions = {
      environmentId,
      authority: transitions,
      verifier: runtime,
      observationKey: observeKey.publicKey,
      reconciliationKey: reconcileKey.publicKey,
      referenceKey,
      reviewKey: reviewerKey.publicKey,
      authorizationKey: approverKey.publicKey,
      readbackKey: readbackKey.publicKey,
      replayWriter: owner,
      releaseWriter: writerRole,
      independentReader: readbackConnection,
      readAuthenticated: jest.fn(async (pending: SignedRecoveryFence) => {
        if (readbackMode === 'fail')
          throw new Error('synthetic readback failure');
        if (readbackMode === 'crash') {
          available = false;
          throw new Error('synthetic crash after SQL release');
        }
        current = {
          epoch: '5',
          sourceGeneration: destination.sourceGeneration,
          schemaMarker: destination.schemaMarker,
          replayDigest: recoveryReplayDigest(
            {
              epoch: '5',
              sourceGeneration: destination.sourceGeneration,
              schemaMarker: destination.schemaMarker,
            },
            replayPlan,
          ),
          evidenceDigest: workerSeal.digest,
          fenceRevision: pending.revision,
          restoreId: pending.restoreId,
          recoveryBindingDigest: recoveryEvidenceBindingDigest(pending),
          sealSequence: workerSeal.sequence,
          fenceActive: () => true,
        };
        readbackBindingDigests.add(recoveryEvidenceBindingDigest(pending));
        try {
          const loginResponse = await login();
          if (loginResponse.status !== 200)
            throw new Error(
              `Synthetic readback login returned ${loginResponse.status}: ${JSON.stringify(loginResponse.body)}`,
            );
          const fresh = loginResponse.body as { accessToken: string };
          await session(fresh.accessToken).expect(200);
          const summary = await request(app.getHttpServer())
            .get(`/mvp/account/${accountId}`)
            .set('Authorization', `Bearer ${fresh.accessToken}`)
            .expect(200);
          expect(summary.body).toMatchObject({
            account: { id: accountId, currency: 'BRL' },
            status: 'available',
            balanceMinor: '84500',
            revision: '1',
          });
          await refresh(historicalLegacyToken).expect(401);
          await login(otherEmail).expect(403);
          await login('blocked@example.test').expect(403);
        } finally {
          current = undefined;
        }
        return signDocument(
          {
            ...decisionScope(pending, readbackKey.publicKey),
            kind: 'lenver-reopen-readback-v1' as const,
            headSequence: pending.sealSequence,
            headDigest: pending.evidenceDigest,
            onlyAuthorizedValidationEffects: true as const,
            newSessionAndFinancialReadback: true as const,
            oldSessionsDenied: true as const,
            deletedHoldersDenied: true as const,
            suppressedIdentitiesDenied: true as const,
          },
          readbackKey.privateKey,
        );
      }),
    };
    const newOperator = () => new RecoveryReopenOperator(operatorOptions);
    const transitionToReady = async () => {
      loseCasResponse = true;
      fixture.setDestination(await readPostgresRecoveryProvenance(owner));
      const restoring = await newOperator().beginRestore(
        fixture.currentGrant(),
      );
      expect(restoring.state).toBe('RESTORING');
      const initialEvidence = await observeEvidence('RECONCILING');
      const custodyRecords = await fixture.custody.readVerifiedRecords();
      expect(
        verifyObservationCheckpoint(
          initialEvidence.observation.checkpoint,
          custodyRecords,
        ),
      ).toBe(true);
      expect(
        verifyRecoveryReplayPlan(custodyRecords, replayPlan, referenceKey),
      ).toBe(true);
      expect(
        isReplayableReconciliation(
          initialEvidence.manifest,
          custodyRecords.slice(0, sealSequence),
          await fixture.custody.verify(),
          initialEvidence.observation,
          environmentId,
          reconcileKey.publicKey,
          observeKey.publicKey,
          referenceKey,
          replayPlan,
          Date.now(),
        ),
      ).toBe(true);
      const reconciled = await newOperator().prepare(initialEvidence);
      expect(reconciled.state).toBe('RECONCILED');
      fixture.setDestination(await readPostgresRecoveryProvenance(owner));
      const finalEvidence = await observeEvidence('RECONCILED');
      const ready = await newOperator().completeReconciliation(finalEvidence);
      expect(ready.state).toBe('READY_FOR_AUTHORIZED_REOPEN');
      return { ready, evidence: finalEvidence };
    };
    const authorize = (ready: SignedRecoveryFence, expired = false) => {
      const review = signDocument(
        {
          ...decisionScope(ready, reviewerKey.publicKey),
          kind: 'lenver-reopen-review-v1' as const,
          decision: 'VERIFIED' as const,
          writerDispositionDigest: digestDocument({ writers: 'all-covered' }),
        },
        reviewerKey.privateKey,
      );
      const validation = signDocument(
        {
          ...decisionScope(ready, approverKey.publicKey),
          kind: 'lenver-recovery-validation-v1' as const,
          decision: 'VALIDATE_ISOLATED' as const,
          probeScopeDigest: digestDocument({
            scope: 'auth-and-finance-readback',
          }),
        },
        approverKey.privateKey,
      );
      const authorization = signDocument(
        {
          ...decisionScope(ready, approverKey.publicKey, expired),
          kind: 'lenver-reopen-authorization-v1' as const,
          decision: 'OPEN' as const,
          reviewDigest: digestDocument(review),
          validationDigest: digestDocument(validation),
        },
        approverKey.privateKey,
      );
      return { ready, review, validation, authorization };
    };
    try {
      const operator = newOperator();
      const initialReady = await transitionToReady();
      const expiredInput = {
        ...initialReady.evidence,
        ...authorize(initialReady.ready, true),
      };
      await expect(operator.open(expiredInput)).rejects.toThrow();
      expect(fixture.currentGrant().state).toBe('FENCED');
      await expect(
        owner.query(
          'SELECT reconciliation_required FROM public.lenver_environment WHERE singleton',
        ),
      ).resolves.toMatchObject({ rows: [{ reconciliation_required: true }] });

      const rearmedReady = await transitionToReady();
      const rearmedInput = {
        ...rearmedReady.evidence,
        ...authorize(rearmedReady.ready),
      };
      readbackMode = 'fail';
      await expect(newOperator().open(rearmedInput)).rejects.toThrow(
        'synthetic readback failure',
      );
      expect(fixture.currentGrant().state).toBe('FENCED');
      const marker = await owner.query<{
        reconciliation_required: boolean;
        release_digest: string | null;
      }>(
        `SELECT e.reconciliation_required, p.release_digest
           FROM public.lenver_environment e CROSS JOIN public.recovery_epoch_projection p
          WHERE e.singleton AND p.singleton`,
      );
      expect(marker.rows).toEqual([
        { reconciliation_required: true, release_digest: null },
      ]);

      const retryReady = await transitionToReady();
      const retryInput = {
        ...retryReady.evidence,
        ...authorize(retryReady.ready),
      };
      readbackMode = 'crash';
      await expect(newOperator().open(retryInput)).rejects.toThrow(
        'Fixture authority interrupted',
      );
      expect(fixture.currentGrant()).toMatchObject({ state: 'OPEN' });
      available = true;
      readbackMode = 'success';
      const [opened, retried] = await Promise.all([
        newOperator().open(retryInput),
        newOperator().open(retryInput),
      ]);
      expect(opened).toEqual(retried);
      expect(opened.state).toBe('OPEN');
      expect(opened.reopen?.readback).toBeDefined();
      const readbackEvidence = (await evidence.readRecords()).filter(
        (record) => record.sequence > workerSeal.sequence,
      );
      expect(readbackEvidence.length).toBeGreaterThan(0);
      expect(
        readbackEvidence.every(
          (record) =>
            record.sourceGeneration === destination.sourceGeneration &&
            readbackBindingDigests.has(record.recoveryBindingDigest ?? ''),
        ),
      ).toBe(true);
      await expect(
        runtime.withCurrent((scope) => Promise.resolve(scope.epoch)),
      ).resolves.toBe('5');

      current = {
        epoch: '5',
        sourceGeneration: destination.sourceGeneration,
        schemaMarker: destination.schemaMarker,
        replayDigest: recoveryReplayDigest(
          {
            epoch: '5',
            sourceGeneration: destination.sourceGeneration,
            schemaMarker: destination.schemaMarker,
          },
          replayPlan,
        ),
        evidenceDigest: workerSeal.digest,
        fenceRevision: opened.revision,
        restoreId: opened.restoreId,
        recoveryBindingDigest: recoveryEvidenceBindingDigest(opened),
        sealSequence: workerSeal.sequence,
        fenceActive: () => true,
      };
      const fresh = (await login().expect(200)).body as {
        accessToken: string;
      };
      const mutationKey = randomUUID();
      const movement = {
        accountId,
        type: 'expense',
        amountMinor: '700',
        currency: 'BRL',
        description: 'Single post-OPEN recovery mutation',
        occurredAt: new Date().toISOString(),
        clientMutationId: randomUUID(),
        expectedRevision: '1',
      };
      await request(app.getHttpServer())
        .post('/mvp/transactions/reserve')
        .set('Authorization', `Bearer ${fresh.accessToken}`)
        .set('Idempotency-Key', mutationKey)
        .send(movement)
        .expect(200);
      const committedResponse = await request(app.getHttpServer())
        .post('/mvp/transactions')
        .set('Authorization', `Bearer ${fresh.accessToken}`)
        .set('Idempotency-Key', mutationKey)
        .send(movement);
      if (committedResponse.status !== 201)
        throw new Error(
          `Post-OPEN transaction returned ${committedResponse.status}: ${JSON.stringify(committedResponse.body)}`,
        );
      const committed = committedResponse;
      const committedBody = committed.body as { id: string };
      const replayed = await request(app.getHttpServer())
        .post('/mvp/transactions')
        .set('Authorization', `Bearer ${fresh.accessToken}`)
        .set('Idempotency-Key', mutationKey)
        .send(movement)
        .expect(201);
      expect(replayed.body).toEqual(committed.body);
      const financial = await owner.query<{
        movement_count: number;
        receipt_count: number;
      }>(
        `SELECT
           (SELECT count(*)::int FROM public.transactions WHERE user_id = $1 AND id = $2) AS movement_count,
           (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $3) AS receipt_count`,
        [user, committedBody.id, mutationKey],
      );
      expect(financial.rows).toEqual([{ movement_count: 1, receipt_count: 1 }]);

      const livePosition = await readPostgresRecoveryProvenance(owner);
      fixture.setDestination(livePosition);
      const custodyHeadBefore = fixture.snapshot().records.length;
      for (const record of await evidence.readRecords()) {
        if (
          record.sequence <= workerSeal.sequence ||
          record.operationRef !== `mvp.transactions.register:${mutationKey}`
        )
          continue;
        const {
          evidenceVersion,
          environmentId: oldEnvironment,
          sequence,
          previousDigest,
          keyId,
          digest,
          signature,
          sourceGeneration,
          schemaMarker,
          sourcePosition,
          ...event
        } = record;
        void evidenceVersion;
        void oldEnvironment;
        void sequence;
        void previousDigest;
        void keyId;
        void digest;
        void signature;
        void sourceGeneration;
        void schemaMarker;
        void sourcePosition;
        fixture.append({
          ...livePosition,
          ...event,
          authorityEpoch: '5',
        });
      }
      fixture.publishPin();
      expect(fixture.snapshot().records.length).toBeGreaterThan(
        custodyHeadBefore,
      );
      await expect(
        runtime.withCurrent((scope) => Promise.resolve(scope.epoch)),
      ).resolves.toBe('5');

      const workerEpoch: RecoveryEpoch = {
        epoch: '5',
        sourceGeneration: destination.sourceGeneration,
        schemaMarker: destination.schemaMarker,
        replayDigest: current.replayDigest,
        evidenceDigest: workerSeal.digest,
        fenceRevision: opened.revision,
        restoreId: opened.restoreId,
        recoveryBindingDigest: recoveryEvidenceBindingDigest(opened),
        sealSequence: workerSeal.sequence,
        fenceActive: () => true,
      };
      const worker = app.get<DeletionsService>(DeletionsService) as unknown as {
        processOne(): Promise<void>;
      };
      app.get(DeletionsService).onModuleDestroy();
      await recoveryEpochContext.run(workerEpoch, () => worker.processOne());
      const purged = await owner.query<{
        status: string;
        data_status: string;
        holder_id: string | null;
        tombstone_complete: boolean;
        history_count: number;
      }>(
        `SELECT r.status, r.data_status, r.holder_id,
           t.completed_at IS NOT NULL AND t.purge_evidence_recorded_at IS NOT NULL AS tombstone_complete,
           (SELECT count(*)::int FROM public.transactions WHERE user_id = $1) AS history_count
         FROM public.account_deletion_requests r
         JOIN public.account_deletion_tombstones t USING (request_id)
         WHERE r.request_id = $2`,
        [deleted, deletedRequest],
      );
      expect(purged.rows).toEqual([
        {
          status: 'completed',
          data_status: 'complete',
          holder_id: null,
          tombstone_complete: true,
          history_count: 0,
        },
      ]);
      await owner.query(
        `UPDATE public.account_deletion_requests
         SET terminal_at = clock_timestamp() - interval '31 days'
         WHERE request_id = $1`,
        [deletedRequest],
      );
      await recoveryEpochContext.run(workerEpoch, () => worker.processOne());
      const retained = await owner.query<{
        request_count: number;
        tombstone_count: number;
        expired: boolean;
      }>(
        `SELECT
           (SELECT count(*)::int FROM public.account_deletion_requests WHERE request_id = $1) AS request_count,
           count(*)::int AS tombstone_count,
           bool_and(status_expired_at IS NOT NULL AND status_expiry_recorded_at IS NOT NULL) AS expired
         FROM public.account_deletion_tombstones WHERE request_id = $1`,
        [deletedRequest],
      );
      expect(retained.rows).toEqual([
        { request_count: 0, tombstone_count: 1, expired: true },
      ]);
      expect(await evidence.readRecords()).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ eventType: 'DELETION_DATA_PURGED' }),
          expect.objectContaining({ eventType: 'DELETION_STATUS_EXPIRED' }),
        ]),
      );
      current = undefined;
    } finally {
      writerRole.release();
      await writerConnection.end();
      await readbackConnection.end();
    }
  });
});
