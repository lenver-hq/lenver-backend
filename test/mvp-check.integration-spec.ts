import { INestApplication, ValidationPipe } from '@nestjs/common';
import { NestExpressApplication } from '@nestjs/platform-express';
import { createHistoricalTestingModule } from './historical-epoch.fixture';
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Pool } from 'pg';
import request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import type { MvpAccountSummary } from '../src/modules/accounts/mvp-account.service';
import type {
  AuditReceipt,
  MvpAuditService,
} from '../src/modules/accounts/mvp-audit.service';
import type {
  MvpCheckEntry,
  MvpCheckReceipt,
} from '../src/modules/accounts/mvp-check.service';
import type { RecoveryReceipt } from '../src/modules/accounts/mvp-recovery.service';
import type { MvpTransactionReceipt } from '../src/modules/transactions/dto/mvp-transaction.dto';
import { RecoveryWriterEvidenceService } from '../src/modules/recovery/recovery-writer-evidence';
import { createRecoveryWriterFixture } from './recovery-writer.fixture';

type AuditPreview = Awaited<ReturnType<MvpAuditService['preview']>>;
type CheckPage = { summary: MvpAccountSummary; entries: MvpCheckEntry[] };
type RecoveryCommand = {
  accountId: string;
  checkId: string;
  amountMinor: string;
  day: string;
  occurredAt?: string | null;
  description?: string | null;
  externalSource?: string | null;
  externalReference?: string | null;
  expectedRevision: string;
  action?: 'link' | 'create' | undefined;
  transactionId?: string;
  evidence?: string;
  previewToken?: string;
  confirmed?: boolean;
};

const url = process.env.TEST_DATABASE_URL;
const describeWithDatabase = url ? describe : describe.skip;
const baseAt = '2026-01-01T12:00:00.000001Z';
const checkAt = '2026-01-02T11:00:00.123456Z';
const afterCheck = '2026-01-02T12:00:00.123456Z';
const integrationJwtSecret = 'disposable-i2-test-secret-long-enough';

describeWithDatabase('I2 balance checks (HTTP and PostgreSQL)', () => {
  let app: INestApplication<App>;
  let pool: Pool;
  let writerFixture: ReturnType<typeof createRecoveryWriterFixture>;
  let fixtureIP = 0;
  const http = () => request(app.getHttpServer());

  function reserveBeforeAwait(write: request.Test, reserve: request.Test) {
    const submit = write.then.bind(write);
    Object.defineProperty(write, 'then', {
      configurable: true,
      value: (onFulfilled: unknown, onRejected: unknown) =>
        reserve
          .then((response) => {
            if (response.status >= 500)
              throw new Error('Intent reservation failed');
            return submit();
          })
          .then(onFulfilled as never, onRejected as never),
    });
    return write;
  }

  function reservedPost(
    path: string,
    authorization: string,
    key: string,
    terms: object,
  ) {
    const reserve = http()
      .post(`${path}/reserve`)
      .set('Authorization', authorization)
      .set('Idempotency-Key', key)
      .send(terms);
    const write = http()
      .post(path)
      .set('Authorization', authorization)
      .set('Idempotency-Key', key)
      .send(terms);
    return reserveBeforeAwait(write, reserve);
  }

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
      readFileSync('migrations/20261207_v6b_finance_sql_boundary.sql', 'utf8'),
    );
    await pool.query(
      readFileSync('migrations/20261207_v6b_identity_sql_boundary.sql', 'utf8'),
    );
    const financialWriterKey = randomBytes(32);
    await pool.query(
      'INSERT INTO public.financial_writer_evidence_key(key_bytes) VALUES ($1)',
      [financialWriterKey],
    );
    writerFixture = createRecoveryWriterFixture(undefined, financialWriterKey);
    const module = await createHistoricalTestingModule({
      imports: [AppModule],
    })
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
  });

  afterAll(async () => {
    await app?.close();
    await writerFixture?.close();
    await pool?.end();
  });

  afterEach(async () => {
    await writerFixture?.resetEvidence();
  });

  async function open(
    baseMinor = '90000',
    coverageStart = baseAt,
    referenceZone = 'America/Sao_Paulo',
  ) {
    const email = `i2-${randomUUID()}@example.test`;
    const fixtureSource = `192.0.2.${++fixtureIP}`;
    const auth = await http()
      .post('/auth/register')
      .set('X-Forwarded-For', fixtureSource)
      .send({
        email,
        password: 'fictional i2 password',
      })
      .expect(201);
    await pool.query(
      'UPDATE users SET email_verified_at = now() WHERE email = $1',
      [email],
    );
    const authorization = `Bearer ${(auth.body as { accessToken: string }).accessToken}`;
    const key = randomUUID();
    const terms = { baseMinor, coverageStart, referenceZone };
    await http()
      .post('/mvp/account/reserve')
      .set('Authorization', authorization)
      .set('Idempotency-Key', key)
      .send(terms)
      .expect(200);
    const response = await http()
      .post('/mvp/account')
      .set('Authorization', authorization)
      .set('Idempotency-Key', key)
      .send(terms)
      .expect(201);
    const { account, principalId } = response.body as {
      account: { id: string };
      principalId: string;
    };
    const input = {
      accountId: account.id,
      observedMinor: '80000',
      referenceAt: checkAt,
    };
    return {
      id: account.id,
      principalId,
      fixtureSource,
      authorization,
      preview: (changes = {}) =>
        http()
          .post('/mvp/check-previews')
          .set('Authorization', authorization)
          .send({ ...input, ...changes }),
      confirm: (
        expectedRevision: string,
        key: string = randomUUID(),
        changes = {},
      ) =>
        reservedPost('/mvp/checks', authorization, key, {
          ...input,
          expectedRevision,
          ...changes,
        }),
      list: (query = {}) =>
        http()
          .get(`/mvp/account/${account.id}/checks`)
          .set('Authorization', authorization)
          .query(query),
      move: (
        expectedRevision: string,
        amountMinor: number,
        occurredAt: string,
        key = randomUUID(),
      ) =>
        reservedPost('/mvp/transactions', authorization, key, {
          accountId: account.id,
          type: 'expense',
          currency: 'BRL',
          amountMinor,
          occurredAt,
          clientMutationId: randomUUID(),
          expectedRevision,
        }),
    };
  }

  async function counts(id: string) {
    const { rows } = await pool.query(
      `SELECT (SELECT count(*)::int FROM transactions WHERE account_id = $1) AS movements,
              (SELECT count(*)::int FROM mvp_balance_checks WHERE account_id = $1) AS checks,
              (SELECT count(*)::int FROM idempotency_keys
               WHERE response->>'accountId' = $1::uuid::text AND response ? 'observedMinor') AS receipts,
              (SELECT revision::text FROM mvp_accounts WHERE account_id = $1) AS revision`,
      [id],
    );
    return rows[0] as {
      movements: number;
      checks: number;
      receipts: number;
      revision: string;
    };
  }

  async function authorizeAudit(
    a: Awaited<ReturnType<typeof open>>,
    body: object,
    key: string,
  ) {
    const result = await http()
      .post('/mvp/audit-authorizations')
      .set('Authorization', a.authorization)
      .set('X-Forwarded-For', a.fixtureSource)
      .set('Idempotency-Key', key)
      .send({ ...body, password: 'fictional i2 password' })
      .expect(200);
    return (result.body as { proofId: string }).proofId;
  }

  function baseAudit(a: Awaited<ReturnType<typeof open>>) {
    return {
      input: (action: string, fields = {}) => ({
        accountId: a.id,
        targetId: a.id,
        action,
        reason: 'Fictitious base review',
        ...fields,
      }),
      preview: (input: object) =>
        http()
          .post('/mvp/audit-previews')
          .set('Authorization', a.authorization)
          .send(input),
      confirm: (
        input: object,
        preview: AuditPreview,
        key = randomUUID(),
        confirmed = true,
      ) =>
        reservedPost('/mvp/audited-changes', a.authorization, key, {
          ...input,
          expectedRevision: preview.revision,
          previewToken: preview.previewToken,
          confirmed,
        }),
      versions: () =>
        http()
          .get(`/mvp/account/${a.id}/base-versions`)
          .set('Authorization', a.authorization),
      history: () =>
        http()
          .get(`/mvp/account/${a.id}/history`)
          .set('Authorization', a.authorization),
    };
  }

  it('I5 S10 previews the exact base impact and fails closed pending contextual reauthentication', async () => {
    const a = await open();
    const b = await open();
    const audit = baseAudit(a);
    await a.move('1', 5500, baseAt).expect(201);
    const original = (await a.confirm('2').expect(201)).body as MvpCheckReceipt;
    await a.move('3', 1800, afterCheck).expect(201);

    const change = audit.input('correct_base', { baseMinor: '91000' });
    const preview = (await audit.preview(change).expect(200))
      .body as AuditPreview;
    expect(preview).toMatchObject({
      revision: '4',
      balanceMinor: '82700',
      projectedBalanceMinor: '83700',
      previousCoverageStart: baseAt,
      proposedCoverageStart: baseAt,
      coverageChanges: [],
      checks: [
        {
          id: original.id,
          originalDifferenceMinor: '4500',
          beforeMinor: '4500',
          afterMinor: '5500',
        },
      ],
    });
    await audit.confirm(change, preview, randomUUID(), false).expect(400);
    const correctionKey = randomUUID();
    await audit
      .confirm(change, preview, correctionKey)
      .expect(409)
      .expect(({ body }) =>
        expect((body as { code: string }).code).toBe(
          'CONTEXTUAL_REAUTHENTICATION_REQUIRED',
        ),
      );

    const suspend = audit.input('suspend_base');
    const suspension = (await audit.preview(suspend).expect(200))
      .body as AuditPreview;
    expect(suspension.projectedBalanceMinor).toBeNull();
    await audit
      .confirm(suspend, suspension)
      .expect(409)
      .expect(({ body }) =>
        expect((body as { code: string }).code).toBe(
          'CONTEXTUAL_REAUTHENTICATION_REQUIRED',
        ),
      );

    const foreign = baseAudit(b);
    await foreign.preview(change).expect(404);
    await http()
      .post('/mvp/audited-changes/reserve')
      .set('Authorization', b.authorization)
      .set('Idempotency-Key', randomUUID())
      .send({
        ...change,
        expectedRevision: preview.revision,
        previewToken: preview.previewToken,
        confirmed: true,
      })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'AUDIT_PREVIEW_REQUIRED' }),
      );
    await http()
      .get(`/mvp/account/${a.id}/base-versions`)
      .set('Authorization', b.authorization)
      .expect(404);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: {
            revision: '4',
            status: 'available',
            baseSuspended: null,
            balanceMinor: '82700',
          },
          entries: [
            {
              ...original,
              calculatedAtReferenceMinor: '84500',
              remainingDifferenceMinor: '4500',
            },
          ],
        }),
      );
    await audit
      .versions()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject([
          {
            action: 'original',
            revision: '1',
            baseMinor: '90000',
            reason: null,
          },
        ]),
      );

    await a.move('4', 100, afterCheck).expect(201);
    await audit
      .confirm(change, preview, correctionKey)
      .expect(409)
      .expect(({ body }) =>
        expect((body as { code: string }).code).toBe('STALE_REVISION'),
      );
  });

  it('I5 previews ambiguous coverage and refines time while base correction fails closed', async () => {
    const a = await open();
    const audit = baseAudit(a);
    const first = (await a.move('1', 5500, baseAt).expect(201))
      .body as MvpTransactionReceipt;
    const old = (await a.confirm('2').expect(201)).body as MvpCheckReceipt;
    const lateCut = '2026-01-04T12:00:00.000001Z';
    const later = (
      await a.confirm('3', randomUUID(), { referenceAt: lateCut }).expect(201)
    ).body as MvpCheckReceipt;
    const recoveryInput = {
      accountId: a.id,
      checkId: later.id,
      action: 'create',
      amountMinor: '1000',
      day: '2026-01-03',
      evidence: 'Fictitious receipt',
    };
    const dateOnlyReview = (
      await http()
        .post('/mvp/recovery-previews')
        .set('Authorization', a.authorization)
        .send(recoveryInput)
        .expect(200)
    ).body as { revision: string; previewToken: string };
    const dateOnly = (
      await reservedPost('/mvp/recoveries', a.authorization, randomUUID(), {
        ...recoveryInput,
        expectedRevision: dateOnlyReview.revision,
        confirmed: true,
        previewToken: dateOnlyReview.previewToken,
      }).expect(201)
    ).body as RecoveryReceipt;
    const newStart = '2026-01-03T12:00:00.000001Z';
    const change = audit.input('correct_base', {
      baseMinor: '84500',
      coverageStart: newStart,
    });
    const suspended = audit.input('suspend_base');
    const suspension = (await audit.preview(suspended).expect(200))
      .body as AuditPreview;
    await audit
      .confirm(suspended, suspension)
      .expect(409)
      .expect(({ body }) =>
        expect((body as { code: string }).code).toBe(
          'CONTEXTUAL_REAUTHENTICATION_REQUIRED',
        ),
      );
    const blocked = (await audit.preview(change).expect(200))
      .body as AuditPreview;
    expect(blocked).toMatchObject({
      previewToken: null,
      projectedBalanceMinor: null,
      ambiguousMovementIds: [dateOnly.transactionId],
      coverageChanges: [
        { id: first.id, after: 'before_base' },
        { id: dateOnly.transactionId, after: 'ambiguous' },
      ],
    });
    const refinement = audit.input('refine_occurrence', {
      targetId: dateOnly.transactionId,
      occurredAt: newStart,
    });
    await audit.preview({ ...refinement, occurredAt: lateCut }).expect(400);
    const reviewed = (await audit.preview(refinement).expect(200))
      .body as AuditPreview;
    await audit.confirm(refinement, reviewed).expect(201);
    const preview = (await audit.preview(change).expect(200))
      .body as AuditPreview;
    expect(preview).toMatchObject({
      projectedBalanceMinor: '83500',
      ambiguousMovementIds: [],
      coverageChanges: [{ id: first.id, after: 'before_base' }],
    });
    await audit
      .confirm(change, preview)
      .expect(409)
      .expect(({ body }) =>
        expect((body as { code: string }).code).toBe(
          'CONTEXTUAL_REAUTHENTICATION_REQUIRED',
        ),
      );
    await audit
      .history()
      .expect(200)
      .expect(({ body }) =>
        expect((body as CheckPage).entries).toMatchObject([
          {
            id: dateOnly.transactionId,
            coverage: 'covered',
            occurrenceDay: null,
            occurredAt: newStart,
          },
          { id: first.id, coverage: 'covered' },
        ]),
      );
    const checks = ((await a.list().expect(200)).body as CheckPage).entries;
    expect(checks).toMatchObject([
      { id: later.id, remainingDifferenceMinor: '3500' },
      {
        id: old.id,
        originalDifferenceMinor: '4500',
        calculatedAtReferenceMinor: '84500',
        remainingDifferenceMinor: '4500',
        status: 'open',
        resolutionStatus: 'open',
      },
    ]);
  });

  it('I5 blocks a base insert without contextual reauthentication and serializes a competing check', async () => {
    const a = await open();
    const audit = baseAudit(a);
    const change = audit.input('correct_base', {
      baseMinor: '-9223372036854775808',
    });
    await a.move('1', 1, baseAt).expect(201);
    const preview = (await audit.preview(change).expect(200))
      .body as AuditPreview;
    expect(preview.projectedBalanceMinor).toBe('-9223372036854775809');

    await expect(
      pool.query(
        `INSERT INTO mvp_base_versions
        (id,user_id,account_id,revision,action,base_minor,coverage_start,reason,write_key)
        VALUES ($1,$2,$3,3,'correct_base',-1,$4,'Fictitious reauthentication bypass',$5)`,
        [randomUUID(), a.principalId, a.id, baseAt, randomUUID()],
      ),
    ).rejects.toMatchObject({
      code: '23514',
      constraint: 'mvp_base_reauthentication_required',
    });
    await audit
      .history()
      .expect(200)
      .expect(({ body }) =>
        expect((body as CheckPage).summary).toMatchObject({
          balanceMinor: '89999',
          revision: '2',
        }),
      );
    await audit
      .versions()
      .expect(200)
      .expect(({ body }) => expect(body).toHaveLength(1));
    const concurrent = await Promise.all([
      a.confirm('2'),
      audit.confirm(change, preview),
    ]);
    expect(concurrent.map((result) => result.status).sort()).toEqual([
      201, 409,
    ]);
    await audit
      .history()
      .expect(200)
      .expect(({ body }) =>
        expect((body as CheckPage).summary.revision).toBe('3'),
      );
  });

  it('preserves S02 originals, includes the exact cut and keeps prior checks independently', async () => {
    const a = await open();
    await a.move('1', 5500, baseAt).expect(201);
    await a
      .preview()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          referenceAt: checkAt,
          calculatedMinor: '84500',
          differenceMinor: '4500',
          revision: '2',
        }),
      );
    expect(await counts(a.id)).toEqual({
      movements: 1,
      checks: 0,
      receipts: 0,
      revision: '2',
    });
    const key = randomUUID();
    const first = await a.confirm('2', key).expect(201);
    const original = first.body as { id: string; baseConfirmedAt: string };
    expect(first.body).toMatchObject({
      authorId: a.principalId,
      observedMinor: '80000',
      originalCalculatedMinor: '84500',
      originalDifferenceMinor: '4500',
      revision: '3',
      referenceAt: checkAt,
    });
    expect(Date.parse(original.baseConfirmedAt)).not.toBeNaN();
    expect(await counts(a.id)).toEqual({
      movements: 1,
      checks: 1,
      receipts: 1,
      revision: '3',
    });

    await a.move('3', 1800, afterCheck).expect(201);
    await a
      .list({ view: 'pending' })
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { balanceMinor: '82700', revision: '4' },
          entries: [
            {
              ...original,
              calculatedAtReferenceMinor: '84500',
              remainingDifferenceMinor: '4500',
              status: 'open',
            },
          ],
        }),
      );
    await a
      .confirm('2', key.toUpperCase())
      .expect(201)
      .expect(({ body }) => expect(body).toEqual(first.body));
    await a
      .confirm('2', key, { observedMinor: '79999' })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'IDEMPOTENCY_CONFLICT' }),
      );
    await a.move('4', 100, checkAt).expect(201);
    await a
      .confirm('5', randomUUID(), {
        referenceAt: afterCheck,
        observedMinor: '82600',
      })
      .expect(201);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { balanceMinor: '82600', revision: '6' },
          entries: [
            { status: 'coincident', remainingDifferenceMinor: '0' },
            {
              id: original.id,
              originalDifferenceMinor: '4500',
              calculatedAtReferenceMinor: '84400',
              remainingDifferenceMinor: '4400',
              status: 'open',
            },
          ],
        }),
      );
    await a
      .list({ view: 'pending' })
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          entries: [{ id: original.id, status: 'open' }],
        }),
      );
    expect(await counts(a.id)).toEqual({
      movements: 3,
      checks: 2,
      receipts: 2,
      revision: '6',
    });
  });

  it('enforces coverage and signed exact totals outside Int64, with no effects on rejection', async () => {
    const a = await open('9223372036854775807');
    const observedMinor = '-9223372036854775808';
    for (const referenceAt of [
      '2026-01-01T12:00:00.000000Z',
      '9999-12-31T00:00:00Z',
    ]) {
      await a.preview({ referenceAt }).expect(400);
      await a.confirm('1', randomUUID(), { referenceAt }).expect(400);
    }
    await a.preview({ observedMinor: '9223372036854775808' }).expect(400);
    await a.preview({ observedMinor: '-0' }).expect(400);
    await a.preview({ observedMinor: '0', referenceAt: baseAt }).expect(200);
    await a
      .preview({ observedMinor, referenceAt: baseAt })
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          calculatedMinor: '9223372036854775807',
          differenceMinor: '18446744073709551615',
        }),
      );
    expect(await counts(a.id)).toEqual({
      movements: 0,
      checks: 0,
      receipts: 0,
      revision: '1',
    });
    await a
      .confirm('1', randomUUID(), { observedMinor, referenceAt: baseAt })
      .expect(201)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          originalDifferenceMinor: '18446744073709551615',
        }),
      );
    const negative = await open('-1');
    await negative
      .confirm('1', randomUUID(), { observedMinor: '99', referenceAt: baseAt })
      .expect(201)
      .expect(({ body }) =>
        expect(body).toMatchObject({ originalDifferenceMinor: '-100' }),
      );
  });

  it('serializes check against expense and concurrent replay, including the shared key namespace', async () => {
    const a = await open();
    const key = randomUUID();
    const [check, move] = await Promise.all([
      a.confirm('1', key),
      a.move('1', 1800, checkAt),
    ]);
    expect([check.status, move.status].sort()).toEqual([201, 409]);
    expect((check.status === 409 ? check : move).body).toMatchObject({
      code: 'STALE_REVISION',
    });
    const nextKey = randomUUID();
    const [one, two] = await Promise.all([
      a.confirm('2', nextKey).expect(201),
      a.confirm('2', nextKey).expect(201),
    ]);
    expect(one.body).toEqual(two.body);
    expect(one.body).toMatchObject({
      originalCalculatedMinor: move.status === 201 ? '88200' : '90000',
    });
    await a
      .move('3', 1, checkAt, nextKey)
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'IDEMPOTENCY_CONFLICT' }),
      );
    expect(await counts(a.id)).toEqual({
      movements: Number(move.status === 201),
      checks: 1 + Number(check.status === 201),
      receipts: 1 + Number(check.status === 201),
      revision: '3',
    });
  });

  it('rolls back the observation and revision when the receipt fails, and rejects mutation', async () => {
    const a = await open();
    const key = randomUUID();
    await pool.query(`
      CREATE FUNCTION fail_i2_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN IF NEW.idempotency_key = '${key}' THEN RAISE EXCEPTION 'fixture failure'; END IF; RETURN NEW; END; $$;
      CREATE TRIGGER fail_i2_receipt BEFORE INSERT ON idempotency_keys
      FOR EACH ROW EXECUTE FUNCTION fail_i2_receipt();
    `);
    try {
      await a.confirm('1', key).expect(503);
      expect(await counts(a.id)).toEqual({
        movements: 0,
        checks: 0,
        receipts: 0,
        revision: '1',
      });
    } finally {
      await pool.query(
        'DROP TRIGGER fail_i2_receipt ON idempotency_keys; DROP FUNCTION fail_i2_receipt()',
      );
    }
    await a.confirm('1', key).expect(201);
    await expect(
      pool.query(
        'UPDATE mvp_balance_checks SET observed_minor = 0 WHERE account_id = $1',
        [a.id],
      ),
    ).rejects.toMatchObject({ constraint: 'mvp_check_immutable' });
    await expect(
      pool.query('DELETE FROM mvp_balance_checks WHERE account_id = $1', [
        a.id,
      ]),
    ).rejects.toMatchObject({
      code: '42501',
      message:
        'Financial history can only be removed by an active account deletion',
    });
    expect(await counts(a.id)).toMatchObject({
      checks: 1,
      receipts: 1,
      revision: '2',
    });
  });

  it('keeps reads at one confirmed revision and rejects an insert with no receipt at commit', async () => {
    const a = await open();
    const client = await pool.connect();
    let pendingRead: Promise<void> | undefined;
    try {
      await client.query('BEGIN');
      await client.query(
        `INSERT INTO mvp_balance_checks
        (id, user_id, account_id, observed_minor, reference_at, mvp_revision, mvp_write_key)
        VALUES ($1, $2, $3, 80000, $4, 2, $5)`,
        [randomUUID(), a.principalId, a.id, checkAt, randomUUID()],
      );
      pendingRead = a
        .list()
        .expect(200)
        .expect(({ body }) =>
          expect(body).toMatchObject({
            summary: { revision: '1', balanceMinor: '90000' },
            entries: [],
          }),
        )
        .then(() => undefined);
      await expect(client.query('COMMIT')).rejects.toMatchObject({
        code: '23503',
      });
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
    await pendingRead;
    await a.confirm('1').expect(201);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { revision: '2', balanceMinor: '90000' },
          entries: [{ revision: '2', remainingDifferenceMinor: '10000' }],
        }),
      );
  });

  it('does not reveal checks or pagination anchors across principals', async () => {
    const a = await open();
    const b = await open();
    const own = await a.confirm('1').expect(201);
    await b.preview({ accountId: a.id }).expect(404);
    await b.confirm('1', randomUUID(), { accountId: a.id }).expect(404);
    await http()
      .get(`/mvp/account/${a.id}/checks`)
      .set('Authorization', b.authorization)
      .expect(404);
    await b
      .list({ revision: '1', after: (own.body as { id: string }).id })
      .expect(400);
    await b
      .list()
      .expect(200)
      .expect(({ body }) => expect(body).toMatchObject({ entries: [] }));
  });

  it('requires a confirmed base even for an account owned by the principal', async () => {
    const a = await open();
    const legacy = await http()
      .post('/accounts')
      .set('Idempotency-Key', randomUUID())
      .set('Authorization', a.authorization)
      .send({ name: 'Legacy fixture', currency: 'BRL' })
      .expect(201);
    const accountId = (legacy.body as { id: string }).id;
    const requests = [
      () => a.preview({ accountId }),
      () => a.confirm('1', randomUUID(), { accountId }),
      () =>
        http()
          .get(`/mvp/account/${accountId}/checks`)
          .set('Authorization', a.authorization),
    ];
    for (const request of requests) {
      await request()
        .expect(409)
        .expect(({ body }) =>
          expect(body).toMatchObject({ code: 'BASE_REQUIRED' }),
        );
    }
  });

  it('pages in deterministic order and invalidates a cursor after another write', async () => {
    const a = await open();
    // Each request advances exactly one tracked revision and receipt.
    for (let revision = 2; revision <= 52; revision++) {
      await a.confirm(String(revision - 1)).expect(201);
    }
    const first = await a.list({ view: 'pending' }).expect(200);
    const { entries, nextAfter } = first.body as {
      entries: Array<{ id: string }>;
      nextAfter: string;
    };
    expect(entries).toHaveLength(50);
    expect(nextAfter).toBe(entries.at(-1)?.id);
    const last = await a
      .list({ view: 'pending', after: nextAfter, revision: '52' })
      .expect(200);
    const tail = last.body as {
      entries: Array<{ id: string }>;
      nextAfter: string | null;
    };
    expect(tail.entries).toHaveLength(1);
    expect(entries.some(({ id }) => id === tail.entries[0].id)).toBe(false);
    expect(tail.nextAfter).toBeNull();
    await a.move('52', 10, afterCheck).expect(201);
    await a
      .list({ after: nextAfter, revision: '52' })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'STALE_REVISION' }),
      );
  }, 30_000);
  async function recoveryFixture() {
    const a = await open('90000', '2026-11-14T12:00:00Z');
    await a.move('1', 5500, '2026-11-14T12:00:00Z').expect(201);
    const referenceAt = '2026-11-18T12:00:00Z';
    const check = await a
      .confirm('2', randomUUID(), { referenceAt })
      .expect(201);
    await a.move('3', 1800, '2026-11-18T12:10:00Z').expect(201);
    const input = {
      accountId: a.id,
      checkId: (check.body as { id: string }).id,
      amountMinor: '2500',
      day: '2026-11-15',
      occurredAt: '2026-11-15T15:00:00Z',
      description: 'Padaria',
    };
    const preview = (changes = {}) =>
      http()
        .post('/mvp/recovery-previews')
        .set('Authorization', a.authorization)
        .send({ ...input, ...changes });
    const recoveryToken = (body: RecoveryCommand) => {
      if (
        (body.action !== 'link' && body.action !== 'create') ||
        !body.evidence ||
        (body.action === 'link') !== Boolean(body.transactionId)
      )
        return undefined;
      const occurredAt = body.occurredAt ?? undefined;
      const [seconds, fraction = ''] =
        occurredAt?.slice(0, -1).split('.') ?? [];
      const normalized = {
        accountId: String(body.accountId).toLowerCase(),
        checkId: String(body.checkId).toLowerCase(),
        amountMinor: body.amountMinor,
        day: body.day,
        occurredAt: seconds ? `${seconds}.${fraction.padEnd(6, '0')}Z` : null,
        description:
          typeof body.description === 'string'
            ? body.description.trim() || null
            : null,
        externalSource: body.externalSource ?? null,
        externalReference:
          typeof body.externalReference === 'string'
            ? body.externalReference.trim() || null
            : null,
      };
      const previewKey = createHmac('sha256', integrationJwtSecret)
        .update('mvp.recovery.preview.v1')
        .digest();
      return createHmac('sha256', previewKey)
        .update(
          JSON.stringify([
            'mvp.recovery.confirm',
            1,
            a.principalId,
            normalized,
            body.action,
            body.transactionId
              ? String(body.transactionId).toLowerCase()
              : null,
            String(body.evidence).trim(),
            String(body.expectedRevision),
          ]),
        )
        .digest('hex');
    };
    const recover = (changes = {}, key = randomUUID()) => {
      const body: RecoveryCommand = {
        ...input,
        expectedRevision: '4',
        evidence: 'Compra identificada no comprovante',
        action: 'create',
        ...changes,
      };
      const previewToken = body.previewToken ?? recoveryToken(body);
      return reservedPost('/mvp/recoveries', a.authorization, key, {
        ...body,
        ...(previewToken
          ? { previewToken, confirmed: body.confirmed ?? true }
          : {}),
      });
    };
    const review = async ({
      action = 'create',
      evidence = 'Compra identificada no comprovante',
      ...terms
    }: Partial<RecoveryCommand> = {}) => {
      const response = await preview({ ...terms, action, evidence }).expect(
        200,
      );
      const { previewToken, revision } = response.body as {
        previewToken: string;
        revision: string;
      };
      expect(previewToken).toMatch(/^[0-9a-f]{64}$/);
      return {
        ...terms,
        action,
        evidence,
        expectedRevision: revision,
        previewToken,
      };
    };
    const ledger = () =>
      pool
        .query<{
          movements: number;
          recoveries: number;
          receipts: number;
          revision: string;
        }>(
          `SELECT (SELECT count(*)::int FROM transactions WHERE account_id = $1) AS movements,
          (SELECT count(*)::int FROM mvp_expense_recoveries WHERE account_id = $1) AS recoveries,
          (SELECT count(*)::int FROM idempotency_keys WHERE response->>'accountId' = $1::uuid::text
            AND response ? 'transactionId') AS receipts,
          (SELECT revision::text FROM mvp_accounts WHERE account_id = $1) AS revision`,
          [a.id],
        )
        .then(({ rows }) => rows[0]);
    return { a, input, preview, review, recover, ledger };
  }

  async function recalculateAfterUnavailable(
    account: Awaited<ReturnType<typeof open>>,
    checkId: string,
  ) {
    await pool.query(
      `UPDATE public.mvp_check_resolution_state
       SET status = 'unavailable', resolution_status = 'unavailable'
       WHERE account_id = $1 AND check_id = $2`,
      [account.id, checkId],
    );
    const {
      rows: [{ revision }],
    } = await pool.query<{ revision: string }>(
      'SELECT revision::text FROM public.mvp_accounts WHERE account_id = $1',
      [account.id],
    );
    await account.move(revision, 1, '2026-11-20T15:00:00Z').expect(201);
  }

  it('S03 keeps the original and resolves only the identified R$25 and R$20 expenses', async () => {
    const { a, input, preview, recover, ledger } = await recoveryFixture();
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { balanceMinor: '82700' },
          entries: [
            { remainingDifferenceMinor: '4500', resolutionStatus: 'open' },
          ],
        }),
      );
    await preview()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          revision: '4',
          dateStatus: 'eligible',
          candidates: [],
        }),
      );
    const first = await recover().expect(201);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { balanceMinor: '80200', revision: '5' },
          entries: [
            {
              originalCalculatedMinor: '84500',
              observedMinor: '80000',
              originalDifferenceMinor: '4500',
              calculatedAtReferenceMinor: '82000',
              remainingDifferenceMinor: '2000',
              resolutionStatus: 'partially_explained',
            },
          ],
        }),
      );
    await recover({
      expectedRevision: '5',
      amountMinor: '2000',
      day: '2026-11-16',
      occurredAt: '2026-11-16T15:00:00Z',
      description: 'Segunda despesa',
    }).expect(201);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { balanceMinor: '78200', revision: '6' },
          entries: [
            {
              originalCalculatedMinor: '84500',
              observedMinor: '80000',
              originalDifferenceMinor: '4500',
              remainingDifferenceMinor: '0',
              calculatedAtReferenceMinor: '80000',
              status: 'coincident',
              resolutionStatus: 'resolved',
            },
          ],
        }),
      );
    await a
      .list({ view: 'pending' })
      .expect(200)
      .expect(({ body }) => expect(body).toMatchObject({ entries: [] }));
    const audit = await pool.query<{
      user_id: string;
      transaction_id: string;
      declaration: unknown;
      evidence: string;
    }>(
      'SELECT user_id, transaction_id, declaration, evidence FROM mvp_expense_recoveries WHERE check_id = $1 ORDER BY mvp_revision',
      [input.checkId],
    );
    expect(audit.rows[0]).toMatchObject({
      user_id: a.principalId,
      transaction_id: (first.body as { transactionId: string }).transactionId,
      evidence: 'Compra identificada no comprovante',
      declaration: {
        amountMinor: '2500',
        day: '2026-11-15',
        occurredAt: '2026-11-15T15:00:00.000000Z',
      },
    });
    expect(await ledger()).toEqual({
      movements: 4,
      recoveries: 2,
      receipts: 2,
      revision: '6',
    });
  });

  it('classifies a nonzero return after an attributed zero on the same check', async () => {
    const { a, input, recover } = await recoveryFixture();
    await recover().expect(201);
    await recover({
      expectedRevision: '5',
      amountMinor: '2000',
      day: '2026-11-16',
      occurredAt: '2026-11-16T15:00:00Z',
      description: 'Segunda despesa',
    }).expect(201);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          entries: [
            {
              id: input.checkId,
              remainingDifferenceMinor: '0',
              resolutionStatus: 'resolved',
            },
          ],
        }),
      );

    await a.move('6', 1, '2026-11-17T15:00:00Z').expect(201);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          entries: [
            {
              id: input.checkId,
              remainingDifferenceMinor: '-1',
              resolutionStatus: 'reopened',
            },
          ],
        }),
      );
    const { rows } = await pool.query<{
      status: string;
      resolution_status: string;
    }>(
      `SELECT status, resolution_status FROM mvp_check_resolution_events
       WHERE check_id = $1 ORDER BY revision`,
      [input.checkId],
    );
    expect(
      rows.map(({ status, resolution_status }) => [status, resolution_status]),
    ).toEqual([
      ['open', 'open'],
      ['partially_explained', 'partially_explained'],
      ['resolved', 'resolved'],
      ['open', 'reopened'],
    ]);
    await recalculateAfterUnavailable(a, input.checkId);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          entries: [
            {
              id: input.checkId,
              remainingDifferenceMinor: '-1',
              resolutionStatus: 'reopened',
            },
          ],
        }),
      );
  });

  it('distinguishes a return after a numerical match from an attributed reopening', async () => {
    const a = await open('90000', '2026-11-14T12:00:00Z');
    await a.move('1', 5500, '2026-11-14T12:00:00Z').expect(201);
    const check = await a
      .confirm('2', randomUUID(), {
        referenceAt: '2026-11-18T12:00:00Z',
      })
      .expect(201);
    const checkId = (check.body as { id: string }).id;

    await a.move('3', 4500, '2026-11-16T15:00:00Z').expect(201);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          entries: [
            {
              id: checkId,
              remainingDifferenceMinor: '0',
              resolutionStatus: 'coincident',
            },
          ],
        }),
      );
    await a.move('4', 1, '2026-11-17T15:00:00Z').expect(201);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          entries: [
            {
              id: checkId,
              remainingDifferenceMinor: '-1',
              resolutionStatus: 'after_numerical_match',
            },
          ],
        }),
      );
    await recalculateAfterUnavailable(a, checkId);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          entries: [
            {
              id: checkId,
              remainingDifferenceMinor: '-1',
              resolutionStatus: 'after_numerical_match',
            },
          ],
        }),
      );
  });

  it('starts a provable episode when a legacy check first reaches a recorded zero', async () => {
    const { a, input, recover } = await recoveryFixture();
    await pool.query(
      'UPDATE public.mvp_check_resolution_state SET history_complete = false WHERE check_id = $1',
      [input.checkId],
    );
    await recover().expect(201);
    await recover({ expectedRevision: '5', amountMinor: '2000' }).expect(201);
    await a.move('6', 1, '2026-11-17T15:00:00Z').expect(201);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          entries: [
            {
              id: input.checkId,
              remainingDifferenceMinor: '-1',
              resolutionStatus: 'reopened',
            },
          ],
        }),
      );
  });

  it('replays a stored recovery unchanged and still requires review for a new request', async () => {
    const { a, input, review, recover, ledger } = await recoveryFixture();
    const key = randomUUID();
    const evidence = 'Compra identificada no comprovante';
    const operationRef = `mvp.recovery.confirm:${key}`;
    const reviewed = await review();
    const receipt = (await recover(reviewed, key).expect(201))
      .body as RecoveryReceipt;
    const initialEvidence = await writerFixture.readRecords();
    expect(
      initialEvidence
        .filter((event) => event.operationRef === operationRef)
        .map((event) => event.eventType),
    ).toEqual(['INTENT_RESERVED', 'EFFECT_COMMITTED']);
    const committedLedger = await ledger();
    const replayBody = {
      ...input,
      ...reviewed,
      evidence,
      action: 'create',
      confirmed: true,
    };

    const replay = await http()
      .post('/mvp/recoveries')
      .set('Authorization', a.authorization)
      .set('Idempotency-Key', key)
      .send(replayBody);
    expect(replay.status).toBe(201);
    expect(replay.body).toEqual(receipt);
    expect(await ledger()).toEqual(committedLedger);
    expect(await writerFixture.readRecords()).toEqual(initialEvidence);

    const newKey = randomUUID();
    const legacyBody = {
      ...input,
      expectedRevision: '4',
      evidence,
      action: 'create',
    };
    await http()
      .post('/mvp/recoveries/reserve')
      .set('Authorization', a.authorization)
      .set('Idempotency-Key', newKey)
      .send(legacyBody)
      .expect(400);
    await http()
      .post('/mvp/recoveries')
      .set('Authorization', a.authorization)
      .set('Idempotency-Key', newKey)
      .send(legacyBody)
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'INTENT_RESERVATION_REQUIRED' }),
      );
    expect(await ledger()).toEqual(committedLedger);
  });

  it('assigns zero delta to a linked movement included in the original check', async () => {
    const { a, recover, ledger } = await recoveryFixture();
    const {
      rows: [original],
    } = await pool.query<{ id: string }>(
      'SELECT id FROM transactions WHERE account_id = $1 AND amount_minor = 5500',
      [a.id],
    );
    await recover({
      action: 'link',
      transactionId: original.id,
      amountMinor: '5500',
      day: '2026-11-14',
      occurredAt: '2026-11-14T12:00:00Z',
    }).expect(201);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { balanceMinor: '82700' },
          entries: [
            { remainingDifferenceMinor: '4500', resolutionStatus: 'open' },
          ],
        }),
      );
    expect(await ledger()).toEqual({
      movements: 2,
      recoveries: 1,
      receipts: 1,
      revision: '5',
    });
  });

  it('audits withdrawal and restoration on one pair without changing cents or replaying the association', async () => {
    const { a, input, review, recover, ledger } = await recoveryFixture();
    const originalKey = randomUUID();
    const originalTerms = await review({ amountMinor: '4500' });
    const original = (await recover(originalTerms, originalKey).expect(201))
      .body as RecoveryReceipt;
    const afterLink = await ledger();
    await expect(
      pool.query(
        `INSERT INTO public.mvp_attribution_versions
          (id, user_id, account_id, recovery_id, revision, write_key, action, reason)
          VALUES ($1,$2,$3,$4,6,$5,'withdraw_attribution','Fictitious unpaired receipt')`,
        [randomUUID(), a.principalId, a.id, original.id, originalKey],
      ),
    ).rejects.toThrow('Attribution version requires its canonical receipt');
    expect(await ledger()).toEqual(afterLink);
    const audit = baseAudit(a);
    const withdraw = audit.input('withdraw_attribution', {
      targetId: original.id,
    });
    const before = (await audit.preview(withdraw).expect(200))
      .body as AuditPreview;
    const other = await open();
    await baseAudit(other)
      .preview({ ...withdraw, accountId: other.id })
      .expect(404);
    await audit.confirm(withdraw, before, randomUUID(), false).expect(400);
    await audit
      .confirm({ ...withdraw, reason: 'Changed reason' }, before)
      .expect(409);
    const rejectReceipt = async (terms: object, preview: AuditPreview) => {
      const key = randomUUID();
      const snapshot = await ledger();
      const trail = () =>
        pool
          .query(
            `SELECT id, action, revision::text FROM public.mvp_attribution_versions
         WHERE recovery_id = $1 ORDER BY revision`,
            [original.id],
          )
          .then(({ rows }) => rows);
      const prior = await trail();
      await pool.query(`CREATE FUNCTION v42a_fail_attribution_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN IF NEW.response->>'action' IN ('withdraw_attribution', 'restore_attribution') THEN
          RAISE EXCEPTION 'injected attribution receipt failure'; END IF; RETURN NEW; END $$;
        CREATE TRIGGER v42a_fail_attribution_receipt BEFORE INSERT ON public.idempotency_keys
        FOR EACH ROW EXECUTE FUNCTION v42a_fail_attribution_receipt();`);
      try {
        await audit.confirm(terms, preview, key).expect(503);
        expect(await ledger()).toEqual(snapshot);
        expect(await trail()).toEqual(prior);
        const receipts = await pool.query(
          'SELECT 1 FROM public.idempotency_keys WHERE idempotency_key = $1',
          [key],
        );
        expect(receipts.rowCount).toBe(0);
        await http()
          .post('/mvp/intents/close')
          .set('Authorization', a.authorization)
          .set('Idempotency-Key', key)
          .send({ confirmed: true })
          .expect(200)
          .expect(({ body }) =>
            expect(body).toMatchObject({ status: 'closed_no_effect' }),
          );
      } finally {
        await pool.query(`DROP TRIGGER v42a_fail_attribution_receipt ON public.idempotency_keys;
          DROP FUNCTION v42a_fail_attribution_receipt()`);
      }
    };
    await rejectReceipt(withdraw, before);
    const [winner, loser] = await Promise.all([
      audit.confirm(withdraw, before),
      audit.confirm(withdraw, before),
    ]).then((replies) =>
      replies.sort((left, right) => left.status - right.status),
    );
    expect([winner.status, loser.status]).toEqual([201, 409]);
    const withdrawn = winner.body as AuditReceipt;
    expect(withdrawn).toMatchObject({
      recoveryId: original.id,
      action: 'withdraw_attribution',
      revision: '6',
    });
    await recover(originalTerms, originalKey)
      .expect(201)
      .expect(({ body }) => expect(body).toEqual(original));
    const assertState = (status: string) =>
      a
        .list()
        .expect(200)
        .expect(({ body }) => {
          expect(body).toMatchObject({
            summary: { balanceMinor: '78200' },
            entries: [
              {
                id: input.checkId,
                remainingDifferenceMinor: '0',
                resolutionStatus: status,
              },
            ],
          });
        });
    await assertState('coincident');
    const restore = audit.input('restore_attribution', {
      targetId: original.id,
      evidence:
        'Comprovante original revalidado com identificador independente',
    });
    await audit
      .preview({ ...restore, evidence: 'Compra identificada no comprovante' })
      .expect(400);
    const ready = (await audit.preview(restore).expect(200))
      .body as AuditPreview;
    await audit.confirm(restore, before).expect(409);
    await audit
      .confirm(
        { ...restore, evidence: 'Different confirmation evidence' },
        ready,
      )
      .expect(409);
    await rejectReceipt(restore, ready);
    const keys = [randomUUID(), randomUUID()];
    const restoreAttempts = await Promise.all([
      audit.confirm(restore, ready, keys[0]),
      audit.confirm(restore, ready, keys[1]),
    ]);
    expect(restoreAttempts.map(({ status }) => status).sort()).toEqual([
      201, 409,
    ]);
    const restoredIndex = restoreAttempts[0].status === 201 ? 0 : 1;
    const restored = restoreAttempts[restoredIndex].body as AuditReceipt;
    expect(restored.id).not.toBe(withdrawn.id);
    expect(restored.id).not.toBe(original.id);
    await audit
      .confirm(restore, ready, keys[restoredIndex])
      .expect(201)
      .expect(({ body }) => expect(body).toEqual(restored));
    await assertState('resolved');
    expect(await ledger()).toEqual({ ...afterLink, revision: '7' });
    const path = `/mvp/account/${a.id}/checks/${input.checkId}/attributions`;
    await http()
      .get(path)
      .set('Authorization', other.authorization)
      .expect(404);
    await http()
      .get(path)
      .set('Authorization', a.authorization)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject([
          {
            id: original.id,
            transactionId: original.transactionId,
            evidence: 'Compra identificada no comprovante',
            decisions: [
              { id: withdrawn.id, reason: withdraw.reason },
              { id: restored.id, action: 'restore_attribution' },
            ],
          },
        ]),
      );
  });

  it('rejects restoration after the same expense stops contributing at the cutoff', async () => {
    const { a, ledger, review, recover } = await recoveryFixture();
    const original = (
      await recover(await review({ amountMinor: '4500' })).expect(201)
    ).body as RecoveryReceipt;
    const audit = baseAudit(a);
    const withdraw = audit.input('withdraw_attribution', {
      targetId: original.id,
    });
    await audit
      .confirm(
        withdraw,
        (await audit.preview(withdraw).expect(200)).body as AuditPreview,
      )
      .expect(201);
    const restore = audit.input('restore_attribution', {
      targetId: original.id,
      evidence: 'Independent evidence for the original pair',
    });
    const ready = (await audit.preview(restore).expect(200))
      .body as AuditPreview;
    const move = audit.input('correct', {
      targetId: original.transactionId,
      occurredAt: '2026-11-18T12:30:00Z',
    });
    const movePreview = (await audit.preview(move).expect(200))
      .body as AuditPreview;
    const key = randomUUID();
    const proof = await authorizeAudit(
      a,
      {
        ...move,
        expectedRevision: movePreview.revision,
        previewToken: movePreview.previewToken,
        confirmed: true,
      },
      key,
    );
    await audit
      .confirm(move, movePreview, key)
      .set('Contextual-Proof', proof)
      .expect(201);
    const before = await ledger();
    await audit.confirm(restore, ready).expect(409);
    await audit.preview(restore).expect(400);
    expect(await ledger()).toEqual(before);
    await a
      .list()
      .expect(200)
      .expect(({ body }) => {
        expect(body).toMatchObject({
          entries: [
            {
              remainingDifferenceMinor: '4500',
              resolutionStatus: 'after_numerical_match',
            },
          ],
        });
      });
  });

  it('S04 preserves an inverted residue and distinguishes unlinked numeric coincidence', async () => {
    const inverted = await recoveryFixture();
    await inverted.recover({ amountMinor: '5000' }).expect(201);
    await inverted.a
      .list({ view: 'pending' })
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { balanceMinor: '77700' },
          entries: [
            { remainingDifferenceMinor: '-500', resolutionStatus: 'open' },
          ],
        }),
      );
    const coincident = await recoveryFixture();
    await coincident.a.move('4', 4500, coincident.input.occurredAt).expect(201);
    const before = await coincident.ledger();
    const {
      rows: [oldExpense],
    } = await pool.query<{ id: string }>(
      'SELECT id FROM public.transactions WHERE account_id = $1 AND amount_minor = 5500',
      [coincident.a.id],
    );
    await expect(
      pool.query(
        `INSERT INTO public.mvp_expense_recoveries
          (id, user_id, account_id, check_id, transaction_id, action, declaration, evidence, mvp_revision, mvp_write_key)
          VALUES ($1,$2,$3,$4,$5,'link','{}','Fictitious evidence',6,$6)`,
        [
          randomUUID(),
          coincident.a.principalId,
          coincident.a.id,
          coincident.input.checkId,
          oldExpense.id,
          randomUUID(),
        ],
      ),
    ).rejects.toMatchObject({ constraint: 'mvp_recovery_movement_ineligible' });
    await coincident
      .preview()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          remainingDifferenceMinor: '0',
          projectedBalanceMinor: null,
          projectedRemainingDifferenceMinor: null,
        }),
      );
    await coincident
      .recover({ expectedRevision: '5' })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'RECOVERY_DIVERGENCE_REQUIRED' }),
      );
    const writeDistinctRecoveryWithoutGap = async () => {
      const client = await pool.connect();
      const recoveryId = randomUUID();
      const key = randomUUID();
      const hash = 'a'.repeat(64);
      try {
        await client.query('BEGIN');
        await client.query(
          `INSERT INTO public.mvp_write_intents
            (holder, environment, intent_key, operation, target_id, request_hash, terms, reserved_at, expires_at)
           VALUES ($1, public.lenver_contextual_environment(), $2, 'mvp.recovery.confirm', $3,
             $4, '{}'::jsonb, statement_timestamp(), statement_timestamp() + interval '720 hours')`,
          [coincident.a.principalId, key, coincident.input.checkId, hash],
        );
        await client.query(
          `INSERT INTO public.idempotency_keys
            (id, user_id, idempotency_key, request_hash, response)
           VALUES ($1, $2, $3, $4, $5::jsonb)`,
          [
            randomUUID(),
            coincident.a.principalId,
            key,
            hash,
            JSON.stringify({
              id: recoveryId,
              accountId: coincident.a.id,
              checkId: coincident.input.checkId,
              transactionId: recoveryId,
              action: 'create',
              revision: '6',
            }),
          ],
        );
        await client.query(
          `INSERT INTO public.transactions
            (id, user_id, account_id, type, amount_minor, currency, description,
             occurred_at, mvp_revision, mvp_write_key, mvp_recovery_id)
           VALUES ($1, $2, $3, 'expense', 100, 'BRL', 'Despesa de teste',
             '2026-11-17T15:00:00Z', 6, $4, $1)`,
          [recoveryId, coincident.a.principalId, coincident.a.id, key],
        );
        await client.query(
          `INSERT INTO public.mvp_expense_recoveries
            (id, user_id, account_id, check_id, transaction_id, action,
             declaration, evidence, mvp_revision, mvp_write_key)
           VALUES ($1, $2, $3, $4, $1, 'create', '{}'::jsonb,
             'Evidência sintética', 6, $5)`,
          [
            recoveryId,
            coincident.a.principalId,
            coincident.a.id,
            coincident.input.checkId,
            key,
          ],
        );
        await client.query('ROLLBACK');
        throw new Error('Expected direct recovery creation to be rejected');
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
    };
    await expect(writeDistinctRecoveryWithoutGap()).rejects.toMatchObject({
      constraint: 'mvp_recovery_divergence_required',
    });
    expect(await coincident.ledger()).toEqual(before);
    await coincident.a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          entries: [
            {
              remainingDifferenceMinor: '0',
              resolutionStatus: 'coincident',
              originalDifferenceMinor: '4500',
            },
          ],
        }),
      );
  });

  it('S05 preview and deferral have no effects; history link and distinct purchase require explicit confirmation', async () => {
    const { a, input, preview, recover, ledger } = await recoveryFixture();
    const same = await a.move('4', 2500, input.occurredAt).expect(201);
    const sameID = (same.body as { id: string }).id;
    const similar = await a.move('5', 2500, '2026-11-15T17:00:00Z').expect(201);
    const similarID = (similar.body as { id: string }).id;
    await preview()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          revision: '6',
          candidates: [{ id: similarID }, { id: sameID }],
          selectedMovement: null,
          previewToken: null,
        }),
      );
    const reviewedEvidence = 'Comprovante conferido na origem';
    const reviewed = (
      await preview({
        amountMinor: '2400',
        action: 'link',
        transactionId: sameID,
        evidence: reviewedEvidence,
      }).expect(200)
    ).body as {
      revision: string;
      selectedMovement: { id: string };
      previewToken: string;
    };
    expect(reviewed).toMatchObject({
      revision: '6',
      selectedMovement: { id: sameID },
    });
    expect(reviewed.previewToken).toMatch(/^[0-9a-f]{64}$/);
    expect(await ledger()).toEqual({
      movements: 4,
      recoveries: 0,
      receipts: 0,
      revision: '6',
    });
    await recover({ action: undefined, expectedRevision: '6' }).expect(400);
    await recover({ action: 'link', expectedRevision: '6' }).expect(400);
    await recover({
      action: 'link',
      transactionId: sameID,
      evidence: `${reviewedEvidence} alterado`,
      expectedRevision: '6',
      previewToken: reviewed.previewToken,
    })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'RECOVERY_PREVIEW_REQUIRED' }),
      );
    await recover({
      action: 'link',
      transactionId: similarID,
      evidence: reviewedEvidence,
      expectedRevision: '6',
      previewToken: reviewed.previewToken,
    })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'RECOVERY_PREVIEW_REQUIRED' }),
      );
    expect(await ledger()).toEqual({
      movements: 4,
      recoveries: 0,
      receipts: 0,
      revision: '6',
    });
    await recover({
      action: 'link',
      transactionId: sameID,
      expectedRevision: '6',
      amountMinor: '2400',
      evidence: reviewedEvidence,
      previewToken: reviewed.previewToken,
    }).expect(201);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { balanceMinor: '77700', revision: '7' },
          entries: [{ remainingDifferenceMinor: '-500' }],
        }),
      );
    await recover({
      action: 'link',
      transactionId: sameID,
      expectedRevision: '7',
    })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'MOVEMENT_ALREADY_LINKED' }),
      );

    const separate = await recoveryFixture();
    await separate.a.move('4', 2500, separate.input.occurredAt).expect(201);
    await separate
      .preview()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          revision: '5',
          candidates: [expect.objectContaining({ amountMinor: '2500' })],
          selectedMovement: null,
          previewToken: null,
        }),
      );
    expect(await separate.ledger()).toEqual({
      movements: 3,
      recoveries: 0,
      receipts: 0,
      revision: '5',
    });
    const dateOnlyRecovery = await separate.review({ occurredAt: null });
    const recovered = await separate.recover(dateOnlyRecovery).expect(201);
    const {
      rows: [persistedOccurrence],
    } = await pool.query<{ latest: string; dayEnd: string }>(
      `SELECT to_char(t.latest_occurrence_at AT TIME ZONE 'UTC',
          'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS latest,
        to_char((public.mvp_civil_day_start($2::pg_catalog.date + 1, 'America/Sao_Paulo')
          - interval '1 microsecond') AT TIME ZONE 'UTC',
          'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "dayEnd"
       FROM public.transactions t WHERE t.id = $1`,
      [(recovered.body as RecoveryReceipt).transactionId, separate.input.day],
    );
    expect(persistedOccurrence.latest).toBe(persistedOccurrence.dayEnd);
    await separate.a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { balanceMinor: '77700' },
          entries: [{ remainingDifferenceMinor: '-500' }],
        }),
      );
  });

  it('S05 rejects a current-day date-only recovery beyond the confirmed cut', async () => {
    const { preview, recover, ledger } = await recoveryFixture();
    const {
      rows: [{ day }],
    } = await pool.query<{ day: string }>(`
      SELECT (statement_timestamp() AT TIME ZONE 'America/Sao_Paulo')::pg_catalog.date::text AS day`);
    const dateOnly = { day, occurredAt: null };
    const reviewed = await preview(dateOnly).expect(200);
    expect(reviewed.body).toMatchObject({
      dateStatus: 'after_check',
      previewToken: null,
    });
    const before = await ledger();
    await recover(dateOnly).expect(400);
    expect(await ledger()).toEqual(before);
  });

  it('derives a current-day date-only recovery bound in the authorized INSERT statement', async () => {
    const account = await open();
    const {
      rows: [window],
    } = await pool.query<{
      day: string;
      occurredAt: string;
      latestBefore: string;
    }>(`
      WITH today AS (
        SELECT (statement_timestamp() AT TIME ZONE 'America/Sao_Paulo')::pg_catalog.date AS day
      )
      SELECT today.day::pg_catalog.text AS day,
        to_char(public.mvp_civil_day_start(today.day, 'America/Sao_Paulo') AT TIME ZONE 'UTC',
          'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "occurredAt",
        to_char(LEAST(statement_timestamp(),
          public.mvp_civil_day_start(today.day + 1, 'America/Sao_Paulo') - interval '1 microsecond')
          AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "latestBefore"
      FROM today`);
    const key = randomUUID();
    const operationRef = `mvp.recovery.confirm:${key}`;
    const requestHash = createHash('sha256')
      .update(
        JSON.stringify(['mvp.recovery.confirm', 1, account.principalId, key]),
      )
      .digest('hex');
    const id = randomUUID();
    const row = {
      id,
      user_id: account.principalId,
      account_id: account.id,
      category_id: null,
      type: 'expense',
      amount_minor: 2500,
      currency: 'BRL',
      description: 'Temporal boundary validation',
      occurred_at: window.occurredAt,
      occurrence_day: window.day,
      occurrence_zone: 'America/Sao_Paulo',
      latest_occurrence_at: null,
      mvp_write_key: key,
      mvp_revision: '2',
      mvp_recovery_id: id,
    };
    const client = await pool.connect();
    let reserved = false;
    try {
      await client.query('BEGIN');
      await writerFixture.evidence.reserve(
        operationRef,
        account.principalId,
        requestHash,
        false,
        client,
      );
      reserved = true;
      const attestation =
        await writerFixture.evidence.authorizeFinancialMutation(
          client,
          operationRef,
          account.principalId,
          requestHash,
          row,
        );
      await client.query('SELECT pg_sleep(0.02)');
      const {
        rows: [inserted],
      } = await client.query<{ latest: string; createdAt: string }>(
        `SELECT to_char(inserted.latest_occurrence_at AT TIME ZONE 'UTC',
            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS latest,
          to_char(inserted.created_at AT TIME ZONE 'UTC',
            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "createdAt"
         FROM public.insert_authorized_transaction(
           $1,$2,$3,$4::pg_catalog.jsonb,$5,$6,$7,$8,$9) AS inserted`,
        [
          operationRef,
          account.principalId,
          requestHash,
          JSON.stringify(row),
          null,
          null,
          attestation.termsDigest,
          attestation.expires,
          attestation.mac,
        ],
      );
      expect(inserted.latest).toBe(inserted.createdAt);
      expect(inserted.latest).not.toBe(window.latestBefore);
    } finally {
      await client.query('ROLLBACK').catch(() => undefined);
      client.release();
      if (reserved)
        await writerFixture.evidence.closeNoEffectForKey(
          account.principalId,
          key,
        );
    }
    const { rows: remaining } = await pool.query(
      'SELECT id FROM public.transactions WHERE id = $1',
      [id],
    );
    expect(remaining).toHaveLength(0);
  });

  it('S05/S07 serializes stable reference replays and rejects incompatible targets and stale unreferenced previews', async () => {
    const { a, input, recover, ledger, preview, review } =
      await recoveryFixture();
    const reference = {
      externalSource: 'bank-a',
      externalReference: 'genuine-reference-1',
    };
    await recover({ externalSource: 'bank-a' }).expect(400);
    const key = randomUUID();
    const reviewed = await review(reference);
    const [a1, a2] = await Promise.all([
      recover(reviewed, key).expect(201),
      recover(reviewed, key).expect(201),
    ]);
    expect(a1.body).toEqual(a2.body);
    await recover(reviewed)
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'STALE_REVISION' }),
      );
    expect(await ledger()).toEqual({
      movements: 3,
      recoveries: 1,
      receipts: 1,
      revision: '5',
    });
    await preview(reference)
      .expect(200)
      .expect(({ body }) =>
        expect(
          (body as { existingRecovery: unknown }).existingRecovery,
        ).toEqual(a1.body),
      );
    await recover(await review(reference))
      .expect(201)
      .expect(({ body }) => expect(body).toEqual(a1.body));
    await preview({
      ...reference,
      amountMinor: '2000',
      action: 'create',
      evidence: reviewed.evidence,
    })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'EXTERNAL_REFERENCE_CONFLICT' }),
      );
    await recover({ ...reference, amountMinor: '2000' }, key)
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'IDEMPOTENCY_CONFLICT' }),
      );
    await recover()
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'STALE_REVISION' }),
      );
    const other = await a.move('5', 2500, input.occurredAt).expect(201);
    await preview({
      ...reference,
      action: 'link',
      transactionId: (other.body as { id: string }).id,
      evidence: reviewed.evidence,
    })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'EXTERNAL_REFERENCE_CONFLICT' }),
      );
    await recover(
      await review({
        ...reference,
        action: 'link',
        transactionId: (a1.body as { transactionId: string }).transactionId,
      }),
    )
      .expect(201)
      .expect(({ body }) => expect(body).toEqual(a1.body));
  });

  it('allows one winner when clients race to use the same reference for incompatible expenses', async () => {
    const { recover, ledger, review } = await recoveryFixture();
    const reference = {
      externalSource: 'bank-a',
      externalReference: 'racing-provider-id',
    };
    const decisions = await Promise.all([
      review(reference),
      review({ ...reference, amountMinor: '2600' }),
    ]);
    const replies = await Promise.all(
      decisions.map((decision) => recover(decision)),
    );
    expect(replies.map(({ status }) => status).sort()).toEqual([201, 409]);
    expect(replies.find(({ status }) => status === 409)?.body).toMatchObject({
      code: 'STALE_REVISION',
    });
    expect(await ledger()).toEqual({
      movements: 3,
      recoveries: 1,
      receipts: 1,
      revision: '5',
    });
  });

  it('reuses a genuine expense reference only through an independently confirmed pair', async () => {
    const { a, recover, ledger, review } = await recoveryFixture();
    const reference = {
      externalSource: 'bank-a',
      externalReference: 'independent-check',
    };
    const original = (await recover(await review(reference)).expect(201))
      .body as RecoveryReceipt;
    const second = (
      await a
        .confirm('5', randomUUID(), {
          referenceAt: '2026-11-18T12:00:00Z',
          observedMinor: '81000',
        })
        .expect(201)
    ).body as MvpCheckReceipt;
    const before = await ledger();
    const terms = { ...reference, checkId: second.id, expectedRevision: '6' };
    await recover(terms).expect(409);
    const link = await review({
      ...reference,
      checkId: second.id,
      action: 'link',
      transactionId: original.transactionId,
    });
    const key = randomUUID();
    const linked = (await recover(link, key).expect(201))
      .body as RecoveryReceipt;
    expect(linked.id).not.toBe(original.id);
    expect(linked).toMatchObject({
      action: 'link',
      checkId: second.id,
      transactionId: original.transactionId,
    });
    await recover(link, key)
      .expect(201)
      .expect(({ body }) => expect(body).toEqual(linked));
    expect(await ledger()).toEqual({
      ...before,
      recoveries: 2,
      receipts: 2,
      revision: '7',
    });
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(
          (body as CheckPage).entries.find((entry) => entry.id === second.id),
        ).toMatchObject({ remainingDifferenceMinor: '1000' }),
      );
  });

  it('S09 rolls back before the recovery link, then serializes a retry against another confirmation', async () => {
    const { recover, ledger, a, review } = await recoveryFixture();
    const old = await ledger();
    const reviewed = await review();
    await pool.query(`CREATE FUNCTION i3_fail_link() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'injected link failure'; END $$;
      CREATE TRIGGER i3_fail_link BEFORE INSERT ON mvp_expense_recoveries
      FOR EACH ROW EXECUTE FUNCTION i3_fail_link();`);
    const key = randomUUID();
    try {
      await recover(reviewed, key).expect(503);
      expect(await ledger()).toEqual(old);
    } finally {
      await pool.query(
        'DROP TRIGGER i3_fail_link ON mvp_expense_recoveries; DROP FUNCTION i3_fail_link()',
      );
    }
    const [first, concurrent] = await Promise.all([
      recover(reviewed, key),
      a.confirm('4', randomUUID(), { referenceAt: '2026-11-19T12:00:00Z' }),
    ]);
    expect([first.status, concurrent.status].sort()).toEqual([201, 409]);
    if (first.status === 201) {
      await recover(reviewed, key)
        .expect(201)
        .expect(({ body }) => expect(body).toEqual(first.body));
    } else {
      await recover(await review()).expect(201);
    }
    expect((await ledger()).recoveries).toBe(1);
  });

  it('isolates candidates, selected transaction IDs, checks and external references between holders', async () => {
    const a = await recoveryFixture();
    const b = await recoveryFixture();
    const reference = {
      externalSource: 'bank-a',
      externalReference: 'same-provider-id',
    };
    const first = await a.recover(reference).expect(201);
    await b
      .preview({ ...reference, accountId: a.a.id, checkId: a.input.checkId })
      .expect(404);
    await b.preview({ checkId: a.input.checkId }).expect(404);
    await b
      .recover({
        action: 'link',
        transactionId: (first.body as { transactionId: string }).transactionId,
      })
      .expect(404);
    await b
      .preview(reference)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          candidates: [],
          selectedMovement: null,
          previewToken: null,
          existingRecovery: null,
        }),
      );
    await b.recover(reference).expect(201);
    await http().post('/mvp/recovery-previews').send(a.input).expect(401);
  });

  it('S11 freezes day precision and rejects cuts whose inclusion depends on an unknown time', async () => {
    const { a, preview, recover, ledger } = await recoveryFixture();
    await preview({ day: '2026-11-14', occurredAt: null })
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({ dateStatus: 'time_required' }),
      );
    await preview({ day: '2026-11-18', occurredAt: null })
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          dateStatus: 'time_required',
          ambiguousCheckIds: [expect.any(String)],
        }),
      );
    await recover({ day: '2026-11-18', occurredAt: null })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'OCCURRENCE_TIME_REQUIRED' }),
      );
    await preview({ day: '2026-11-13', occurredAt: null })
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({ dateStatus: 'outside_coverage' }),
      );
    await preview({
      day: '2026-11-18',
      occurredAt: '2026-11-18T12:00:00.000001Z',
    })
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({ dateStatus: 'after_check' }),
      );
    await preview({
      day: '2026-11-18',
      occurredAt: '2026-11-18T12:00:00.000000Z',
    })
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({ dateStatus: 'eligible' }),
      );
    const noTime = await recover({
      occurredAt: null,
      amountMinor: '1000',
    }).expect(201);
    const { transactionId } = noTime.body as { transactionId: string };
    await http()
      .get(`/mvp/account/${a.id}/history`)
      .set('Authorization', a.authorization)
      .expect(200)
      .expect(({ body }) => {
        const history = body as {
          entries: {
            id: string;
            occurredAt: string | null;
            occurrenceDay?: string;
            occurrenceZone?: string;
            createdAt: string;
            civilDay?: string;
            hasTime?: boolean;
          }[];
        };
        const dateOnly = history.entries.find(
          (entry) => entry.id === transactionId,
        );
        expect(dateOnly).toMatchObject({
          occurredAt: null,
          occurrenceDay: '2026-11-15',
          occurrenceZone: 'America/Sao_Paulo',
        });
        expect(dateOnly?.createdAt).toMatch(
          /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/,
        );
        expect(dateOnly).not.toHaveProperty('civilDay');
        expect(dateOnly).not.toHaveProperty('hasTime');
      });
    const inDay = { referenceAt: '2026-11-15T15:00:00Z' };
    await a
      .preview(inDay)
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'OCCURRENCE_TIME_REQUIRED' }),
      );
    await a.confirm('5', randomUUID(), inDay).expect(409);
    await a.preview({ referenceAt: '2026-11-16T02:59:59.999998Z' }).expect(409);
    await a.preview({ referenceAt: '2026-11-16T02:59:59.999999Z' }).expect(200);
    await a.preview({ referenceAt: '2026-11-15T02:59:59.999999Z' }).expect(200);
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          entries: [
            {
              remainingDifferenceMinor: '3500',
              resolutionStatus: 'partially_explained',
            },
          ],
        }),
      );

    for (let index = 0; index < 48; index += 1) {
      await a.move(String(5 + index), 1, '2026-11-15T15:00:00Z').expect(201);
    }
    const historyPath = `/mvp/account/${a.id}/history`;
    const firstHistory = await http()
      .get(historyPath)
      .set('Authorization', a.authorization)
      .expect(200);
    expect(firstHistory.body.entries).toHaveLength(50);
    expect(firstHistory.body.entries.at(-1)).toMatchObject({
      id: transactionId,
      occurredAt: null,
      occurrenceDay: '2026-11-15',
    });
    expect(
      firstHistory.body.entries
        .slice(1, 49)
        .every((entry: { occurredAt: unknown }) => entry.occurredAt !== null),
    ).toBe(true);
    const secondHistory = await http()
      .get(historyPath)
      .set('Authorization', a.authorization)
      .query({ cursor: firstHistory.body.nextCursor })
      .expect(200);
    expect(secondHistory.body.entries).toHaveLength(1);
    expect(secondHistory.body.entries[0].id).not.toBe(transactionId);
    expect(secondHistory.body.entries[0].occurrenceDay).toBeNull();
    expect(
      firstHistory.body.entries.some(
        (entry: { id: string }) =>
          entry.id === secondHistory.body.entries[0].id,
      ),
    ).toBe(false);
    expect((await ledger()).revision).toBe('53');
  }, 30_000);

  it('freezes civil days across 23-hour and 25-hour transitions and an offset change at midnight', async () => {
    const { rows } = await pool.query<{ hours: number; start: string }>(
      `SELECT extract(epoch FROM mvp_civil_day_start(day + 1, zone) - mvp_civil_day_start(day, zone))::int / 3600 AS hours,
         to_char(mvp_civil_day_start(day, zone) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS start
       FROM (VALUES ('2026-03-08'::date, 'America/New_York'), ('2026-11-01', 'America/New_York'),
         ('2026-11-01', 'America/Havana'), ('2018-11-04', 'America/Sao_Paulo')) AS days(day, zone)`,
    );
    // IANA tzdata 2026f keeps Havana at UTC-04 on 2026-11-01.
    expect(rows).toEqual([
      { hours: 23, start: '2026-03-08 05:00' },
      { hours: 25, start: '2026-11-01 04:00' },
      { hours: 24, start: '2026-11-01 04:00' },
      { hours: 23, start: '2018-11-04 03:00' },
    ]);
  });
  async function auditedFixture() {
    const { a, recover, input } = await recoveryFixture();
    const bakery = (await recover().expect(201)).body as {
      transactionId: string;
    };
    const other = (
      await recover({
        amountMinor: '2000',
        day: '2026-11-16',
        occurredAt: '2026-11-16T15:00:00Z',
        expectedRevision: '5',
      }).expect(201)
    ).body as { transactionId: string };
    const change = {
      accountId: a.id,
      targetId: bakery.transactionId,
      action: 'correct',
      amountMinor: '2400',
      reason: 'Valor conferido no recibo',
    };
    const preview = (body: object) =>
      http()
        .post('/mvp/audit-previews')
        .set('Authorization', a.authorization)
        .send(body);
    const review = async (body: object) => {
      const result = await preview(body).expect(200);
      const terms = result.body as { revision: string; previewToken: string };
      return {
        ...body,
        expectedRevision: terms.revision,
        previewToken: terms.previewToken,
        confirmed: true,
      };
    };
    const confirm = (body: object, key = randomUUID()) =>
      reservedPost('/mvp/audited-changes', a.authorization, key, body);
    const authorize = (body: object, key: string) =>
      authorizeAudit(a, body, key);
    const commit = async (body: object, key = randomUUID(), status = 201) =>
      confirm(body, key)
        .set('Contextual-Proof', await authorize(body, key))
        .expect(status);
    const versions = (auth = a.authorization) =>
      http()
        .get(`/mvp/account/${a.id}/history/${bakery.transactionId}/versions`)
        .set('Authorization', auth);
    return {
      a,
      bakery,
      other,
      change,
      preview,
      review,
      confirm,
      authorize,
      commit,
      versions,
      checkId: input.checkId,
    };
  }

  it('I4 S03/S09 serializes corrections and checks, preserves originals and replays the winner', async () => {
    const {
      a,
      change,
      preview,
      review,
      confirm,
      authorize,
      versions,
      checkId,
    } = await auditedFixture();
    await preview(change)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          balanceMinor: '78200',
          projectedBalanceMinor: '78300',
          revision: '6',
          checks: [
            {
              id: checkId,
              originalDifferenceMinor: '4500',
              beforeMinor: '0',
              afterMinor: '100',
            },
          ],
        }),
      );
    const winner = await review(change);
    const loser = await review({ ...change, amountMinor: '2300' });
    await http()
      .post('/mvp/audited-changes/reserve')
      .set('Authorization', a.authorization)
      .set('Idempotency-Key', randomUUID())
      .send({ ...winner, previewToken: '0'.repeat(64) })
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'AUDIT_PREVIEW_REQUIRED' }),
      );
    await confirm({ ...winner, confirmed: false })
      .expect(400)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          message: 'Confirm the reviewed change explicitly',
        }),
      );

    const gate = await pool.connect();
    const key = randomUUID();
    const loserKey = randomUUID();
    const winnerProof = await authorize(winner, key);
    const loserProof = await authorize(loser, loserKey);
    await pool.query(`CREATE FUNCTION i4_wait_version() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN IF NEW.amount_minor = 2400 THEN PERFORM pg_advisory_xact_lock(94124); END IF; RETURN NEW; END $$;
      CREATE TRIGGER i4_wait_version AFTER INSERT ON mvp_movement_versions
      FOR EACH ROW EXECUTE FUNCTION i4_wait_version();`);
    let result: object;
    try {
      await gate.query('SELECT pg_advisory_lock(94124)');
      const first = confirm(winner, key)
        .set('Contextual-Proof', winnerProof)
        .expect(201)
        .then(({ body }) => body as object);
      let waiting = false;
      for (let attempt = 0; attempt < 100 && !waiting; attempt++) {
        const { rowCount } = await pool.query(
          "SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND objid = 94124 AND NOT granted",
        );
        waiting = Boolean(rowCount);
        if (!waiting) await new Promise((resolve) => setTimeout(resolve, 15));
      }
      const pendingRead = a
        .list()
        .expect(200)
        .then(({ body }) => body as CheckPage);
      const second = confirm(loser, loserKey)
        .set('Contextual-Proof', loserProof)
        .expect(409)
        .expect(({ body }) =>
          expect(body).toMatchObject({ code: 'STALE_REVISION' }),
        )
        .then(() => undefined);
      const anotherCheck = a
        .confirm('6')
        .expect(409)
        .then(() => undefined);
      await gate.query('SELECT pg_advisory_unlock(94124)');
      const [winnerResult, , , observedRead] = await Promise.all([
        first,
        second,
        anotherCheck,
        pendingRead,
      ]);
      result = winnerResult;
      expect([
        ['6', '78200', '0'],
        ['7', '78300', '100'],
      ]).toContainEqual([
        observedRead.summary.revision,
        observedRead.summary.balanceMinor,
        observedRead.entries[0]?.remainingDifferenceMinor,
      ]);
      expect(waiting).toBe(true);
    } finally {
      await gate.query('SELECT pg_advisory_unlock_all()');
      gate.release();
      await pool.query(
        'DROP TRIGGER i4_wait_version ON mvp_movement_versions; DROP FUNCTION i4_wait_version()',
      );
    }
    const { confirmed, ...legacyReplay } = winner;
    expect(confirmed).toBe(true);
    await confirm(legacyReplay, key)
      .expect(201)
      .expect(({ body }) => expect(body).toEqual(result));
    await confirm(loser, key)
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'IDEMPOTENCY_CONFLICT' }),
      );
    await a
      .list({ view: 'pending' })
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { revision: '7', balanceMinor: '78300' },
          entries: [
            {
              id: checkId,
              originalCalculatedMinor: '84500',
              observedMinor: '80000',
              originalDifferenceMinor: '4500',
              remainingDifferenceMinor: '100',
              resolutionStatus: 'reopened',
            },
          ],
        }),
      );
    await versions()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject([
          { action: 'original', amountMinor: '2500', description: 'Padaria' },
          {
            action: 'correct',
            amountMinor: '2400',
            authorId: a.principalId,
            reason: change.reason,
          },
        ]),
      );
    const outsider = await open();
    await versions(outsider.authorization).expect(404);
    await http()
      .post('/mvp/audit-previews')
      .set('Authorization', outsider.authorization)
      .send(change)
      .expect(404);
    await http()
      .post('/mvp/audited-changes/reserve')
      .set('Authorization', outsider.authorization)
      .set('Idempotency-Key', key)
      .send(winner)
      .expect(409)
      .expect(({ body }) =>
        expect(body).toMatchObject({ code: 'AUDIT_PREVIEW_REQUIRED' }),
      );
  });

  it.each([
    ['invalidate', '80200', '2000'],
    ['correct', '78200', '2500'],
  ] as const)(
    'I4 S04 %s recalculates the historical cut and link attribution',
    async (action, balance, difference) => {
      const { a, other, bakery, checkId, review, commit } =
        await auditedFixture();
      const targetId =
        action === 'invalidate' ? other.transactionId : bakery.transactionId;
      const terms = await review({
        accountId: a.id,
        targetId,
        action,
        reason: 'Conferência do comprovante',
        ...(action === 'correct'
          ? { occurredAt: '2026-11-18T12:10:00.123456Z' }
          : {}),
      });
      await commit(terms);
      await a
        .list()
        .expect(200)
        .expect(({ body }) =>
          expect(body).toMatchObject({
            summary: { balanceMinor: balance },
            entries: [
              {
                id: checkId,
                originalDifferenceMinor: '4500',
                remainingDifferenceMinor: difference,
              },
            ],
          }),
        );
      await http()
        .get(`/mvp/account/${a.id}/history`)
        .set('Authorization', a.authorization)
        .expect(200)
        .expect(({ body }) =>
          expect(body).toMatchObject({
            entries: expect.arrayContaining([
              expect.objectContaining({
                id: targetId,
                auditAction: action,
                ...(action === 'correct'
                  ? { occurredAt: '2026-11-18T12:10:00.123456Z' }
                  : {}),
              }),
            ]) as object,
          }),
        );
    },
  );

  it('I4 keeps the exact inclusive cut and retains each edited description and occurrence', async () => {
    const { a, change, review, commit, versions, checkId } =
      await auditedFixture();
    const exactCut = '2026-11-18T12:00:00.000000Z';
    const justAfterCut = '2026-11-18T12:00:00.000001Z';
    await commit(
      await review({ ...change, occurredAt: exactCut, description: '' }),
    );
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          entries: [{ id: checkId, remainingDifferenceMinor: '100' }],
        }),
      );
    await commit(
      await review({
        ...change,
        occurredAt: justAfterCut,
        description: 'Nota revisada',
      }),
    );
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { balanceMinor: '78300' },
          entries: [{ id: checkId, remainingDifferenceMinor: '2500' }],
        }),
      );
    await versions()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject([
          { action: 'original', description: 'Padaria', amountMinor: '2500' },
          {
            action: 'correct',
            description: null,
            occurredAt: exactCut,
            amountMinor: '2400',
          },
          {
            action: 'correct',
            description: 'Nota revisada',
            occurredAt: justAfterCut,
            amountMinor: '2400',
          },
        ]),
      );
  });

  it('I4 S03 supersedes only the selected observation and preserves its audit and exact cut', async () => {
    const { a, change, review, confirm, commit, checkId } =
      await auditedFixture();
    await commit(await review(change));
    const referenceAt = '2026-11-18T14:00:00.000001Z';
    const previous = (
      await a
        .confirm('7', randomUUID(), { observedMinor: '78300', referenceAt })
        .expect(201)
    ).body as { id: string };
    const terms = await review({
      accountId: a.id,
      targetId: previous.id,
      action: 'replace_check',
      reason: 'Erro de digitação',
      referenceAt,
      observedMinor: '78200',
    });
    const key = randomUUID();
    const created = (await commit(terms, key)).body as {
      id: string;
    };
    expect(created).toMatchObject({
      replacesCheckId: previous.id,
      authorId: a.principalId,
      reason: 'Erro de digitação',
      referenceAt,
      originalDifferenceMinor: '100',
    });
    await confirm(terms, key)
      .expect(201)
      .expect(({ body }) => expect(body).toEqual(created));
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          entries: [
            {
              id: created.id,
              replacesCheckId: previous.id,
              remainingDifferenceMinor: '100',
            },
            {
              id: previous.id,
              observedMinor: '78300',
              originalDifferenceMinor: '0',
              supersededBy: created.id,
            },
            { id: checkId, remainingDifferenceMinor: '100' },
          ],
        }),
      );
    await a
      .list({ view: 'pending' })
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          entries: [{ id: created.id }, { id: checkId }],
        }),
      );
    const second = await review({
      accountId: a.id,
      targetId: created.id,
      action: 'replace_check',
      reason: 'Nova conferência da digitação',
      referenceAt,
      observedMinor: '78300',
    });
    const successor = (await commit(second)).body as {
      id: string;
    };
    await a
      .list()
      .expect(200)
      .expect(({ body }) =>
        expect((body as CheckPage).entries).toEqual(
          expect.arrayContaining([
            expect.objectContaining({
              id: created.id,
              replacesCheckId: previous.id,
              replacesReason: 'Erro de digitação',
              supersededBy: successor.id,
              supersededReason: 'Nova conferência da digitação',
            }),
            expect.objectContaining({
              id: successor.id,
              replacesCheckId: created.id,
              replacesReason: 'Nova conferência da digitação',
              supersededBy: null,
            }),
          ]),
        ),
      );
    const current = (await a.list().expect(200)).body as CheckPage;
    const currentRevision = current.summary.revision!;
    await http()
      .get(`/mvp/account/${a.id}/checks/${created.id}`)
      .query({ revision: currentRevision })
      .set('Authorization', a.authorization)
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({
          summary: { revision: currentRevision },
          entry: {
            id: created.id,
            replacesCheckId: previous.id,
            replacesReason: 'Erro de digitação',
            supersededBy: expect.any(String),
            supersededReason: 'Nova conferência da digitação',
          },
        }),
      );
    await http()
      .get(`/mvp/account/${a.id}/checks/${created.id}`)
      .query({ revision: '1' })
      .set('Authorization', a.authorization)
      .expect(409)
      .expect(({ body }) =>
        expect((body as { code: string }).code).toBe('STALE_REVISION'),
      );
    await http()
      .get(`/mvp/account/${a.id}/checks/${created.id}`)
      .set('Authorization', (await open()).authorization)
      .expect(404);
    await a
      .list({ view: 'pending' })
      .expect(200)
      .expect(({ body }) =>
        expect(body).toMatchObject({ entries: [{ id: checkId }] }),
      );
  });

  it('I4 rolls back revision, audit and receipt together for movement and observation failures', async () => {
    const { a, change, review, confirm, authorize, versions, checkId } =
      await auditedFixture();
    const movement = await review(change);
    const observation = await review({
      accountId: a.id,
      targetId: checkId,
      action: 'replace_check',
      reason: 'Erro de digitação',
      referenceAt: '2026-11-18T12:00:00Z',
      observedMinor: '80100',
    });
    await pool.query(`CREATE FUNCTION i4_fail_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN IF NEW.response->>'action' IN ('correct', 'replace_check') THEN
        RAISE EXCEPTION 'injected receipt failure'; END IF; RETURN NEW; END $$;
      CREATE TRIGGER i4_fail_receipt BEFORE INSERT ON idempotency_keys
      FOR EACH ROW EXECUTE FUNCTION i4_fail_receipt();`);
    const keys = [randomUUID(), randomUUID()];
    const movementProof = await authorize(movement, keys[0]);
    const observationProof = await authorize(observation, keys[1]);
    const before = await counts(a.id);
    try {
      await confirm(movement, keys[0])
        .set('Contextual-Proof', movementProof)
        .expect(503);
      await confirm(observation, keys[1])
        .set('Contextual-Proof', observationProof)
        .expect(503);
      expect(await counts(a.id)).toEqual(before);
      await versions()
        .expect(200)
        .expect(({ body }) => expect(body).toHaveLength(1));
      const { rows } = await pool.query(
        'SELECT 1 FROM idempotency_keys WHERE idempotency_key = ANY($1::uuid[])',
        [keys],
      );
      expect(rows).toEqual([]);
      const links = await pool.query(
        'SELECT 1 FROM mvp_check_replacements WHERE account_id = $1',
        [a.id],
      );
      expect(links.rowCount).toBe(0);
    } finally {
      await pool.query(
        'DROP TRIGGER i4_fail_receipt ON idempotency_keys; DROP FUNCTION i4_fail_receipt()',
      );
    }
    await confirm(movement, keys[0])
      .set('Contextual-Proof', movementProof)
      .expect(201);
  });
});
