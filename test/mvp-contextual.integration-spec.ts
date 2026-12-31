import { INestApplication, ValidationPipe } from '@nestjs/common';
import { createHistoricalTestingModule } from './historical-epoch.fixture';
import { readFileSync } from 'node:fs';
import { NestExpressApplication } from '@nestjs/platform-express';
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
} from 'node:crypto';
import { Pool } from 'pg';
import request from 'supertest';
import { tap } from 'rxjs';
import type { Request, Response } from 'express';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import {
  DatabaseService,
  IdentityDatabaseService,
  ProofIssuerDatabaseService,
} from '../src/common/database/database.service';
import {
  recoveryEpochContext,
  type RecoveryEpoch,
} from '../src/common/database/recovery-epoch-context';
import { AppleTokenService } from '../src/modules/auth/apple-token.service';
import { AuthResponse } from '../src/modules/auth/auth.types';
import {
  linkRecoveryEvents,
  type RecoverySnapshotRow,
} from '../src/modules/recovery/recovery-event-links';
import { digestDocument } from '../src/modules/recovery/recovery-evidence';
import { inventoryReferenceKeyId } from '../src/modules/recovery/recovery-inventory';
import { capturePostgresRecoveryInventory } from '../src/modules/recovery/recovery-postgres-inventory';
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

const ownerUrl = process.env.TEST_CONTEXTUAL_DATABASE_URL;
const describeWithDatabase = ownerUrl ? describe : describe.skip;
const password = 'Synthetic fixture password';
const coverageStart = '2026-01-01T12:00:00Z';
const referenceAt = '2026-01-02T12:00:00Z';
const apple = {
  identityToken: 'synthetic-token',
  authorizationCode: 'synthetic-apple-subject',
  nonce: 'A'.repeat(43),
};

describeWithDatabase(
  'ER03-P04 through NestJS and separate PostgreSQL logins',
  () => {
    let app: INestApplication<App>;
    let owner: Pool;
    let recoveryFixture: ReturnType<typeof createRecoveryWriterFixture>;
    let activeEpoch: RecoveryEpoch | undefined;
    let origin: string;
    let fixtureNumber = 0;
    let authorizationResponseLossTested = false;
    const http = () => request(origin);

    beforeAll(async () => {
      const url = new URL(ownerUrl!);
      if (
        !url.pathname.endsWith('_test') ||
        !['localhost', '127.0.0.1'].includes(url.hostname)
      ) {
        throw new Error('Use a disposable _test database on local PostgreSQL');
      }

      const roleUrl = (name: string) => {
        const credential = new URL(url);
        credential.username = name;
        credential.password = '';
        return credential.href;
      };
      process.env.DATABASE_URL = roleUrl('finance_login');
      process.env.IDENTITY_DATABASE_URL = roleUrl('identity_login');
      process.env.PROOF_ISSUER_DATABASE_URL = roleUrl('proof_issuer_login');
      process.env.JWT_ACCESS_SECRET = 'synthetic-contextual-integration-secret';
      process.env.JWT_ISSUER = 'lenver-contextual-test';
      process.env.JWT_AUDIENCE = 'lenver-contextual-test';
      process.env.APPLE_REFRESH_TOKEN_ENCRYPTION_KEY = Buffer.alloc(
        32,
        42,
      ).toString('base64url');

      owner = new Pool({ connectionString: ownerUrl });
      const schema = await owner.query<{ version: string }>(
        'SELECT version FROM public.lenver_schema_version WHERE singleton',
      );
      if (schema.rows[0]?.version === '20261202_er03_p05') {
        await owner.query(
          readFileSync('migrations/20261203_v44b_durable_intents.sql', 'utf8'),
        );
      }
      if (
        schema.rows[0]?.version === '20261202_er03_p05' ||
        schema.rows[0]?.version === '20261203_v44b_durable_intents'
      ) {
        await owner.query(
          readFileSync(
            'migrations/20261205_v5_legacy_writer_fence.sql',
            'utf8',
          ),
        );
        await owner.query(
          readFileSync(
            'migrations/20261205_v6a_coordinated_deletion.sql',
            'utf8',
          ),
        );
      } else if (
        schema.rows[0]?.version !== '20261205_v6a_coordinated_deletion'
      ) {
        throw new Error(
          'The disposable integration database must be at ER03-P05, V4.4B or V6-A',
        );
      }
      await owner.query(
        readFileSync('migrations/20261206_v6b_recovery_provenance.sql', 'utf8'),
      );
      await owner.query(
        readFileSync(
          'migrations/20261206_v6b_identity_suppression_read.sql',
          'utf8',
        ),
      );
      await owner.query(
        readFileSync(
          'migrations/20261206_v6b_replay_account_creation.sql',
          'utf8',
        ),
      );
      await owner.query(
        readFileSync(
          'migrations/20261206_v6b_identity_method_witness.sql',
          'utf8',
        ),
      );
      for (const migration of [
        '20261206_v6b_deletion_proof_witness.sql',
        '20261206_v6b_deletion_acceptance_witness.sql',
        '20261207_v6b_deletion_worker_recovery.sql',
      ]) {
        await owner.query(readFileSync(`migrations/${migration}`, 'utf8'));
      }
      const barrier = await owner.query<{ installed: boolean }>(
        `SELECT to_regclass('public.financial_writer_evidence_key') IS NOT NULL AS installed`,
      );
      if (!barrier.rows[0].installed) {
        await owner.query(
          readFileSync(
            'migrations/20261207_v6b_financial_writer_barrier.sql',
            'utf8',
          ),
        );
      }
      await owner.query(
        readFileSync(
          'migrations/20261207_v6b_contextual_writer_barrier.sql',
          'utf8',
        ),
      );
      await owner.query(
        readFileSync(
          'migrations/20261207_v6b_local_writer_hardening.sql',
          'utf8',
        ),
      );
      await owner.query(
        readFileSync(
          'migrations/20261207_v6b_finance_sql_boundary.sql',
          'utf8',
        ),
      );
      await owner.query(
        readFileSync(
          'migrations/20261207_v6b_identity_sql_boundary.sql',
          'utf8',
        ),
      );
      await owner.query(
        readFileSync('migrations/20261217_v6b_recovery_epoch.sql', 'utf8'),
      );
      await owner.query(
        readFileSync('migrations/20261217_v6b_recovery_reopen.sql', 'utf8'),
      );
      await owner.query(
        readFileSync('migrations/20261225_mvp_ofx_imports.sql', 'utf8'),
      );
      await owner.query(
        readFileSync('migrations/20261231_apple_account_deletion_revocation.sql', 'utf8'),
      );
      let financialWriterKey = (
        await owner.query<{ key_bytes: Buffer }>(
          'SELECT key_bytes FROM public.financial_writer_evidence_key WHERE singleton',
        )
      ).rows[0]?.key_bytes;
      if (!financialWriterKey) {
        financialWriterKey = randomBytes(32);
        await owner.query(
          'INSERT INTO public.financial_writer_evidence_key(key_bytes) VALUES ($1)',
          [financialWriterKey],
        );
      }
      recoveryFixture = createRecoveryWriterFixture(
        undefined,
        financialWriterKey,
      );
      const provenance = await readPostgresRecoveryProvenance(owner);
      const seal = await recoveryFixture.append({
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
      await owner.query(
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
        kind: 'synthetic-contextual-epoch-release',
        ...epochBase,
        replayDigest,
        evidenceDigest: seal.digest,
      });
      await owner.query(
        'SELECT public.release_recovery_marker($1,$2,$3,$4,$5)',
        [
          epochBase.epoch,
          provenance.sourceGeneration,
          provenance.schemaMarker,
          replayDigest,
          releaseDigest,
        ],
      );
      activeEpoch = {
        ...epochBase,
        replayDigest,
        evidenceDigest: seal.digest,
        recoveryBindingDigest: digestDocument({
          kind: 'synthetic-contextual-epoch-binding',
          ...epochBase,
          replayDigest,
          evidenceDigest: seal.digest,
          releaseDigest,
        }),
        sealSequence: seal.sequence,
        fenceActive: () => true,
      };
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
          new RecoveryEpochService(epochAuthority, recoveryFixture.evidence),
        )
        .overrideProvider(RecoveryWriterEvidenceService)
        .useValue(recoveryFixture.evidence)
        .overrideProvider(AppleTokenService)
        .useValue({
          exchangeAuthorizationCode: (_token: string, subject: string) => ({
            subject,
            refreshToken: 'synthetic-provider-refresh',
            isPrivateEmail: false,
          }),
        })
        .compile();
      const testApp = module.createNestApplication<NestExpressApplication>({
        logger: false,
      });
      testApp.set('trust proxy', 1);
      app = testApp;
      app.useGlobalPipes(
        new ValidationPipe({
          transform: true,
          whitelist: true,
          forbidNonWhitelisted: true,
          validationError: { target: false, value: false },
        }),
      );
      app.useGlobalInterceptors({
        intercept(context, next) {
          const exchange = context.switchToHttp();
          return next.handle().pipe(
            tap(() => {
              if (
                exchange.getRequest<Request>().get('X-V44-Response-Loss') ===
                '1'
              ) {
                exchange.getResponse<Response>().destroy();
              }
            }),
          );
        },
      });
      await app.listen(0, '127.0.0.1');
      origin = await app.getUrl();

      const authorities = await Promise.all([
        module.get(DatabaseService).authority('lenver_finance'),
        module.get(IdentityDatabaseService).authority('lenver_identity'),
        module.get(ProofIssuerDatabaseService).authority('lenver_proof_issuer'),
      ]);
      expect(new Set(authorities).size).toBe(1);
    });

    afterAll(async () => {
      await app?.close();
      await recoveryFixture?.close();
      await owner?.end();
    });

    async function signup(method: 'password' | 'apple' = 'password') {
      const source = `192.0.2.${++fixtureNumber}`;
      const email = `synthetic-${randomUUID()}@example.test`;
      const auth =
        method === 'password'
          ? await http()
              .post('/auth/register')
              .set('X-Forwarded-For', source)
              .send({ email, password })
              .expect(201)
          : await http().post('/auth/apple').send(apple).expect(200);
      if (method === 'password') {
        await owner.query(
          'UPDATE public.users SET email_verified_at = clock_timestamp() WHERE email = $1',
          [email],
        );
      }
      const tokens = auth.body as AuthResponse;
      const post = (path: string, key = randomUUID()) =>
        http()
          .post(path)
          .set('Authorization', `Bearer ${tokens.accessToken}`)
          .set('X-Forwarded-For', source)
          .set('Idempotency-Key', key);
      const { sub: principalId } = JSON.parse(
        Buffer.from(tokens.accessToken.split('.')[1], 'base64url').toString(),
      ) as { sub: string };
      return { post, tokens, principalId, method, email, source };
    }

    const openingTerms = {
      baseMinor: '10000',
      coverageStart,
      referenceZone: 'America/Sao_Paulo',
    };

    async function register(method: 'password' | 'apple' = 'password') {
      const holder = await signup(method);
      const key = randomUUID();
      await holder
        .post('/mvp/account/reserve', key)
        .send(openingTerms)
        .expect(200);
      const opening = await holder
        .post('/mvp/account', key)
        .send(openingTerms)
        .expect(201);
      const { account, principalId } = opening.body as {
        account: { id: string };
        principalId: string;
      };
      return { ...holder, accountId: account.id, principalId };
    }

    async function prepared(
      fixture: Awaited<ReturnType<typeof register>>,
      action: string,
      targetId = fixture.accountId,
      change = {},
    ) {
      const { post, accountId } = fixture;
      const input = {
        accountId,
        targetId,
        action,
        reason: 'Synthetic review',
        ...change,
      };
      const preview = await post('/mvp/audit-previews').send(input).expect(200);
      const { revision, previewToken } = preview.body as {
        revision: string;
        previewToken: string;
      };
      const terms = {
        ...input,
        expectedRevision: revision,
        previewToken,
        confirmed: true,
      };
      const key = randomUUID();
      await post('/mvp/audited-changes/reserve', key).send(terms).expect(200);
      const proofSource = `192.0.2.${++fixtureNumber}`;
      const proof = (credential: object) =>
        post('/mvp/audit-authorizations', key)
          .set('X-Forwarded-For', proofSource)
          .send({
            ...terms,
            ...credential,
          });
      const credential = fixture.method === 'apple' ? { apple } : { password };
      return {
        key,
        terms,
        holderId: fixture.principalId,
        proof,
        credential,
        recover: () => post('/mvp/audit-receipts', key).send(terms),
        confirm: (proofId?: string, changes = {}) => {
          const response = post('/mvp/audited-changes', key).send({
            ...terms,
            ...changes,
          });
          return proofId ? response.set('Contextual-Proof', proofId) : response;
        },
      };
    }

    async function commit(change: Awaited<ReturnType<typeof prepared>>) {
      await change
        .confirm()
        .expect(409)
        .expect(({ body }) => {
          expect(body).toMatchObject({
            code: 'CONTEXTUAL_REAUTHENTICATION_REQUIRED',
          });
        });
      let proofIdAfterLoss: string | undefined;
      if (!authorizationResponseLossTested) {
        await expect(
          change.proof(change.credential).set('X-V44-Response-Loss', '1'),
        ).rejects.toHaveProperty('code', 'ECONNRESET');
        const saved = await owner.query<{ id: string }>(
          `SELECT id FROM public.mvp_contextual_authorizations
           WHERE holder = $1 AND intent = $2`,
          [change.holderId, change.key],
        );
        expect(saved.rows).toHaveLength(1);
        proofIdAfterLoss = saved.rows[0].id;
        authorizationResponseLossTested = true;
      }
      const result = await change.proof(change.credential).expect(200);
      const { proofId } = result.body as { proofId: string };
      expect(proofId).toBe(proofIdAfterLoss ?? proofId);
      const repeated = await change.proof(change.credential).expect(200);
      expect(repeated.body).toEqual({ proofId });
      const activeProofs = await owner.query(
        'SELECT count(*)::int FROM public.mvp_contextual_authorizations WHERE id = $1',
        [proofId],
      );
      expect(activeProofs.rows[0].count).toBe(1);
      const committed = await change.confirm(proofId).expect(201);
      expect(committed.body).toMatchObject({ action: change.terms.action });
      await change.recover().expect(200, { receipt: committed.body });
      await change
        .proof(change.credential)
        .expect(409)
        .expect(({ body }) =>
          expect(body).toMatchObject({ code: 'AUDIT_AUTHORIZATION_CONSUMED' }),
        );
      const footprint = await owner.query(
        'SELECT (SELECT count(*)::int FROM public.mvp_protected_receipt_anchors WHERE intent=$1) AS anchors, (SELECT count(*)::int FROM public.mvp_contextual_authorizations WHERE id=$2) AS pending',
        [change.key, proofId],
      );
      expect(footprint.rows).toEqual([{ anchors: 1, pending: 0 }]);
      return committed.body as { id: string; revision: string };
    }

    it('covers S07 lookup and commit boundaries for the 14 normative targets', async () => {
      const a = await signup();
      const b = await signup();
      await owner.query(`
        CREATE TABLE public.v44_fail_receipt (key uuid PRIMARY KEY);
        CREATE FUNCTION public.v44_receipt_failure() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
          IF EXISTS (SELECT 1 FROM public.v44_fail_receipt WHERE key = NEW.idempotency_key) THEN
            RAISE EXCEPTION 'Controlled S07 failure before commit';
          END IF;
          RETURN NEW;
        END $$;
        CREATE TRIGGER v44_receipt_failure BEFORE INSERT ON public.idempotency_keys
        FOR EACH ROW EXECUTE FUNCTION public.v44_receipt_failure();
      `);
      const tables = [
        'accounts',
        'mvp_accounts',
        'transactions',
        'mvp_balance_checks',
        'mvp_expense_recoveries',
        'mvp_check_replacements',
        'mvp_movement_versions',
        'mvp_base_versions',
        'mvp_attribution_versions',
        'idempotency_keys',
      ];
      type FinancialSnapshot = {
        idempotency_keys: unknown[] | null;
        mvp_accounts: { revision: number }[] | null;
        anchors: unknown[] | null;
        proofs: unknown[] | null;
      };
      const snapshot = async (holder = a.principalId) =>
        (
          await owner.query<FinancialSnapshot>(
            'SELECT ' +
              tables
                .map(
                  (table) =>
                    `(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM public.${table} t WHERE user_id = $1) AS ${table}`,
                )
                .join(', ') +
              `, (SELECT jsonb_agg(to_jsonb(t) ORDER BY intent) FROM public.mvp_protected_receipt_anchors t WHERE holder = $1) AS anchors,
          (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM public.mvp_contextual_authorizations t WHERE holder = $1) AS proofs`,
            [holder],
          )
        ).rows[0];
      let recoveryPostCommitFailureTested = false;
      let auditPostCommitFailureTested = false;
      async function exercise(
        route: string,
        terms: object,
        changed: object,
        key = randomUUID(),
        proofId?: string,
      ) {
        const failRecoveryAfterCommit =
          route === '/mvp/recoveries' && !recoveryPostCommitFailureTested;
        const failAuditAfterCommit =
          route === '/mvp/audited-changes' &&
          Boolean(proofId) &&
          !auditPostCommitFailureTested;
        const lookup = () => a.post(route + '/receipt', key).send(terms);
        const send = (dropResponse = false) => {
          const submission = a.post(route, key).send(terms);
          if (dropResponse) submission.set('X-V44-Response-Loss', '1');
          return proofId
            ? submission.set('Contextual-Proof', proofId)
            : submission;
        };
        const reserve = () => a.post(route + '/reserve', key).send(terms);
        if (route === '/mvp/recoveries' || route === '/mvp/audited-changes') {
          const [first, second] = await Promise.all([reserve(), reserve()]);
          expect(first.status).toBe(200);
          expect(second.status).toBe(200);
          expect(second.body).toEqual(first.body);
        } else {
          await reserve().expect(200);
        }
        const before = await snapshot();
        await lookup().expect(200, { receipt: null });
        expect(await snapshot()).toEqual(before);
        await owner.query('INSERT INTO public.v44_fail_receipt VALUES ($1)', [
          key,
        ]);
        await send().expect(503);
        await lookup().expect(200, { receipt: null });
        expect(await snapshot()).toEqual(before);
        await owner.query(
          'DELETE FROM public.v44_fail_receipt WHERE key = $1',
          [key],
        );

        if (failRecoveryAfterCommit || failAuditAfterCommit) {
          const operation = failRecoveryAfterCommit
            ? 'mvp.recovery.confirm'
            : 'mvp.audit.confirm';
          recoveryFixture.failNextConfirmationFor(`${operation}:${key}`);
          await send().expect(503);
          const committed = await snapshot();
          const receipt = await lookup().expect(200);
          if (failAuditAfterCommit) {
            expect(committed.anchors).toHaveLength(
              (before.anchors?.length ?? 0) + 1,
            );
            expect(before.proofs).toHaveLength(1);
            expect(committed.proofs ?? []).toHaveLength(0);
          }
          await send().expect(201, receipt.body.receipt);
          expect(await snapshot()).toEqual(committed);
          if (failRecoveryAfterCommit) recoveryPostCommitFailureTested = true;
          if (failAuditAfterCommit) auditPostCommitFailureTested = true;
        }

        const [, observed] = await Promise.all([
          expect(send(true)).rejects.toHaveProperty('code', 'ECONNRESET'),
          send().expect(201),
        ]);
        const committed = await snapshot();
        const response = observed.body as {
          id: string;
          transactionId: string;
          account: { id: string };
          revision?: string;
        };
        expect(committed.idempotency_keys).toHaveLength(
          (before.idempotency_keys?.length ?? 0) + 1,
        );
        expect(committed.mvp_accounts).toHaveLength(1);
        expect(committed.mvp_accounts?.[0].revision).toBe(
          (before.mvp_accounts?.[0].revision ?? 0) + 1,
        );
        await lookup().expect(200, { receipt: response });
        if (route === '/mvp/recoveries' || route === '/mvp/audited-changes') {
          const operation =
            route === '/mvp/recoveries'
              ? 'mvp.recovery.confirm'
              : 'mvp.audit.confirm';
          const matching = (await recoveryFixture.readRecords()).filter(
            (record) => record.operationRef === `${operation}:${key}`,
          );
          expect(
            matching.filter((record) => record.eventType === 'INTENT_RESERVED'),
          ).toHaveLength(1);
          expect(
            matching.filter(
              (record) => record.eventType === 'EFFECT_COMMITTED',
            ),
          ).toHaveLength(1);
          const effect = matching.find(
            (record) => record.eventType === 'EFFECT_COMMITTED',
          )!;
          expect(effect.revision).toBe(response.revision);
          expect(effect.previousRevision).toBe(
            (BigInt(response.revision!) - 1n).toString(),
          );
        }
        const foreign = await b.post(route + '/receipt', key).send(terms);
        expect(foreign.status).toBe(200);
        expect(foreign.body).toEqual({ receipt: null });
        const conflict = await a
          .post(route + '/receipt', key)
          .send({ ...terms, ...changed });
        if (proofId) {
          expect(conflict.status).toBe(200);
          expect(conflict.body).toEqual({ receipt: null });
        } else {
          expect(conflict.status).toBe(409);
          expect(conflict.body).toMatchObject({ code: 'IDEMPOTENCY_CONFLICT' });
        }
        expect(await snapshot()).toEqual(committed);
        return response;
      }

      try {
        const adoptionKey = randomUUID();
        const legacy = randomUUID();
        await owner.query(
          "INSERT INTO public.accounts (id, user_id, name, currency) VALUES ($1,$2,'Synthetic legacy','BRL')",
          [legacy, b.principalId],
        );
        const adoption = { ...openingTerms, accountId: legacy };
        const before = await snapshot(b.principalId);
        await b
          .post('/mvp/account/reserve', adoptionKey)
          .send(adoption)
          .expect(200);
        await b
          .post('/mvp/account/receipt', adoptionKey)
          .send(adoption)
          .expect(200, { receipt: null });
        await b
          .post('/mvp/account', adoptionKey)
          .send(adoption)
          .expect(409)
          .expect(({ body }) =>
            expect(body).toMatchObject({ code: 'LEGACY_ADOPTION_BLOCKED' }),
          );
        await b
          .post('/mvp/account/receipt', adoptionKey)
          .send(adoption)
          .expect(200, { receipt: null });
        expect(await snapshot(b.principalId)).toEqual(before);

        const {
          account: { id: accountId },
        } = await exercise(
          '/mvp/account',
          { ...openingTerms, coverageStart: '2025-12-31T20:00:00Z' },
          {
            baseMinor: '10100',
          },
        );
        const post = a.post;
        const fixture = { ...a, accountId };
        const movement = {
          accountId,
          occurredAt: coverageStart,
          expectedRevision: '1',
          type: 'expense',
          currency: 'BRL',
          amountMinor: '550',
          clientMutationId: randomUUID(),
        };
        const movementKey = randomUUID();
        const { id: transactionId } = await exercise(
          '/mvp/transactions',
          movement,
          { amountMinor: '650' },
          movementKey,
        );
        const check = {
          accountId,
          expectedRevision: '2',
          referenceAt,
          observedMinor: '9000',
        };
        const { id: checkId } = await exercise('/mvp/checks', check, {
          observedMinor: '9010',
        });
        const staleKey = randomUUID();
        await post('/mvp/checks/reserve', staleKey).send(check).expect(200);
        const stale = await post('/mvp/checks', staleKey)
          .send(check)
          .expect(409);
        expect(stale.body).toMatchObject({ code: 'STALE_REVISION' });

        async function recover(input: object) {
          const preview = await post('/mvp/recovery-previews')
            .send(input)
            .expect(200);
          const { revision: expectedRevision, previewToken } = preview.body as {
            revision: string;
            previewToken: string;
          };
          expect(previewToken).toEqual(expect.any(String));
          return exercise(
            '/mvp/recoveries',
            {
              ...input,
              expectedRevision,
              previewToken,
              confirmed: true,
            },
            { evidence: 'Changed evidence' },
          );
        }
        await recover({
          accountId,
          checkId,
          action: 'link',
          transactionId,
          amountMinor: '550',
          day: '2026-01-01',
          occurredAt: coverageStart,
          evidence: 'Evidence for known expense',
        });
        const recovery = await recover({
          accountId,
          checkId,
          action: 'create',
          amountMinor: '450',
          day: '2026-01-01',
          evidence: 'Independent expense evidence',
        });

        async function audit(
          action: string,
          targetId: string,
          values = {},
          contextual = true,
        ) {
          const change = await prepared(fixture, action, targetId, values);
          const proof = contextual
            ? await change.proof(change.credential).expect(200)
            : null;
          const proofId = proof
            ? (proof.body as { proofId: string }).proofId
            : undefined;
          if (proofId) {
            const expiry = await owner.query<{ issued_at: string }>(
              'SELECT issued_at::text FROM public.mvp_contextual_authorizations WHERE id = $1',
              [proofId],
            );
            await owner.query(
              "UPDATE public.mvp_contextual_authorizations SET issued_at = clock_timestamp() - interval '6 minutes' WHERE id = $1",
              [proofId],
            );
            await change
              .confirm(proofId)
              .expect(409)
              .expect(({ body }) =>
                expect(body).toMatchObject({
                  code: 'CONTEXTUAL_REAUTHENTICATION_REQUIRED',
                }),
              );
            await change.recover().expect(200, { receipt: null });
            await owner.query(
              'UPDATE public.mvp_contextual_authorizations SET issued_at = $2 WHERE id = $1',
              [proofId, expiry.rows[0].issued_at],
            );
          }
          await exercise(
            '/mvp/audited-changes',
            change.terms,
            { reason: 'Changed reason' },
            change.key,
            proofId,
          );
        }

        await audit('withdraw_attribution', recovery.id, {}, false);
        await audit(
          'restore_attribution',
          recovery.id,
          { evidence: 'Revalidated independent evidence' },
          false,
        );
        await audit(
          'refine_occurrence',
          recovery.transactionId,
          { occurredAt: '2026-01-01T16:00:00Z' },
          false,
        );
        await audit('correct', transactionId, { amountMinor: '600' });
        await audit('invalidate', transactionId);
        await audit('replace_check', checkId, {
          observedMinor: '9020',
          referenceAt,
        });
        await audit('suspend_base', accountId);
        await audit('correct_base', accountId, { baseMinor: '10100' });

        await http()
          .post('/auth/logout')
          .send({ refreshToken: a.tokens.refreshToken })
          .expect(204);
        await a
          .post('/mvp/transactions/receipt', movementKey)
          .send(movement)
          .expect(401);
        const reauthenticated = await http()
          .post('/auth/login')
          .set('X-Forwarded-For', a.source)
          .send({ email: a.email, password })
          .expect(200);
        const { accessToken } = reauthenticated.body as AuthResponse;
        const recovered = await http()
          .post('/mvp/transactions/receipt')
          .set('Authorization', `Bearer ${accessToken}`)
          .set('Idempotency-Key', movementKey)
          .send(movement)
          .expect(200);
        expect(recovered.body).toMatchObject({
          receipt: { id: transactionId, amountMinor: '550', revision: '2' },
        });
      } finally {
        await owner.query(`
          DROP TRIGGER v44_receipt_failure ON public.idempotency_keys;
          DROP FUNCTION public.v44_receipt_failure();
          DROP TABLE public.v44_fail_receipt;
        `);
      }
    }, 60_000);

    it('preserves ordinary writes and confirms correction, invalidation and replacement', async () => {
      const f = await register();
      const movementKey = randomUUID();
      const movementTerms = {
        accountId: f.accountId,
        type: 'expense',
        currency: 'BRL',
        amountMinor: 50,
        occurredAt: coverageStart,
        expectedRevision: '1',
        clientMutationId: randomUUID(),
      };
      await f
        .post('/mvp/transactions/reserve', movementKey)
        .send(movementTerms)
        .expect(200);
      const moved = await f
        .post('/mvp/transactions', movementKey)
        .send(movementTerms)
        .expect(201);
      const transaction = moved.body as { id: string };
      const checkKey = randomUUID();
      const checkTerms = {
        accountId: f.accountId,
        observedMinor: '9000',
        referenceAt,
        expectedRevision: '2',
      };
      await f
        .post('/mvp/checks/reserve', checkKey)
        .send(checkTerms)
        .expect(200);
      const checked = await f
        .post('/mvp/checks', checkKey)
        .send(checkTerms)
        .expect(201);
      const { id } = checked.body as { id: string };
      expect(
        (
          await commit(
            await prepared(f, 'correct', transaction.id, { amountMinor: '60' }),
          )
        ).revision,
      ).toBe('4');
      expect(
        (await commit(await prepared(f, 'invalidate', transaction.id)))
          .revision,
      ).toBe('5');
      expect(
        (
          await commit(
            await prepared(f, 'replace_check', id, {
              observedMinor: '9050',
              referenceAt,
            }),
          )
        ).revision,
      ).toBe('6');
    });

    function statement(
      rows: Array<[string, string, string, string]>,
      bank = 'OFX-SYNTHETIC-BANK',
    ) {
      return `<?xml version="1.0" encoding="UTF-8"?>
        <OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS>
        <CURDEF>BRL</CURDEF><BANKACCTFROM><BANKID>${bank}</BANKID>
        <ACCTID>OFX-SYNTHETIC-ACCOUNT</ACCTID><ACCTTYPE>CHECKING</ACCTTYPE></BANKACCTFROM>
        <BANKTRANLIST>${rows
          .map(
            ([fitid, type, amount, when]) =>
              `<STMTTRN><TRNTYPE>${type}</TRNTYPE><DTPOSTED>${when}</DTPOSTED>
          <TRNAMT>${amount}</TRNAMT><FITID>${fitid}</FITID><NAME>Synthetic sample</NAME></STMTTRN>`,
          )
          .join('')}</BANKTRANLIST>
        <LEDGERBAL><BALAMT>9999.99</BALAMT></LEDGERBAL>
        </STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>`;
    }

    async function ofxState(f: Awaited<ReturnType<typeof register>>) {
      const {
        rows: [state],
      } = await owner.query(
        `SELECT revision::text, base_minor::text,
          (SELECT count(*)::int FROM public.transactions WHERE user_id = $1) AS movements,
          (SELECT count(*)::int FROM public.mvp_ofx_identities WHERE user_id = $1) AS identities,
          (SELECT count(*)::int FROM public.mvp_ofx_sources WHERE user_id = $1) AS sources,
          (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id = $1) AS receipts,
          (SELECT count(*)::int FROM public.mvp_write_intents WHERE holder = $1) AS intents
         FROM public.mvp_accounts WHERE user_id = $1`,
        [f.principalId],
      );
      return state as Record<string, number | string>;
    }

    it('OFX reviews manual matches, preserves distinct FITIDs, coverage and check originals, and reconciles the batch', async () => {
      const f = await register();
      const other = await register();
      const manualKey = randomUUID();
      const manual = {
        accountId: f.accountId,
        type: 'expense',
        currency: 'BRL',
        amountMinor: '1850',
        description: 'Manual synthetic sample',
        occurredAt: '2026-01-02T11:00:00Z',
        expectedRevision: '1',
        clientMutationId: randomUUID(),
      };
      await f
        .post('/mvp/transactions/reserve', manualKey)
        .send(manual)
        .expect(200);
      const originalManual = await f
        .post('/mvp/transactions', manualKey)
        .send(manual)
        .expect(201);
      const checkTerms = {
        accountId: f.accountId,
        observedMinor: '8000',
        referenceAt,
      };
      await f.post('/mvp/check-previews').send(checkTerms).expect(200);
      const check = { ...checkTerms, expectedRevision: '2' };
      const checkKey = randomUUID();
      await f.post('/mvp/checks/reserve', checkKey).send(check).expect(200);
      await f.post('/mvp/checks', checkKey).send(check).expect(201);
      const checks = async () =>
        (
          await owner.query(
            'SELECT to_jsonb(c) AS row FROM public.mvp_balance_checks c WHERE user_id = $1',
            [f.principalId],
          )
        ).rows;
      const originalChecks = await checks();

      const rows: Array<[string, string, string, string]> = [
        ['OFX-SYNTHETIC-001', 'DEBIT', '-18.50', '20260102110000[0:GMT]'],
        [
          'OFX-SYNTHETIC-002',
          'DEBIT',
          '-9.00',
          '20260103121500.123456[-3:BRT]',
        ],
        [
          'OFX-SYNTHETIC-003',
          'DEBIT',
          '-9.00',
          '20260103121500.123456[-3:BRT]',
        ],
        ['OFX-SYNTHETIC-004', 'CREDIT', '350', '20260104'],
        ['OFX-SYNTHETIC-005', 'DEBIT', '-42.00', '20251228'],
        ['OFX-SYNTHETIC-006', 'CREDIT', '5', '20260101'],
        ['OFX-SYNTHETIC-007', 'CREDIT', '5', '20260102'],
        ['OFX-SYNTHETIC-008', 'CREDIT', '5', '20260105111500'],
        ['OFX-SYNTHETIC-009', 'CREDIT', '6', '20260106'],
        ['OFX-SYNTHETIC-010', 'XFER', '3', '20260106'],
      ];
      const input = { accountId: f.accountId, ofx: statement(rows) };
      const preview = await f
        .post('/mvp/ofx-imports/preview')
        .send(input)
        .expect(200);
      expect(preview.headers['cache-control']).toBe('no-store');
      expect(
        preview.body.items.map((item: { status: string }) => item.status),
      ).toEqual([
        'review_required',
        'eligible',
        'eligible',
        'eligible',
        'ineligible',
        'ineligible',
        'ineligible',
        'ineligible',
        'eligible',
        'ineligible',
      ]);
      expect(preview.body.items[0].candidates).toEqual([
        expect.objectContaining({
          id: originalManual.body.id,
          description: manual.description,
        }),
      ]);
      expect(
        preview.body.items
          .slice(4, 8)
          .map((item: { reason: string }) => item.reason),
      ).toEqual([
        'before_coverage',
        'insufficient_precision',
        'insufficient_precision',
        'insufficient_precision',
      ]);
      expect(preview.body.items[1].instant).toBe('2026-01-03T15:15:00.123456Z');
      await other.post('/mvp/ofx-imports/preview').send(input).expect(404);
      const body = {
        ...input,
        previewToken: preview.body.previewToken,
        decisions: [
          { row: 1, action: 'link', movementId: originalManual.body.id },
          { row: 2, action: 'import' },
          { row: 3, action: 'import' },
          { row: 4, action: 'import' },
          { row: 9, action: 'ignore' },
        ],
      };
      const before = await ofxState(f);
      await f
        .post('/mvp/ofx-imports/confirm')
        .send({ ...body, decisions: body.decisions.slice(1) })
        .expect(409);
      await f
        .post('/mvp/ofx-imports/confirm')
        .send({
          ...body,
          decisions: [
            { ...body.decisions[0], movementId: randomUUID() },
            ...body.decisions.slice(1),
          ],
        })
        .expect(409);
      expect(await ofxState(f)).toEqual(before);
      const key = randomUUID();
      await expect(
        f
          .post('/mvp/ofx-imports/confirm', key)
          .set('X-V44-Response-Loss', '1')
          .send(body)
          .then(({ status }) => status),
      ).rejects.toHaveProperty('code', 'ECONNRESET');
      const original = await f
        .post('/mvp/ofx-imports/receipt', key)
        .send({ accountId: f.accountId })
        .expect(200);
      const receipt = original.body.receipt;
      const terminal = await f
        .post('/mvp/intents/close', key)
        .send({ confirmed: true })
        .expect(200);
      expect(terminal.body.receipt).toEqual(receipt);
      const pending = await http()
        .get('/mvp/intents/pending')
        .set('Authorization', `Bearer ${f.tokens.accessToken}`)
        .expect(200);
      expect(pending.body.intents).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            operation: 'mvp.transactions.register',
            intentKey: manualKey,
          }),
        ]),
      );
      expect(pending.body.intents).not.toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            operation: expect.stringMatching(/^mvp\.ofx\./),
          }),
        ]),
      );
      expect(receipt).toMatchObject({
        id: key,
        previousRevision: '3',
        revision: '7',
      });
      expect(
        receipt.items.map((item: { status: string }) => item.status),
      ).toEqual([
        'linked',
        'imported',
        'imported',
        'imported',
        'ineligible',
        'ineligible',
        'ineligible',
        'ineligible',
        'ignored',
        'ineligible',
      ]);
      expect(receipt.items[1].movementId).not.toBe(receipt.items[2].movementId);
      expect(receipt.items[0].movementId).toBe(originalManual.body.id);
      expect(await checks()).toEqual(originalChecks);
      expect(await ofxState(f)).toMatchObject({
        revision: '7',
        base_minor: '10000',
        movements: 4,
        identities: 4,
        sources: 1,
      });
      await f
        .post('/mvp/ofx-imports/confirm', key)
        .send({ ...body, decisions: [...body.decisions].reverse() })
        .expect(200, receipt);
      await f
        .post('/mvp/ofx-imports/confirm', key)
        .send({ ...body, decisions: body.decisions.slice(1) })
        .expect(409);
      await other
        .post('/mvp/ofx-imports/receipt', key)
        .send({ accountId: f.accountId })
        .expect(200, { receipt: null });
      await f
        .post('/mvp/transactions/receipt', manualKey)
        .send(manual)
        .expect(200, { receipt: originalManual.body });
      await f
        .post('/mvp/transactions', manualKey)
        .send(manual)
        .expect(201, originalManual.body);
      const reimport = await f
        .post('/mvp/ofx-imports/preview')
        .send(input)
        .expect(200);
      expect(
        reimport.body.items
          .slice(0, 4)
          .map((item: { status: string }) => item.status),
      ).toEqual(Array(4).fill('already_registered'));
      const reimported = await f
        .post('/mvp/ofx-imports/confirm')
        .send({
          ...input,
          previewToken: reimport.body.previewToken,
          decisions: [{ row: 9, action: 'ignore' }],
        })
        .expect(200);
      expect(reimported.body.revision).toBe('7');

      const changed = rows.map(
        (row, index): [string, string, string, string] =>
          index === 1 ? [row[0], row[1], '-9.01', row[3]] : row,
      );
      await f
        .post('/mvp/ofx-imports/preview')
        .send({ ...input, ofx: statement(changed) })
        .expect(409);
      await f
        .post('/mvp/ofx-imports/preview')
        .send({ ...input, ofx: statement(rows, 'OTHER-SYNTHETIC-BANK') })
        .expect(409);
      await f
        .post('/mvp/ofx-imports/preview')
        .send({ ...input, ofx: statement([...rows, rows[1]]) })
        .expect(400);
      const otherPreview = await other
        .post('/mvp/ofx-imports/preview')
        .send({ ...input, accountId: other.accountId })
        .expect(200);
      expect(otherPreview.body.items[1].status).toBe('eligible');

      const batchEvents = (await recoveryFixture.readRecords()).filter(
        (record) => record.operationRef === `mvp.ofx.confirm:${key}`,
      );
      const provenance = await readPostgresRecoveryProvenance(owner);
      const seal = await recoveryFixture.append({
        ...provenance,
        occurredAt: new Date().toISOString(),
        eventId: randomUUID(),
        eventType: 'COVERAGE_SEAL',
        writerCoverageDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
      });
      const { privateKey, publicKey } = generateKeyPairSync('ed25519');
      const inventory = await capturePostgresRecoveryInventory({
        pool: owner,
        evidenceStore: { readVerifiedRecords: recoveryFixture.readRecords },
        referenceKey: recoveryFixture.referenceKey,
        privateKey,
        publicKey,
        side: 'reference',
        cut: {
          ...provenance,
          environmentId: seal.environmentId,
          restoreId: 'synthetic-ofx-restore',
          schemaChecksum: digestDocument([
            'synthetic',
            '20261225_mvp_ofx_imports',
          ]),
          evidenceSequence: seal.sequence,
          evidenceDigest: seal.digest,
          referenceKeyId: inventoryReferenceKeyId(recoveryFixture.referenceKey),
        },
      });
      const batchEventIds = new Set(batchEvents.map(({ eventId }) => eventId));
      expect(
        inventory.eventLinks
          .filter(({ eventId }) => batchEventIds.has(eventId))
          .map(({ state }) => state),
      ).toEqual(['PRESERVED', 'PRESERVED']);

      const snapshot: RecoverySnapshotRow[] = [];
      const connection = await owner.connect();
      try {
        await connection.query("BEGIN READ ONLY; SET LOCAL TIME ZONE 'UTC'");
        for (const [dataset, holder] of [
          ['mvp_ofx_sources', 'user_id'],
          ['mvp_ofx_identities', 'user_id'],
          ['transactions', 'user_id'],
          ['idempotency_keys', 'user_id'],
          ['mvp_write_intents', 'holder'],
        ]) {
          const { rows: entries } = await connection.query<{
            data: Record<string, unknown>;
          }>(
            `SELECT to_jsonb(r) || COALESCE((SELECT jsonb_object_agg(field, value::text)
              FROM jsonb_each(to_jsonb(r)) AS entry(field, value)
              WHERE jsonb_typeof(value) = 'number'), '{}'::jsonb) AS data
             FROM public.${dataset} r WHERE ${holder} = $1`,
            [f.principalId],
          );
          entries.forEach(({ data }) =>
            snapshot.push({
              dataset,
              data,
              holder: f.principalId,
              rowRef: String(snapshot.length),
            }),
          );
        }
      } finally {
        await connection.query('ROLLBACK');
        connection.release();
      }
      const reconcile = (entries: RecoverySnapshotRow[]) =>
        linkRecoveryEvents(
          batchEvents,
          entries,
          recoveryFixture.referenceKey,
          new Map(),
        ).map(({ state }) => state);
      expect(reconcile(snapshot)).toEqual(['PRESERVED', 'PRESERVED']);
      const missingChild = snapshot.filter(
        ({ dataset, data }) =>
          dataset !== 'idempotency_keys' ||
          (data.response as { id?: string }).id !== receipt.items[1].movementId,
      );
      expect(reconcile(missingChild)).toEqual(['DIVERGENT', 'DIVERGENT']);
      expect(JSON.stringify(snapshot)).not.toMatch(
        /OFX-SYNTHETIC-(BANK|ACCOUNT|002)/,
      );
      expect(JSON.stringify(batchEvents)).not.toContain('Synthetic sample');
    });

    it('OFX rolls back a failed multi-row commit and serializes same-key and competing confirmations', async () => {
      const f = await register();
      const ofx = statement([
        ['OFX-SYNTHETIC-A', 'CREDIT', '10', '20260103'],
        ['OFX-SYNTHETIC-B', 'DEBIT', '-2', '20260104'],
      ]);
      const input = { accountId: f.accountId, ofx };
      const { body: preview } = await f
        .post('/mvp/ofx-imports/preview')
        .send(input)
        .expect(200);
      const body = {
        ...input,
        previewToken: preview.previewToken,
        decisions: [
          { row: 1, action: 'import' },
          { row: 2, action: 'import' },
        ],
      };
      const before = await ofxState(f);
      const key = randomUUID();
      await owner.query(`
        CREATE FUNCTION public.test_fail_ofx_commit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          RAISE EXCEPTION 'Injected OFX rollback';
        END $$;
        CREATE CONSTRAINT TRIGGER test_fail_ofx_commit AFTER INSERT ON public.mvp_ofx_identities
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_row = 2)
        EXECUTE FUNCTION public.test_fail_ofx_commit();
      `);
      try {
        await f.post('/mvp/ofx-imports/confirm', key).send(body).expect(503);
        expect(await ofxState(f)).toEqual({
          ...before,
          intents: Number(before.intents) + 1,
        });
        const pendingIntent = await owner.query<{ status: string }>(
          'SELECT status FROM public.mvp_write_intents WHERE holder=$1 AND intent_key=$2',
          [f.principalId, key],
        );
        expect(pendingIntent.rows).toEqual([{ status: 'reserved' }]);
        await f
          .post('/mvp/ofx-imports/receipt', key)
          .send({ accountId: f.accountId })
          .expect(200, { receipt: null });
      } finally {
        await owner.query(
          'DROP TRIGGER test_fail_ofx_commit ON public.mvp_ofx_identities; DROP FUNCTION public.test_fail_ofx_commit()',
        );
      }

      const competing = randomUUID();
      const responses = await Promise.all([
        f.post('/mvp/ofx-imports/confirm', key).send(body),
        f.post('/mvp/ofx-imports/confirm', key).send(body),
        f.post('/mvp/ofx-imports/confirm', competing).send(body),
      ]);
      expect(responses.map((response) => response.status)).toEqual([
        200, 200, 409,
      ]);
      expect(responses[0].body).toEqual(responses[1].body);
      expect(await ofxState(f)).toEqual(
        expect.objectContaining({
          revision: '3',
          movements: 2,
          identities: 2,
          sources: 1,
          receipts: Number(before.receipts) + 3,
          intents: Number(before.intents) + 3,
        }),
      );
      const further = statement([
        ['OFX-SYNTHETIC-C', 'CREDIT', '2', '20260104'],
      ]);
      const next = { ...input, ofx: further };
      const { body: fresh } = await f
        .post('/mvp/ofx-imports/preview')
        .send(next)
        .expect(200);
      const nextKey = randomUUID();
      recoveryFixture.failNextConfirmationFor(`mvp.ofx.confirm:${nextKey}`);
      await f
        .post('/mvp/ofx-imports/confirm', nextKey)
        .send({
          ...next,
          previewToken: fresh.previewToken,
          decisions: [{ row: 1, action: 'import' }],
        })
        .expect(503);
      const recovered = await f
        .post('/mvp/ofx-imports/receipt', nextKey)
        .send({ accountId: f.accountId })
        .expect(200);
      expect(recovered.body.receipt).toMatchObject({
        id: nextKey,
        revision: '4',
      });
      expect(await ofxState(f)).toMatchObject({
        revision: '4',
        movements: 3,
        identities: 3,
      });
    });

    it('keeps a rolled-back OFX reservation recoverable after a later account revision', async () => {
      const f = await register();
      const ofx = statement([
        ['OFX-SYNTHETIC-ROLLBACK-A', 'CREDIT', '10', '20260103'],
        ['OFX-SYNTHETIC-ROLLBACK-B', 'DEBIT', '-2', '20260104'],
      ]);
      const input = { accountId: f.accountId, ofx };
      const { body: preview } = await f
        .post('/mvp/ofx-imports/preview')
        .send(input)
        .expect(200);
      const body = {
        ...input,
        previewToken: preview.previewToken,
        decisions: [
          { row: 1, action: 'import' },
          { row: 2, action: 'import' },
        ],
      };
      const key = randomUUID();
      await f
        .post('/mvp/ofx-imports/reserve', key)
        .send(body)
        .expect(200)
        .expect(({ body: response }) =>
          expect(response.intent).toMatchObject({
            intentKey: key,
            operation: 'mvp.ofx.confirm',
            status: 'reserved',
          }),
        );
      await owner.query(`
        CREATE FUNCTION public.test_fail_ofx_revision_commit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          RAISE EXCEPTION 'Injected OFX rollback before revision change';
        END $$;
        CREATE CONSTRAINT TRIGGER test_fail_ofx_revision_commit AFTER INSERT ON public.mvp_ofx_identities
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source_row = 2)
        EXECUTE FUNCTION public.test_fail_ofx_revision_commit();
      `);
      try {
        await f.post('/mvp/ofx-imports/confirm', key).send(body).expect(503);
      } finally {
        await owner.query(
          'DROP TRIGGER test_fail_ofx_revision_commit ON public.mvp_ofx_identities; DROP FUNCTION public.test_fail_ofx_revision_commit()',
        );
      }

      const movementKey = randomUUID();
      const movement = {
        accountId: f.accountId,
        type: 'income',
        amountMinor: '25',
        currency: 'BRL',
        occurredAt: '2026-01-03T09:00:00Z',
        clientMutationId: randomUUID(),
        expectedRevision: '1',
      };
      await f
        .post('/mvp/transactions/reserve', movementKey)
        .send(movement)
        .expect(200);
      await f
        .post('/mvp/transactions', movementKey)
        .send(movement)
        .expect(201);
      await f
        .post('/mvp/ofx-imports/confirm', key)
        .send(body)
        .expect(409)
        .expect(({ body: response }) =>
          expect(response).toMatchObject({ code: 'OFX_PREVIEW_STALE' }),
        );

      const pending = await http()
        .get('/mvp/ofx-imports/intents')
        .set('Authorization', `Bearer ${f.tokens.accessToken}`)
        .set('X-Forwarded-For', f.source)
        .expect(200);
      expect(pending.body.intents).toContainEqual(
        expect.objectContaining({
          intentKey: key,
          status: 'reserved',
          terms: expect.objectContaining({
            documentHash: expect.stringMatching(/^[a-f0-9]{64}$/),
            previewToken: preview.previewToken,
            previousRevision: '1',
          }),
        }),
      );
      expect(JSON.stringify(pending.body)).not.toContain(ofx);
      expect(await ofxState(f)).toMatchObject({
        revision: '2',
        movements: 1,
        identities: 0,
        sources: 0,
      });
      await f
        .post('/mvp/intents/close', key)
        .send({ confirmed: true })
        .expect(200)
        .expect(({ body: response }) =>
          expect(response).toMatchObject({ status: 'closed_no_effect' }),
        );
    });

    it('recovers and closes a lost OFX reservation without the original file', async () => {
      const f = await register();
      const input = {
        accountId: f.accountId,
        ofx: statement([
          ['OFX-SYNTHETIC-CLOSE', 'CREDIT', '3', '20260103'],
        ]),
      };
      const { body: preview } = await f
        .post('/mvp/ofx-imports/preview')
        .send(input)
        .expect(200);
      const body = {
        ...input,
        previewToken: preview.previewToken,
        decisions: [{ row: 1, action: 'import' }],
      };
      const key = randomUUID();
      await expect(
        f
          .post('/mvp/ofx-imports/reserve', key)
          .set('X-V44-Response-Loss', '1')
          .send(body),
      ).rejects.toHaveProperty('code', 'ECONNRESET');

      const pending = await http()
        .get('/mvp/ofx-imports/intents')
        .set('Authorization', `Bearer ${f.tokens.accessToken}`)
        .set('X-Forwarded-For', f.source)
        .expect(200);
      expect(pending.body.intents).toContainEqual(
        expect.objectContaining({
          intentKey: key,
          operation: 'mvp.ofx.confirm',
          status: 'reserved',
          terms: expect.objectContaining({
            documentHash: expect.stringMatching(/^[a-f0-9]{64}$/),
            previousRevision: '1',
          }),
        }),
      );
      expect(JSON.stringify(pending.body)).not.toContain(input.ofx);

      await f
        .post('/mvp/intents/close', key)
        .send({ confirmed: true })
        .expect(200)
        .expect(({ body: response }) =>
          expect(response).toMatchObject({
            status: 'closed_no_effect',
            receipt: null,
          }),
        );
      const stored = await owner.query<{ status: string }>(
        'SELECT status FROM public.mvp_write_intents WHERE holder=$1 AND intent_key=$2',
        [f.principalId, key],
      );
      expect(stored.rows).toEqual([{ status: 'closed_no_effect' }]);
      expect(await ofxState(f)).toMatchObject({
        revision: '1',
        movements: 0,
        identities: 0,
        sources: 0,
      });
    });

    it('rejects resubmission of a definitively closed OFX intent', async () => {
      const f = await register();
      const input = {
        accountId: f.accountId,
        ofx: statement([
          ['OFX-SYNTHETIC-CLOSED-RETRY', 'DEBIT', '-4', '20260103'],
        ]),
      };
      const { body: preview } = await f
        .post('/mvp/ofx-imports/preview')
        .send(input)
        .expect(200);
      const body = {
        ...input,
        previewToken: preview.previewToken,
        decisions: [{ row: 1, action: 'import' }],
      };
      const key = randomUUID();
      await f.post('/mvp/ofx-imports/reserve', key).send(body).expect(200);
      await f
        .post('/mvp/intents/close', key)
        .send({ confirmed: true })
        .expect(200)
        .expect(({ body: response }) =>
          expect(response).toMatchObject({ status: 'closed_no_effect' }),
        );
      await f
        .post('/mvp/ofx-imports/confirm', key)
        .send(body)
        .expect(409)
        .expect(({ body: response }) =>
          expect(response).toMatchObject({ code: 'INTENT_CLOSED_NO_EFFECT' }),
        );
      expect(await ofxState(f)).toMatchObject({
        revision: '1',
        movements: 0,
        identities: 0,
        sources: 0,
      });
      expect(
        (
          await owner.query(
            'SELECT 1 FROM public.idempotency_keys WHERE user_id=$1 AND idempotency_key=$2',
            [f.principalId, key],
          )
        ).rowCount,
      ).toBe(0);
    });

    it('materializes compatible historical receipts without changing their effects', async () => {
      const f = await register();
      const mvpKey = randomUUID();
      const mvpTerms = {
        accountId: f.accountId,
        type: 'expense',
        currency: 'BRL',
        amountMinor: '50',
        occurredAt: coverageStart,
        expectedRevision: '1',
        clientMutationId: randomUUID(),
      };
      await f
        .post('/mvp/transactions/reserve', mvpKey)
        .send(mvpTerms)
        .expect(200);
      const mvpReceipt = await f
        .post('/mvp/transactions', mvpKey)
        .send(mvpTerms)
        .expect(201);
      const mvpLegacyHash = createHash('sha256')
        .update(
          JSON.stringify([
            'mvp.transactions.register',
            1,
            f.principalId,
            f.accountId,
            mvpTerms.expectedRevision,
            mvpTerms.type,
            Number(mvpTerms.amountMinor),
            mvpTerms.currency,
            null,
            mvpTerms.occurredAt,
            mvpTerms.clientMutationId,
          ]),
        )
        .digest('hex');
      await owner.query(
        'DELETE FROM public.mvp_write_intents WHERE holder=$1 AND intent_key=$2',
        [f.principalId, mvpKey],
      );
      await owner.query(
        'UPDATE public.idempotency_keys SET request_hash=$3 WHERE user_id=$1 AND idempotency_key=$2',
        [f.principalId, mvpKey, mvpLegacyHash],
      );
      const beforeMvpReplay = await owner.query(
        'SELECT count(*)::int AS count FROM public.transactions WHERE user_id=$1 AND account_id=$2',
        [f.principalId, f.accountId],
      );
      const mvpReserved = await f
        .post('/mvp/transactions/reserve', mvpKey)
        .send(mvpTerms)
        .expect(200);
      const mvpRetry = await f
        .post('/mvp/transactions/reserve', mvpKey)
        .send(mvpTerms)
        .expect(200);
      expect(mvpReserved.body.intent.status).toBe('committed');
      expect(mvpRetry.body.intent).toMatchObject({
        status: 'committed',
        reservedAt: mvpReserved.body.intent.reservedAt,
        expiresAt: mvpReserved.body.intent.expiresAt,
      });
      await f
        .post('/mvp/transactions/receipt', mvpKey)
        .send(mvpTerms)
        .expect(200, {
          receipt: mvpReceipt.body,
        });
      const afterMvpReplay = await owner.query(
        'SELECT count(*)::int AS count FROM public.transactions WHERE user_id=$1 AND account_id=$2',
        [f.principalId, f.accountId],
      );
      expect(afterMvpReplay.rows[0].count).toBe(beforeMvpReplay.rows[0].count);

      const legacyKey = randomUUID();
      const legacyAccountId = randomUUID();
      const legacyTerms = {
        accountId: legacyAccountId,
        type: 'expense',
        currency: 'BRL',
        amountMinor: '75',
        occurredAt: '2026-01-01T13:00:00Z',
        clientMutationId: randomUUID(),
      };
      const movementId = randomUUID();
      const historicalCreatedAt = '2026-01-01T13:05:00Z';
      await owner.query(
        "INSERT INTO public.accounts (id, user_id, name, currency) VALUES ($1, $2, 'Historical account', 'BRL')",
        [legacyAccountId, f.principalId],
      );
      await owner.query(
        `INSERT INTO public.transactions
           (id, user_id, account_id, type, amount_minor, currency, occurred_at, created_at)
         VALUES ($1, $2, $3, 'expense', 75, 'BRL', $4, $5)`,
        [
          movementId,
          f.principalId,
          legacyAccountId,
          legacyTerms.occurredAt,
          historicalCreatedAt,
        ],
      );
      const legacyStoredReceipt = {
        id: movementId,
        accountId: legacyTerms.accountId,
        categoryId: null,
        type: legacyTerms.type,
        amountMinor: Number(legacyTerms.amountMinor),
        currency: legacyTerms.currency,
        description: null,
        occurredAt: legacyTerms.occurredAt,
        createdAt: historicalCreatedAt,
      };
      const legacyReceipt = {
        ...legacyStoredReceipt,
        amountMinor: legacyTerms.amountMinor,
      };
      const legacyHash = createHash('sha256')
        .update(
          JSON.stringify({
            accountId: legacyTerms.accountId,
            categoryId: null,
            type: 'debit',
            amountMinor: Number(legacyTerms.amountMinor),
            currency: legacyTerms.currency,
            description: null,
            occurredAt: legacyTerms.occurredAt,
            clientMutationId: legacyTerms.clientMutationId,
          }),
        )
        .digest('hex');
      const historical = await owner.connect();
      try {
        await historical.query('BEGIN');
        // Model a receipt that predates durable intents without creating a J/K record.
        await historical.query(
          `ALTER TABLE public.idempotency_keys DISABLE TRIGGER mvp_intent_receipt_reservation;
           ALTER TABLE public.idempotency_keys DISABLE TRIGGER mvp_intent_commit_with_receipt`,
        );
        await historical.query(
          `INSERT INTO public.idempotency_keys (id, user_id, idempotency_key, request_hash, response)
           VALUES (gen_random_uuid(), $1, $2, $3, $4::jsonb)`,
          [
            f.principalId,
            legacyKey,
            legacyHash,
            JSON.stringify(legacyStoredReceipt),
          ],
        );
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
      const beforeLegacyReplay = await owner.query(
        'SELECT count(*)::int AS count FROM public.transactions WHERE user_id=$1 AND account_id=$2',
        [f.principalId, legacyAccountId],
      );
      const legacyReserved = await f
        .post('/transactions/reserve', legacyKey)
        .send(legacyTerms)
        .expect(200);
      const legacyRetry = await f
        .post('/transactions/reserve', legacyKey)
        .send(legacyTerms)
        .expect(200);
      expect(legacyReserved.body.intent.status).toBe('committed');
      expect(legacyRetry.body.intent).toMatchObject({
        status: 'committed',
        reservedAt: legacyReserved.body.intent.reservedAt,
        expiresAt: legacyReserved.body.intent.expiresAt,
      });
      await f
        .post('/transactions/receipt', legacyKey)
        .send(legacyTerms)
        .expect(200, {
          receipt: legacyReceipt,
        });
      const afterLegacyReplay = await owner.query(
        'SELECT count(*)::int AS count FROM public.transactions WHERE user_id=$1 AND account_id=$2',
        [f.principalId, legacyAccountId],
      );
      expect(afterLegacyReplay.rows[0].count).toBe(
        beforeLegacyReplay.rows[0].count,
      );
    });

    it('keeps unauthorized and mismatched proofs separate from the eventual base outcomes', async () => {
      const f = await register();
      const suspend = await prepared(f, 'suspend_base');
      await suspend.recover().expect(200, { receipt: null });
      await suspend
        .confirm()
        .expect(409)
        .expect(({ body }) => {
          expect(body).toMatchObject({
            code: 'CONTEXTUAL_REAUTHENTICATION_REQUIRED',
          });
        });
      await suspend
        .proof({ password: 'Different synthetic password' })
        .expect(403);
      const { body } = await suspend.proof(suspend.credential).expect(200);
      const { proofId } = body as { proofId: string };
      await suspend.confirm(proofId, { reason: 'Changed terms' }).expect(409);
      const race = await Promise.all([
        suspend.confirm(proofId),
        suspend.confirm(proofId),
      ]);
      expect(race.map(({ status }) => status)).toEqual([201, 201]);
      expect(race[1].body).toEqual(race[0].body);
      const corrected = await prepared(f, 'correct_base', f.accountId, {
        baseMinor: '10100',
      });
      expect((await commit(corrected)).revision).toBe('3');
      const expired = await prepared(f, 'suspend_base');
      await expireIntent(f.principalId, expired.key);
      await expired.proof(expired.credential).expect(409, {
        code: 'INTENT_RESUBMISSION_EXPIRED',
      });
      expect(
        (
          await owner.query(
            'SELECT 1 FROM public.mvp_contextual_authorizations WHERE holder=$1 AND intent=$2',
            [f.principalId, expired.key],
          )
        ).rowCount,
      ).toBe(0);
      await http()
        .post('/auth/logout')
        .send({ refreshToken: f.tokens.refreshToken })
        .expect(204);
      await suspend.recover().expect(401);
    });

    async function expireIntent(holderId: string, key: string) {
      await owner.query(
        'ALTER TABLE public.mvp_write_intents DISABLE TRIGGER mvp_write_intent_immutable',
      );
      try {
        await owner.query(
          `WITH expired AS (SELECT clock_timestamp() - interval '31 days' AS reserved_at)
           UPDATE public.mvp_write_intents i
           SET reserved_at = expired.reserved_at, expires_at = expired.reserved_at + interval '720 hours'
           FROM expired WHERE i.holder = $1 AND i.intent_key = $2`,
          [holderId, key],
        );
      } finally {
        await owner.query(
          'ALTER TABLE public.mvp_write_intents ENABLE TRIGGER mvp_write_intent_immutable',
        );
      }
    }

    it('recovers durable reservations, fences closed and expired writes, and serializes close against execution', async () => {
      const f = await register();
      const other = await register();
      const terms = {
        accountId: f.accountId,
        type: 'expense',
        currency: 'BRL',
        amountMinor: '125',
        occurredAt: coverageStart,
        expectedRevision: '1',
        clientMutationId: randomUUID(),
      };
      const key = randomUUID();
      const reservePath = '/mvp/transactions/reserve';
      await owner.query(`
        CREATE FUNCTION public.test_fail_reservation_commit() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
          RAISE EXCEPTION 'Injected reservation commit failure';
        END
        $$;
        CREATE CONSTRAINT TRIGGER test_fail_reservation_commit
          AFTER INSERT ON public.mvp_write_intents DEFERRABLE INITIALLY DEFERRED
          FOR EACH ROW WHEN (NEW.intent_key = '${key}'::uuid)
          EXECUTE FUNCTION public.test_fail_reservation_commit();
      `);
      try {
        await f.post(reservePath, key).send(terms).expect(503);
      } finally {
        await owner.query(`
          DROP TRIGGER test_fail_reservation_commit ON public.mvp_write_intents;
          DROP FUNCTION public.test_fail_reservation_commit();
        `);
      }
      expect(
        (
          await owner.query(
            'SELECT 1 FROM public.mvp_write_intents WHERE holder=$1 AND intent_key=$2',
            [f.principalId, key],
          )
        ).rowCount,
      ).toBe(0);
      const reservationEvents = async () =>
        (await recoveryFixture.readRecords())
          .filter(
            (record) =>
              record.operationRef === `mvp.transactions.register:${key}`,
          )
          .map((record) => record.eventType);
      expect(await reservationEvents()).toEqual(['INTENT_RESERVED']);
      await expect(
        f.post(reservePath, key).set('X-V44-Response-Loss', '1').send(terms),
      ).rejects.toHaveProperty('code', 'ECONNRESET');
      const first = await f.post(reservePath, key).send(terms).expect(200);
      const retried = await f.post(reservePath, key).send(terms).expect(200);
      expect(await reservationEvents()).toEqual(['INTENT_RESERVED']);
      expect(retried.body.intent).toMatchObject({
        intentKey: key,
        status: 'reserved',
        reservedAt: first.body.intent.reservedAt,
        expiresAt: first.body.intent.expiresAt,
      });
      expect(
        new Date(retried.body.intent.expiresAt).getTime() -
          new Date(retried.body.intent.reservedAt).getTime(),
      ).toBe(30 * 24 * 60 * 60 * 1000);
      const reservationCounts = await owner.query<{
        intents: number;
        receipts: number;
      }>(
        `SELECT
           (SELECT count(*)::int FROM public.mvp_write_intents WHERE holder=$1 AND intent_key=$2) AS intents,
           (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id=$1 AND idempotency_key=$2) AS receipts`,
        [f.principalId, key],
      );
      expect(reservationCounts.rows[0]).toEqual({ intents: 1, receipts: 0 });

      const pendingFor = (holder: Awaited<ReturnType<typeof register>>) =>
        http()
          .get('/mvp/intents/pending')
          .set('Authorization', `Bearer ${holder.tokens.accessToken}`)
          .set('X-Forwarded-For', holder.source);
      const holderIntents = await pendingFor(f).expect(200);
      expect(holderIntents.body.intents).toContainEqual(
        expect.objectContaining({ intentKey: key, status: 'reserved', terms }),
      );
      const otherIntents = await pendingFor(other).expect(200);
      expect(otherIntents.body.intents).not.toEqual(
        expect.arrayContaining([expect.objectContaining({ intentKey: key })]),
      );
      await other
        .post('/mvp/intents/close', key)
        .send({ confirmed: true })
        .expect(404);
      await f
        .post(reservePath, key)
        .send({ ...terms, amountMinor: 126 })
        .expect(409)
        .expect(({ body }) =>
          expect(body).toMatchObject({ code: 'IDEMPOTENCY_CONFLICT' }),
        );
      await f
        .post(reservePath, randomUUID())
        .send(terms)
        .expect(409)
        .expect(({ body }) =>
          expect(body).toMatchObject({ code: 'EQUIVALENT_INTENT_PENDING' }),
        );

      const committed = await f
        .post('/mvp/transactions', key)
        .send(terms)
        .expect(201);
      await f
        .post('/mvp/transactions/receipt', key)
        .send(terms)
        .expect(200, { receipt: committed.body });
      const committedIntents = await pendingFor(f).expect(200);
      expect(committedIntents.body.intents).toContainEqual(
        expect.objectContaining({ intentKey: key, status: 'committed' }),
      );
      const committedCount = await owner.query<{
        receipts: number;
        movements: number;
      }>(
        `SELECT (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id=$1 AND idempotency_key=$2) AS receipts,
                (SELECT count(*)::int FROM public.transactions WHERE user_id=$1 AND account_id=$3) AS movements`,
        [f.principalId, key, f.accountId],
      );
      expect(committedCount.rows[0]).toEqual({ receipts: 1, movements: 1 });
      recoveryFixture.failNextConfirmationFor(`mvp.intent.acknowledge:${key}`);
      await f
        .post('/mvp/intents/acknowledge', key)
        .send({ confirmed: true })
        .expect(503);
      const acknowledgedAt = await owner.query(
        `SELECT acknowledged_at FROM public.mvp_write_intents
         WHERE holder=$1 AND intent_key=$2`,
        [f.principalId, key],
      );
      await f
        .post('/mvp/intents/acknowledge', key)
        .send({ confirmed: true })
        .expect(200, { acknowledged: true });
      expect(
        (
          await owner.query(
            `SELECT acknowledged_at FROM public.mvp_write_intents
             WHERE holder=$1 AND intent_key=$2`,
            [f.principalId, key],
          )
        ).rows,
      ).toEqual(acknowledgedAt.rows);
      const acknowledgementEvidence = (
        await recoveryFixture.readRecords()
      ).filter(
        (record) => record.operationRef === `mvp.intent.acknowledge:${key}`,
      );
      expect(acknowledgementEvidence.map((record) => record.eventType)).toEqual(
        ['INTENT_RESERVED', 'EFFECT_COMMITTED'],
      );
      expect((await pendingFor(f).expect(200)).body.intents).not.toEqual(
        expect.arrayContaining([expect.objectContaining({ intentKey: key })]),
      );

      const closedKey = randomUUID();
      const closedTerms = {
        ...terms,
        amountMinor: 130,
        clientMutationId: randomUUID(),
        expectedRevision: '2',
      };
      await f.post(reservePath, closedKey).send(closedTerms).expect(200);
      recoveryFixture.failNextClosureFor(closedKey);
      await f
        .post('/mvp/intents/close', closedKey)
        .send({ confirmed: true })
        .expect(503);
      await f
        .post('/mvp/intents/close', closedKey)
        .send({ confirmed: true })
        .expect(200)
        .expect(({ body }) =>
          expect(body).toMatchObject({ status: 'closed_no_effect' }),
        );
      await f
        .post('/mvp/transactions', closedKey)
        .send(closedTerms)
        .expect(409)
        .expect(({ body }) =>
          expect(body).toMatchObject({ code: 'INTENT_CLOSED_NO_EFFECT' }),
        );
      const equivalentAfterClose = randomUUID();
      await f
        .post(reservePath, equivalentAfterClose)
        .send(closedTerms)
        .expect(200);
      const closedWriteCount = await owner.query<{ count: number }>(
        'SELECT count(*)::int FROM public.idempotency_keys WHERE user_id=$1 AND idempotency_key=$2',
        [f.principalId, closedKey],
      );
      expect(closedWriteCount.rows[0].count).toBe(0);
      const closedEvidence = (await recoveryFixture.readRecords()).filter(
        (record) =>
          record.eventType === 'INTENT_CLOSED_NO_EFFECT' &&
          record.operationRef?.endsWith(`:${closedKey}`),
      );
      expect(closedEvidence).toHaveLength(1);
      await f
        .post('/mvp/intents/close', closedKey)
        .send({ confirmed: true })
        .expect(200);
      await f
        .post('/mvp/intents/acknowledge', closedKey)
        .send({ confirmed: true })
        .expect(200);
      await f
        .post('/mvp/intents/close', equivalentAfterClose)
        .send({ confirmed: true })
        .expect(200);
      await f
        .post('/mvp/intents/acknowledge', equivalentAfterClose)
        .send({ confirmed: true })
        .expect(200);

      const raceKey = randomUUID();
      const raceTerms = {
        ...terms,
        amountMinor: 131,
        clientMutationId: randomUUID(),
        expectedRevision: '2',
      };
      await f.post(reservePath, raceKey).send(raceTerms).expect(200);
      const [writeResult, closeResult] = await Promise.all([
        f
          .post('/mvp/transactions', raceKey)
          .send(raceTerms)
          .then((response) => response),
        f
          .post('/mvp/intents/close', raceKey)
          .send({ confirmed: true })
          .expect(200),
      ]);
      expect([201, 409]).toContain(writeResult.status);
      const raceOutcome = closeResult.body as {
        status: string;
        receipt: unknown;
      };
      if (writeResult.status === 201) {
        expect(raceOutcome).toMatchObject({
          status: 'committed',
          receipt: writeResult.body,
        });
      } else {
        expect(writeResult.body).toMatchObject({
          code: 'INTENT_CLOSED_NO_EFFECT',
        });
        expect(raceOutcome.status).toBe('closed_no_effect');
        await f
          .post('/mvp/transactions', raceKey)
          .send(raceTerms)
          .expect(409)
          .expect(({ body }) =>
            expect(body).toMatchObject({ code: 'INTENT_CLOSED_NO_EFFECT' }),
          );
      }
      const afterRace = await owner.query<{
        receipts: number;
        movements: number;
      }>(
        `SELECT (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id=$1 AND idempotency_key=$2) AS receipts,
                (SELECT count(*)::int FROM public.transactions WHERE user_id=$1 AND account_id=$3) AS movements`,
        [f.principalId, raceKey, f.accountId],
      );
      expect(afterRace.rows[0]).toEqual({
        receipts: writeResult.status === 201 ? 1 : 0,
        movements: writeResult.status === 201 ? 2 : 1,
      });
      await f
        .post('/mvp/intents/acknowledge', raceKey)
        .send({ confirmed: true })
        .expect(200);

      const currentRevision = writeResult.status === 201 ? '3' : '2';
      const expiringKey = randomUUID();
      const expiringTerms = {
        ...terms,
        amountMinor: 132,
        clientMutationId: randomUUID(),
        expectedRevision: currentRevision,
      };
      await f.post(reservePath, expiringKey).send(expiringTerms).expect(200);
      await expireIntent(f.principalId, expiringKey);
      await f
        .post('/mvp/transactions', expiringKey)
        .send(expiringTerms)
        .expect(409)
        .expect(({ body }) =>
          expect(body).toMatchObject({ code: 'INTENT_RESUBMISSION_EXPIRED' }),
        );
      await f
        .post('/mvp/intents/close', expiringKey)
        .send({ confirmed: true })
        .expect(200)
        .expect(({ body }) =>
          expect(body).toMatchObject({ status: 'closed_no_effect' }),
        );
      await f
        .post('/mvp/intents/acknowledge', expiringKey)
        .send({ confirmed: true })
        .expect(200);

      const orphanReceiptKey = randomUUID();
      const orphanTerms = { ...expiringTerms, clientMutationId: randomUUID() };
      await f.post(reservePath, orphanReceiptKey).send(orphanTerms).expect(200);
      await owner.query(
        `UPDATE public.mvp_write_intents SET status='committed', terminal_at=clock_timestamp()
         WHERE holder=$1 AND intent_key=$2`,
        [f.principalId, orphanReceiptKey],
      );
      await f
        .post(reservePath, orphanReceiptKey)
        .send(orphanTerms)
        .expect(503)
        .expect(({ body }) =>
          expect(body).toMatchObject({ code: 'INTENT_RECEIPT_INCONCLUSIVE' }),
        );
      await f
        .post('/mvp/intents/acknowledge', orphanReceiptKey)
        .send({ confirmed: true })
        .expect(503)
        .expect(({ body }) =>
          expect(body).toMatchObject({ code: 'INTENT_RECEIPT_INCONCLUSIVE' }),
        );
      expect(
        (await recoveryFixture.readRecords()).filter(
          (record) =>
            record.operationRef ===
            `mvp.intent.acknowledge:${orphanReceiptKey}`,
        ),
      ).toHaveLength(0);
      await owner.query(
        'DELETE FROM public.mvp_write_intents WHERE holder=$1 AND intent_key=$2',
        [f.principalId, orphanReceiptKey],
      );

      const staleKey = randomUUID();
      const checkTerms = {
        accountId: f.accountId,
        expectedRevision: currentRevision,
        referenceAt,
        observedMinor: '9000',
      };
      await f
        .post('/mvp/checks/reserve', staleKey)
        .send(checkTerms)
        .expect(200);
      const advancingKey = randomUUID();
      const advancingTerms = {
        ...terms,
        amountMinor: 133,
        clientMutationId: randomUUID(),
        expectedRevision: currentRevision,
      };
      await f.post(reservePath, advancingKey).send(advancingTerms).expect(200);
      await f
        .post('/mvp/transactions', advancingKey)
        .send(advancingTerms)
        .expect(201);
      await f
        .post('/mvp/checks', staleKey)
        .send(checkTerms)
        .expect(409)
        .expect(({ body }) =>
          expect(body).toMatchObject({ code: 'STALE_REVISION' }),
        );
      await f
        .post('/mvp/checks/reserve', randomUUID())
        .send(checkTerms)
        .expect(409)
        .expect(({ body }) =>
          expect(body).toMatchObject({ code: 'EQUIVALENT_INTENT_PENDING' }),
        );
      await f
        .post('/mvp/intents/close', staleKey)
        .send({ confirmed: true })
        .expect(200);
      await f
        .post('/mvp/intents/acknowledge', staleKey)
        .send({ confirmed: true })
        .expect(200);
      const revisedCheckKey = randomUUID();
      await f
        .post('/mvp/checks/reserve', revisedCheckKey)
        .send(checkTerms)
        .expect(200);
      await f
        .post('/mvp/intents/close', revisedCheckKey)
        .send({ confirmed: true })
        .expect(200);
      await f
        .post('/mvp/intents/acknowledge', revisedCheckKey)
        .send({ confirmed: true })
        .expect(200);
    });

    it('blocks admission while restore reconciliation is required', async () => {
      const f = await register();
      const key = randomUUID();
      const openingKey = randomUUID();
      const pendingKey = randomUUID();
      const terms = {
        accountId: f.accountId,
        type: 'expense',
        currency: 'BRL',
        amountMinor: '25',
        occurredAt: coverageStart,
        expectedRevision: '1',
        clientMutationId: randomUUID(),
      };
      await f
        .post('/mvp/transactions/reserve', pendingKey)
        .send(terms)
        .expect(200);
      await owner.query(
        'UPDATE public.lenver_environment SET reconciliation_required = true WHERE singleton',
      );
      try {
        // The AuthGuard fails closed during the epoch bind before the write-intent
        // service can return its more specific reconciliation response.
        await f
          .post('/mvp/transactions/reserve', key)
          .send(terms)
          .expect(503)
          .expect(({ body }) =>
            expect(body).toMatchObject({
              error: 'Service Unavailable',
              message: 'Session authority temporarily unavailable',
              statusCode: 503,
            }),
          );
        await f
          .post('/mvp/account/reserve', openingKey)
          .send(openingTerms)
          .expect(503)
          .expect(({ body }) =>
            expect(body).toMatchObject({
              error: 'Service Unavailable',
              message: 'Session authority temporarily unavailable',
              statusCode: 503,
            }),
          );
        expect(
          (await recoveryFixture.readRecords()).filter((record) =>
            [
              `mvp.transactions.register:${key}`,
              `mvp.account.open:${openingKey}`,
            ].includes(record.operationRef ?? ''),
          ),
        ).toEqual([]);
        await http()
          .get('/mvp/intents/pending')
          .set('Authorization', `Bearer ${f.tokens.accessToken}`)
          .set('X-Forwarded-For', f.source)
          .expect(503)
          .expect(({ body }) =>
            expect(body).toMatchObject({
              error: 'Service Unavailable',
              message: 'Session authority temporarily unavailable',
              statusCode: 503,
            }),
          );
        for (const response of [
          f.post('/mvp/transactions', pendingKey).send(terms),
          f.post('/mvp/intents/close', pendingKey).send({ confirmed: true }),
          f
            .post('/mvp/intents/acknowledge', pendingKey)
            .send({ confirmed: true }),
        ]) {
          await response.expect(503).expect(({ body }) =>
            expect(body).toMatchObject({
              error: 'Service Unavailable',
              message: 'Session authority temporarily unavailable',
              statusCode: 503,
            }),
          );
        }
        const state = await owner.query(
          `SELECT
             (SELECT count(*)::int FROM public.mvp_write_intents WHERE holder=$1 AND intent_key=$2 AND status='reserved') AS pending,
             (SELECT count(*)::int FROM public.mvp_write_intents WHERE holder=$1 AND intent_key=$3) AS new_intents,
             (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id=$1 AND idempotency_key IN ($2,$3)) AS receipts,
             (SELECT count(*)::int FROM public.transactions WHERE user_id=$1 AND account_id=$4) AS movements,
             (SELECT revision::text FROM public.mvp_accounts WHERE user_id=$1 AND account_id=$4) AS revision`,
          [f.principalId, pendingKey, key, f.accountId],
        );
        expect(state.rows[0]).toEqual({
          pending: 1,
          new_intents: 0,
          receipts: 0,
          movements: 0,
          revision: '1',
        });
      } finally {
        await owner.query(
          'UPDATE public.lenver_environment SET reconciliation_required = false WHERE singleton',
        );
      }
    });

    it('rejects incompatible grants on runtime logins and inherited groups', async () => {
      const finance = app.get(DatabaseService);
      const identity = app.get(IdentityDatabaseService);
      const issuer = app.get(ProofIssuerDatabaseService);
      const grants = [
        [
          'UPDATE (password_hash) ON public.users',
          'finance_login',
          finance,
          'lenver_finance',
        ],
        [
          'INSERT (id) ON public.mvp_contextual_authorizations',
          'lenver_identity',
          identity,
          'lenver_identity',
        ],
        [
          'UPDATE (revoked_at) ON public.refresh_sessions',
          'lenver_proof_issuer',
          issuer,
          'lenver_proof_issuer',
        ],
        [
          'INSERT (id) ON public.mvp_contextual_authorizations',
          'lenver_proof_issuer',
          issuer,
          'lenver_proof_issuer',
        ],
      ] as const;
      for (const [permission, grantee, connection, authority] of grants) {
        await owner.query(`GRANT ${permission} TO ${grantee}`);
        try {
          await expect(connection.authority(authority)).rejects.toThrow(
            'Database authority is not ready',
          );
        } finally {
          await owner.query(`REVOKE ${permission} FROM ${grantee}`);
        }
        await expect(connection.authority(authority)).resolves.toEqual(
          expect.any(String),
        );
      }
    });

    it('binds fresh synthetic Apple evidence to the Apple session identity', async () => {
      const f = await register('apple');
      const suspend = await prepared(f, 'suspend_base');
      await suspend
        .proof({
          apple: { ...apple, authorizationCode: 'other-synthetic-subject' },
        })
        .expect(403);
      expect((await commit(suspend)).revision).toBe('2');
    });

    it('recovers password-change confirmation and replay without reviving revoked sessions', async () => {
      const f = await signup();
      const other = await signup();
      const currentClaims = JSON.parse(
        Buffer.from(f.tokens.accessToken.split('.')[1], 'base64url').toString(),
      ) as { sid: string };
      const otherFamily = (
        await http()
          .post('/auth/login')
          .set('X-Forwarded-For', `192.0.2.${++fixtureNumber}`)
          .send({ email: f.email, password })
          .expect(200)
      ).body as AuthResponse;
      const otherFamilyClaims = JSON.parse(
        Buffer.from(
          otherFamily.accessToken.split('.')[1],
          'base64url',
        ).toString(),
      ) as { sid: string };
      const operationId = randomUUID();
      const { body } = await f
        .post('/auth/password/change/proof')
        .send({ operationId, password })
        .expect(200);
      const change = {
        operationId,
        proof: body.proof as string,
        newPassword: 'synthetic replacement password',
      };
      const operationRef = recoveryFixture.evidence.operationReference(
        'auth.password_change',
        [f.principalId, currentClaims.sid, operationId],
      );
      recoveryFixture.failNextConfirmationFor(operationRef);
      await f.post('/auth/password/change').send(change).expect(503);

      const retries = await Promise.all([
        f.post('/auth/password/change').send(change),
        f.post('/auth/password/change').send(change),
      ]);
      expect(retries.map(({ status }) => status)).toEqual([400, 400]);
      await http()
        .get(`/auth/password/change/${operationId}`)
        .set('Authorization', `Bearer ${f.tokens.accessToken}`)
        .set('X-Forwarded-For', f.source)
        .expect(200, { status: 'committed' });
      await f
        .post('/auth/password/change')
        .send({ ...change, newPassword: 'different synthetic password' })
        .expect(409);

      await http()
        .post('/auth/login')
        .set('X-Forwarded-For', `192.0.2.${++fixtureNumber}`)
        .send({ email: f.email, password: change.newPassword })
        .expect(200);
      const holderSessions = await owner.query<{
        user_id: string;
        family_id: string;
        revoked: boolean;
      }>(
        `SELECT user_id, family_id, revoked_at IS NOT NULL AS revoked
         FROM public.refresh_sessions WHERE user_id IN ($1, $2)
         ORDER BY user_id, family_id`,
        [f.principalId, other.principalId],
      );
      expect(
        holderSessions.rows.find((row) => row.family_id === currentClaims.sid)
          ?.revoked,
      ).toBe(false);
      const otherClaims = JSON.parse(
        Buffer.from(
          other.tokens.accessToken.split('.')[1],
          'base64url',
        ).toString(),
      ) as { sid: string };
      expect(
        holderSessions.rows.find((row) => row.family_id === otherClaims.sid)
          ?.revoked,
      ).toBe(false);
      expect(
        holderSessions.rows.find(
          (row) => row.family_id === otherFamilyClaims.sid,
        )?.revoked,
      ).toBe(true);

      const records = (await recoveryFixture.readRecords()).filter(
        (record) => record.operationRef === operationRef,
      );
      expect(records.map((record) => record.eventType)).toEqual([
        'INTENT_RESERVED',
        'EFFECT_COMMITTED',
      ]);
      const evidenceText = JSON.stringify(records);
      expect(evidenceText).not.toContain(change.proof);
      expect(evidenceText).not.toContain(change.newPassword);
      expect(evidenceText).not.toContain(f.email);
    });

    it('does not claim a pre-existing password receipt without J/K intent', async () => {
      const f = await signup();
      const familyId = (
        JSON.parse(
          Buffer.from(
            f.tokens.accessToken.split('.')[1],
            'base64url',
          ).toString(),
        ) as { sid: string }
      ).sid;
      const operationId = randomUUID();
      const { body } = await f
        .post('/auth/password/change/proof')
        .send({ operationId, password })
        .expect(200);
      const before = await owner.query<{ password_hash: string }>(
        'SELECT password_hash FROM public.users WHERE id = $1',
        [f.principalId],
      );
      await owner.query(
        `UPDATE public.identity_password_changes SET committed_at = clock_timestamp()
         WHERE user_id = $1 AND family_id = $2 AND operation_id = $3`,
        [f.principalId, familyId, operationId],
      );
      const operationRef = recoveryFixture.evidence.operationReference(
        'auth.password_change',
        [f.principalId, familyId, operationId],
      );

      await f
        .post('/auth/password/change')
        .send({
          operationId,
          proof: body.proof as string,
          newPassword: 'synthetic replacement password',
        })
        .expect(503);
      const after = await owner.query<{ password_hash: string }>(
        'SELECT password_hash FROM public.users WHERE id = $1',
        [f.principalId],
      );
      expect(after.rows[0].password_hash).toBe(before.rows[0].password_hash);
      expect(
        (await recoveryFixture.readRecords()).filter(
          (record) => record.operationRef === operationRef,
        ),
      ).toHaveLength(0);
    });

    it('serializes concurrent logout retries and keeps revocation monotonic per holder', async () => {
      const f = await signup();
      const other = await signup();
      const claims = JSON.parse(
        Buffer.from(f.tokens.accessToken.split('.')[1], 'base64url').toString(),
      ) as { sid: string };
      const tokenHash = createHash('sha256')
        .update(f.tokens.refreshToken)
        .digest('hex');
      const operationRef = recoveryFixture.evidence.operationReference(
        'auth.logout_family',
        [f.principalId, claims.sid, tokenHash],
      );
      const lostResponse = http()
        .post('/auth/logout')
        .set('X-V44-Response-Loss', '1')
        .send({ refreshToken: f.tokens.refreshToken });
      await expect(lostResponse).rejects.toHaveProperty('code', 'ECONNRESET');

      const retries = await Promise.all([
        http()
          .post('/auth/logout')
          .send({ refreshToken: f.tokens.refreshToken }),
        http()
          .post('/auth/logout')
          .send({ refreshToken: f.tokens.refreshToken }),
      ]);
      expect(retries.map(({ status }) => status)).toEqual([204, 204]);
      const sessions = await owner.query<{
        family_id: string;
        revoked: boolean;
      }>(
        `SELECT family_id, revoked_at IS NOT NULL AS revoked
         FROM public.refresh_sessions WHERE user_id = $1 OR user_id = $2`,
        [f.principalId, other.principalId],
      );
      expect(
        sessions.rows.find((row) => row.family_id === claims.sid)?.revoked,
      ).toBe(true);
      const otherClaims = JSON.parse(
        Buffer.from(
          other.tokens.accessToken.split('.')[1],
          'base64url',
        ).toString(),
      ) as { sid: string };
      expect(
        sessions.rows.find((row) => row.family_id === otherClaims.sid)?.revoked,
      ).toBe(false);

      const records = (await recoveryFixture.readRecords()).filter(
        (record) => record.operationRef === operationRef,
      );
      expect(records.map((record) => record.eventType)).toEqual([
        'INTENT_RESERVED',
        'EFFECT_COMMITTED',
      ]);
      const evidenceText = JSON.stringify(records);
      expect(evidenceText).not.toContain(f.tokens.refreshToken);
      expect(evidenceText).not.toContain(tokenHash);
      expect(evidenceText).not.toContain(f.email);
    });
  },
);
