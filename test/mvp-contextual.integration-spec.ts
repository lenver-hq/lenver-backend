import { INestApplication, ValidationPipe } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { readFileSync } from 'node:fs';
import { NestExpressApplication } from '@nestjs/platform-express';
import { createHash, randomUUID } from 'node:crypto';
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
import { AppleTokenService } from '../src/modules/auth/apple-token.service';
import { AuthResponse } from '../src/modules/auth/auth.types';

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
    let origin: string;
    let fixtureNumber = 0;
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
        await owner.query(readFileSync('migrations/20261203_v44b_durable_intents.sql', 'utf8'));
      } else if (schema.rows[0]?.version !== '20261203_v44b_durable_intents') {
        throw new Error('The disposable integration database must be at ER03-P05 or V4.4B');
      }
      const module = await Test.createTestingModule({ imports: [AppModule] })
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
      await holder.post('/mvp/account/reserve', key).send(openingTerms).expect(200);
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
      const proof = (credential: object) =>
        post('/mvp/audit-authorizations', key).send({
          ...terms,
          ...credential,
        });
      const credential = fixture.method === 'apple' ? { apple } : { password };
      return {
        key,
        terms,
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
      const result = await change.proof(change.credential).expect(200);
      const { proofId } = result.body as { proofId: string };
      const committed = await change.confirm(proofId).expect(201);
      expect(committed.body).toMatchObject({ action: change.terms.action });
      await change.recover().expect(200, { receipt: committed.body });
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
      async function exercise(
        route: string,
        terms: object,
        changed: object,
        key = randomUUID(),
        proofId?: string,
      ) {
        const lookup = () => a.post(route + '/receipt', key).send(terms);
        const send = (dropResponse = false) => {
          const submission = a.post(route, key).send(terms);
          if (dropResponse) submission.set('X-V44-Response-Loss', '1');
          return proofId
            ? submission.set('Contextual-Proof', proofId)
            : submission;
        };
        await a.post(route + '/reserve', key).send(terms).expect(200);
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

        const [, observed] = await Promise.all([
          expect(send(true)).rejects.toHaveProperty('code', 'ECONNRESET'),
          send().expect(201),
        ]);
        const committed = await snapshot();
        const response = observed.body as {
          id: string;
          transactionId: string;
          account: { id: string };
        };
        expect(committed.idempotency_keys).toHaveLength(
          (before.idempotency_keys?.length ?? 0) + 1,
        );
        expect(committed.mvp_accounts).toHaveLength(1);
        expect(committed.mvp_accounts?.[0].revision).toBe(
          (before.mvp_accounts?.[0].revision ?? 0) + 1,
        );
        await lookup().expect(200, { receipt: response });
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
        await b.post('/mvp/account/reserve', adoptionKey).send(adoption).expect(200);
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
        const stale = await post('/mvp/checks', staleKey).send(check).expect(409);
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
      await f.post('/mvp/transactions/reserve', movementKey).send(movementTerms).expect(200);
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
      await f.post('/mvp/checks/reserve', checkKey).send(checkTerms).expect(200);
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
      await f.post('/mvp/transactions/reserve', mvpKey).send(mvpTerms).expect(200);
      const mvpReceipt = await f.post('/mvp/transactions', mvpKey).send(mvpTerms).expect(201);
      const mvpLegacyHash = createHash('sha256')
        .update(JSON.stringify([
          'mvp.transactions.register', 1, f.principalId, f.accountId, mvpTerms.expectedRevision,
          mvpTerms.type, Number(mvpTerms.amountMinor), mvpTerms.currency, null,
          mvpTerms.occurredAt, mvpTerms.clientMutationId,
        ]))
        .digest('hex');
      await owner.query('DELETE FROM public.mvp_write_intents WHERE holder=$1 AND intent_key=$2', [
        f.principalId,
        mvpKey,
      ]);
      await owner.query(
        'UPDATE public.idempotency_keys SET request_hash=$3 WHERE user_id=$1 AND idempotency_key=$2',
        [f.principalId, mvpKey, mvpLegacyHash],
      );
      const beforeMvpReplay = await owner.query(
        'SELECT count(*)::int AS count FROM public.transactions WHERE user_id=$1 AND account_id=$2',
        [f.principalId, f.accountId],
      );
      const mvpReserved = await f.post('/mvp/transactions/reserve', mvpKey).send(mvpTerms).expect(200);
      const mvpRetry = await f.post('/mvp/transactions/reserve', mvpKey).send(mvpTerms).expect(200);
      expect(mvpReserved.body.intent.status).toBe('committed');
      expect(mvpRetry.body.intent).toMatchObject({
        status: 'committed',
        reservedAt: mvpReserved.body.intent.reservedAt,
        expiresAt: mvpReserved.body.intent.expiresAt,
      });
      await f.post('/mvp/transactions/receipt', mvpKey).send(mvpTerms).expect(200, {
        receipt: mvpReceipt.body,
      });
      const afterMvpReplay = await owner.query(
        'SELECT count(*)::int AS count FROM public.transactions WHERE user_id=$1 AND account_id=$2',
        [f.principalId, f.accountId],
      );
      expect(afterMvpReplay.rows[0].count).toBe(beforeMvpReplay.rows[0].count);

      const legacyKey = randomUUID();
      const legacyTerms = {
        accountId: f.accountId,
        type: 'expense',
        currency: 'BRL',
        amountMinor: '75',
        occurredAt: '2026-01-01T13:00:00Z',
        clientMutationId: randomUUID(),
      };
      const legacyMvpTerms = { ...legacyTerms, expectedRevision: '2' };
      await f.post('/mvp/transactions/reserve', legacyKey).send(legacyMvpTerms).expect(200);
      const historicalEffect = await f
        .post('/mvp/transactions', legacyKey)
        .send(legacyMvpTerms)
        .expect(201);
      const legacyStoredReceipt = {
        id: historicalEffect.body.id,
        accountId: legacyTerms.accountId,
        categoryId: null,
        type: legacyTerms.type,
        amountMinor: Number(legacyTerms.amountMinor),
        currency: legacyTerms.currency,
        description: null,
        occurredAt: historicalEffect.body.occurredAt,
        createdAt: historicalEffect.body.createdAt,
      };
      const legacyReceipt = {
        ...legacyStoredReceipt,
        amountMinor: legacyTerms.amountMinor,
      };
      const legacyHash = createHash('sha256')
        .update(JSON.stringify({
          accountId: legacyTerms.accountId,
          categoryId: null,
          type: 'debit',
          amountMinor: Number(legacyTerms.amountMinor),
          currency: legacyTerms.currency,
          description: null,
          occurredAt: legacyTerms.occurredAt,
          clientMutationId: legacyTerms.clientMutationId,
        }))
        .digest('hex');
      await owner.query('DELETE FROM public.mvp_write_intents WHERE holder=$1 AND intent_key=$2', [
        f.principalId,
        legacyKey,
      ]);
      await owner.query(
        'UPDATE public.idempotency_keys SET request_hash=$3, response=$4::pg_catalog.jsonb WHERE user_id=$1 AND idempotency_key=$2',
        [f.principalId, legacyKey, legacyHash, JSON.stringify(legacyStoredReceipt)],
      );
      const beforeLegacyReplay = await owner.query(
        'SELECT count(*)::int AS count FROM public.transactions WHERE user_id=$1 AND account_id=$2',
        [f.principalId, f.accountId],
      );
      const legacyReserved = await f.post('/transactions/reserve', legacyKey).send(legacyTerms).expect(200);
      const legacyRetry = await f.post('/transactions/reserve', legacyKey).send(legacyTerms).expect(200);
      expect(legacyReserved.body.intent.status).toBe('committed');
      expect(legacyRetry.body.intent).toMatchObject({
        status: 'committed',
        reservedAt: legacyReserved.body.intent.reservedAt,
        expiresAt: legacyReserved.body.intent.expiresAt,
      });
      await f.post('/transactions/receipt', legacyKey).send(legacyTerms).expect(200, {
        receipt: legacyReceipt,
      });
      const afterLegacyReplay = await owner.query(
        'SELECT count(*)::int AS count FROM public.transactions WHERE user_id=$1 AND account_id=$2',
        [f.principalId, f.accountId],
      );
      expect(afterLegacyReplay.rows[0].count).toBe(beforeLegacyReplay.rows[0].count);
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
      await http()
        .post('/auth/logout')
        .send({ refreshToken: f.tokens.refreshToken })
        .expect(204);
      await suspend.recover().expect(401);
    });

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
      await expect(
        f.post(reservePath, key).set('X-V44-Response-Loss', '1').send(terms),
      ).rejects.toHaveProperty('code', 'ECONNRESET');
      const first = await f.post(reservePath, key).send(terms).expect(200);
      const retried = await f.post(reservePath, key).send(terms).expect(200);
      expect(retried.body.intent).toMatchObject({
        intentKey: key,
        status: 'reserved',
        reservedAt: first.body.intent.reservedAt,
        expiresAt: first.body.intent.expiresAt,
      });
      expect(new Date(retried.body.intent.expiresAt).getTime() -
        new Date(retried.body.intent.reservedAt).getTime()).toBe(30 * 24 * 60 * 60 * 1000);
      const reservationCounts = await owner.query<{ intents: number; receipts: number }>(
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
        .expect(({ body }) => expect(body).toMatchObject({ code: 'IDEMPOTENCY_CONFLICT' }));
      await f
        .post(reservePath, randomUUID())
        .send(terms)
        .expect(409)
        .expect(({ body }) => expect(body).toMatchObject({ code: 'EQUIVALENT_INTENT_PENDING' }));

      const committed = await f.post('/mvp/transactions', key).send(terms).expect(201);
      await f
        .post('/mvp/transactions/receipt', key)
        .send(terms)
        .expect(200, { receipt: committed.body });
      const committedIntents = await pendingFor(f).expect(200);
      expect(committedIntents.body.intents).toContainEqual(
        expect.objectContaining({ intentKey: key, status: 'committed' }),
      );
      const committedCount = await owner.query<{ receipts: number; movements: number }>(
        `SELECT (SELECT count(*)::int FROM public.idempotency_keys WHERE user_id=$1 AND idempotency_key=$2) AS receipts,
                (SELECT count(*)::int FROM public.transactions WHERE user_id=$1 AND account_id=$3) AS movements`,
        [f.principalId, key, f.accountId],
      );
      expect(committedCount.rows[0]).toEqual({ receipts: 1, movements: 1 });
      await f
        .post('/mvp/intents/acknowledge', key)
        .send({ confirmed: true })
        .expect(200, { acknowledged: true });
      expect((await pendingFor(f).expect(200)).body.intents).not.toEqual(
        expect.arrayContaining([expect.objectContaining({ intentKey: key })]),
      );

      const closedKey = randomUUID();
      const closedTerms = { ...terms, amountMinor: 130, clientMutationId: randomUUID(), expectedRevision: '2' };
      await f.post(reservePath, closedKey).send(closedTerms).expect(200);
      await f
        .post('/mvp/intents/close', closedKey)
        .send({ confirmed: true })
        .expect(200)
        .expect(({ body }) => expect(body).toMatchObject({ status: 'closed_no_effect' }));
      await f
        .post('/mvp/transactions', closedKey)
        .send(closedTerms)
        .expect(409)
        .expect(({ body }) => expect(body).toMatchObject({ code: 'INTENT_CLOSED_NO_EFFECT' }));
      const equivalentAfterClose = randomUUID();
      await f.post(reservePath, equivalentAfterClose).send(closedTerms).expect(200);
      const closedWriteCount = await owner.query<{ count: number }>(
        'SELECT count(*)::int FROM public.idempotency_keys WHERE user_id=$1 AND idempotency_key=$2',
        [f.principalId, closedKey],
      );
      expect(closedWriteCount.rows[0].count).toBe(0);
      await f
        .post('/mvp/intents/close', closedKey)
        .send({ confirmed: true })
        .expect(200);
      await f
        .post('/mvp/intents/acknowledge', closedKey)
        .send({ confirmed: true })
        .expect(200);
      await f.post('/mvp/intents/close', equivalentAfterClose).send({ confirmed: true }).expect(200);
      await f.post('/mvp/intents/acknowledge', equivalentAfterClose).send({ confirmed: true }).expect(200);

      const raceKey = randomUUID();
      const raceTerms = { ...terms, amountMinor: 131, clientMutationId: randomUUID(), expectedRevision: '2' };
      await f.post(reservePath, raceKey).send(raceTerms).expect(200);
      const [writeResult, closeResult] = await Promise.all([
        f.post('/mvp/transactions', raceKey).send(raceTerms).then((response) => response),
        f.post('/mvp/intents/close', raceKey).send({ confirmed: true }).expect(200),
      ]);
      expect([201, 409]).toContain(writeResult.status);
      const raceOutcome = closeResult.body as { status: string; receipt: unknown };
      if (writeResult.status === 201) {
        expect(raceOutcome).toMatchObject({ status: 'committed', receipt: writeResult.body });
      } else {
        expect(writeResult.body).toMatchObject({ code: 'INTENT_CLOSED_NO_EFFECT' });
        expect(raceOutcome.status).toBe('closed_no_effect');
        await f
          .post('/mvp/transactions', raceKey)
          .send(raceTerms)
          .expect(409)
          .expect(({ body }) => expect(body).toMatchObject({ code: 'INTENT_CLOSED_NO_EFFECT' }));
      }
      const afterRace = await owner.query<{ receipts: number; movements: number }>(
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
      await owner.query('ALTER TABLE public.mvp_write_intents DISABLE TRIGGER mvp_write_intent_immutable');
      try {
        await owner.query(
          `WITH expired AS (SELECT clock_timestamp() - interval '31 days' AS reserved_at)
           UPDATE public.mvp_write_intents i
           SET reserved_at = expired.reserved_at, expires_at = expired.reserved_at + interval '720 hours'
           FROM expired WHERE i.holder = $1 AND i.intent_key = $2`,
          [f.principalId, expiringKey],
        );
      } finally {
        await owner.query('ALTER TABLE public.mvp_write_intents ENABLE TRIGGER mvp_write_intent_immutable');
      }
      await f
        .post('/mvp/transactions', expiringKey)
        .send(expiringTerms)
        .expect(409)
        .expect(({ body }) => expect(body).toMatchObject({ code: 'INTENT_RESUBMISSION_EXPIRED' }));
      await f
        .post('/mvp/intents/close', expiringKey)
        .send({ confirmed: true })
        .expect(200)
        .expect(({ body }) => expect(body).toMatchObject({ status: 'closed_no_effect' }));
      await f
        .post('/mvp/intents/acknowledge', expiringKey)
        .send({ confirmed: true })
        .expect(200);

      const orphanReceiptKey = randomUUID();
      await owner.query(
        `WITH reserved AS (SELECT clock_timestamp() AS reserved_at)
         INSERT INTO public.mvp_write_intents
           (holder, environment, intent_key, operation, target_id, request_hash, terms,
            status, reserved_at, expires_at, terminal_at)
         SELECT $1, public.lenver_contextual_environment(), $2, 'mvp.transactions.register',
           $3, $4, $5::pg_catalog.jsonb, 'committed', reserved_at,
           reserved_at + interval '720 hours', reserved_at FROM reserved`,
        [f.principalId, orphanReceiptKey, f.accountId, 'a'.repeat(64), JSON.stringify({ anomaly: true })],
      );
      await f
        .post('/mvp/intents/acknowledge', orphanReceiptKey)
        .send({ confirmed: true })
        .expect(503)
        .expect(({ body }) => expect(body).toMatchObject({ code: 'INTENT_RECEIPT_INCONCLUSIVE' }));
      await owner.query('DELETE FROM public.mvp_write_intents WHERE holder=$1 AND intent_key=$2', [
        f.principalId,
        orphanReceiptKey,
      ]);

      const staleKey = randomUUID();
      const checkTerms = {
        accountId: f.accountId,
        expectedRevision: currentRevision,
        referenceAt,
        observedMinor: '9000',
      };
      await f.post('/mvp/checks/reserve', staleKey).send(checkTerms).expect(200);
      const advancingKey = randomUUID();
      const advancingTerms = {
        ...terms,
        amountMinor: 133,
        clientMutationId: randomUUID(),
        expectedRevision: currentRevision,
      };
      await f.post(reservePath, advancingKey).send(advancingTerms).expect(200);
      await f.post('/mvp/transactions', advancingKey).send(advancingTerms).expect(201);
      await f
        .post('/mvp/checks', staleKey)
        .send(checkTerms)
        .expect(409)
        .expect(({ body }) => expect(body).toMatchObject({ code: 'STALE_REVISION' }));
      await f
        .post('/mvp/checks/reserve', randomUUID())
        .send(checkTerms)
        .expect(409)
        .expect(({ body }) => expect(body).toMatchObject({ code: 'EQUIVALENT_INTENT_PENDING' }));
      await f.post('/mvp/intents/close', staleKey).send({ confirmed: true }).expect(200);
      await f.post('/mvp/intents/acknowledge', staleKey).send({ confirmed: true }).expect(200);
      const revisedCheckKey = randomUUID();
      await f.post('/mvp/checks/reserve', revisedCheckKey).send(checkTerms).expect(200);
      await f.post('/mvp/intents/close', revisedCheckKey).send({ confirmed: true }).expect(200);
      await f.post('/mvp/intents/acknowledge', revisedCheckKey).send({ confirmed: true }).expect(200);
    });

    it('blocks admission while restore reconciliation is required', async () => {
      const f = await register();
      const key = randomUUID();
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
      await f.post('/mvp/transactions/reserve', pendingKey).send(terms).expect(200);
      await owner.query(
        'UPDATE public.lenver_environment SET reconciliation_required = true WHERE singleton',
      );
      try {
        await f
          .post('/mvp/transactions/reserve', key)
          .send(terms)
          .expect(503)
          .expect(({ body }) =>
            expect(body).toMatchObject({ code: 'RESTORE_RECONCILIATION_REQUIRED' }),
          );
        await http()
          .get('/mvp/intents/pending')
          .set('Authorization', `Bearer ${f.tokens.accessToken}`)
          .set('X-Forwarded-For', f.source)
          .expect(503)
          .expect(({ body }) =>
            expect(body).toMatchObject({ code: 'RESTORE_RECONCILIATION_REQUIRED' }),
          );
        for (const response of [
          f.post('/mvp/transactions', pendingKey).send(terms),
          f.post('/mvp/intents/close', pendingKey).send({ confirmed: true }),
          f.post('/mvp/intents/acknowledge', pendingKey).send({ confirmed: true }),
        ]) {
          await response.expect(503).expect(({ body }) =>
            expect(body).toMatchObject({ code: 'RESTORE_RECONCILIATION_REQUIRED' }),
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
  },
);
