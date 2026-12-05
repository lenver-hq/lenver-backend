const { readFileSync } = require('node:fs');
const { request } = require('node:http');
const { createServer } = require('node:https');
const { join } = require('node:path');
const { randomUUID } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { ValidationPipe } = require('@nestjs/common');
const { NestFactory } = require('@nestjs/core');
const { Pool } = require('pg');
const { AppModule } = require(process.env.I4_APP_MODULE || '../../dist/app.module');

const apiPort = Number(process.env.I4_API_PORT || '55455');
const httpsPort = Number(process.env.I4_HTTPS_PORT || '55456');
const upstream = 'http://127.0.0.1:' + apiPort;
const password = 'fictional i4 password';
const pool = new Pool({ connectionString: process.env.I4_FIXTURE_DATABASE_URL });
const seededUsers = new Map();
const v44bScenario = process.env.I4_V44B_SCENARIO || 'disabled';
const v44b = {
  original: null,
  firstReservation: null,
  sameKeyAndTerms: true,
  sameReservationWindow: null,
  reserveAttempts: 0,
  writeAttempts: 0,
  receiptLookupCount: 0,
  receiptLookupMatched: false,
  closeStatus: null,
  originalWriteStatus: null,
  concurrentReceipt: null,
  lateWriteStatus: null,
};
let interrupted;
let release = false;
let replayed = false;
const dropCorrectionResponse = process.env.I4_DROP_CORRECTION_RESPONSE !== '0';

async function post(path, data, token) {
  const key = token ? randomUUID() : undefined;
  if (token) {
    const reserved = await upstreamJSON(path + '/reserve', {
      method: 'POST', token, key, body: data,
    });
    if (reserved.status !== 200 || reserved.payload?.intent?.status !== 'reserved')
      throw new Error(`Fixture reservation failed at ${path} (${reserved.status})`);
  }
  const response = await upstreamJSON(path, { method: 'POST', token, key, body: data });
  if (response.status !== 201)
    throw new Error(`Fixture setup failed at ${path} (${response.status})`);
  if (token) {
    const acknowledgement = await upstreamJSON('/mvp/intents/acknowledge', {
      method: 'POST', token, key, body: { confirmed: true },
    });
    if (acknowledgement.status !== 200 || acknowledgement.payload?.acknowledged !== true)
      throw new Error(`Fixture acknowledgement failed at ${path} (${acknowledgement.status})`);
  }
  return response.payload;
}

async function confirmRecovery(data, token) {
  const preview = await fetch(upstream + '/mvp/recovery-previews', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(data),
  });
  if (preview.status !== 200)
    throw new Error(`Fixture preview failed (${preview.status})`);
  const { revision, previewToken } = await preview.json();
  return post(
    '/mvp/recoveries',
    { ...data, expectedRevision: revision, previewToken, confirmed: true },
    token,
  );
}

async function seed(email, includeSuccessionCheck = false) {
  const { accessToken } = await post('/auth/register', { email, password });
  await pool.query(
    'UPDATE public.users SET email_verified_at = now() WHERE email = $1',
    [email],
  );
  const { account } = await post(
    '/mvp/account',
    {
      coverageStart: '2026-11-14T12:00:00Z',
      baseMinor: '90000',
      referenceZone: 'America/Sao_Paulo',
    },
    accessToken,
  );
  const accountId = account.id;
  const referenceAt = '2026-11-18T12:00:00Z';
  async function expense(
    amountMinor,
    occurredAt,
    description,
    expectedRevision,
  ) {
    await post(
      '/mvp/transactions',
      {
        accountId,
        amountMinor,
        occurredAt,
        description,
        type: 'expense',
        currency: 'BRL',
        expectedRevision,
        clientMutationId: randomUUID(),
      },
      accessToken,
    );
  }
  await expense(5500, '2026-11-18T10:00:00Z', 'Despesa anterior', '1');
  const check = await post(
    '/mvp/checks',
    { accountId, observedMinor: '80000', referenceAt, expectedRevision: '2' },
    accessToken,
  );
  await expense(1800, '2026-11-18T12:10:00Z', 'Café depois do corte', '3');
  const recovery = {
    accountId,
    checkId: check.id,
    action: 'create',
    evidence: 'Comprovante fictício',
  };
  await confirmRecovery(
    {
      ...recovery,
      amountMinor: '2500',
      day: '2026-11-15',
      occurredAt: '2026-11-15T15:00:00Z',
      description: 'Padaria I4',
    },
    accessToken,
  );
  await confirmRecovery(
    {
      ...recovery,
      amountMinor: '2000',
      day: '2026-11-16',
      occurredAt: '2026-11-16T15:00:00Z',
      description: 'Despesa duplicada I4',
    },
    accessToken,
  );
  if (includeSuccessionCheck) {
    // Independent 11:00 observation. Invalidating the duplicate makes this cut coincide at R$ 802,00.
    await post(
      '/mvp/checks',
      {
        accountId,
        observedMinor: '80200',
        referenceAt: '2026-11-18T14:00:00Z',
        expectedRevision: '6',
      },
      accessToken,
    );
  }
  const { rows: [user] } = await pool.query(
    'SELECT id::pg_catalog.text AS id FROM public.users WHERE email = $1',
    [email],
  );
  const seeded = { accessToken, principalId: user.id, accountId };
  seededUsers.set(email, seeded);
  return seeded;
}

async function upstreamJSON(path, { method = 'GET', token, key, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (key) headers['Idempotency-Key'] = key;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(upstream + path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let payload = null;
  try {
    payload = text ? JSON.parse(text) : null;
  } catch {}
  return { status: response.status, payload };
}

async function createConcurrentRevision(authorization, originalTerms) {
  const token = String(authorization || '').replace(/^Bearer\s+/i, '');
  if (!token) throw new Error('The V4.4B revision fixture requires the authenticated test request');
  const latest = await upstreamJSON('/mvp/account/' + originalTerms.accountId, { token });
  if (latest.status !== 200 || !latest.payload?.revision)
    throw new Error('The V4.4B revision fixture could not read the account');
  const key = randomUUID();
  const terms = {
    ...originalTerms,
    amountMinor: '50',
    description: 'Concorrência V4.4B',
    expectedRevision: latest.payload.revision,
    clientMutationId: randomUUID(),
  };
  const reserved = await upstreamJSON('/mvp/transactions/reserve', {
    method: 'POST', token, key, body: terms,
  });
  if (reserved.status !== 200 || reserved.payload?.intent?.status !== 'reserved')
    throw new Error('The V4.4B concurrent reservation failed');
  const committed = await upstreamJSON('/mvp/transactions', {
    method: 'POST', token, key, body: terms,
  });
  if (committed.status !== 201)
    throw new Error('The V4.4B concurrent transaction failed');
  v44b.concurrentReceipt = committed.payload;
}

async function readV44BState(holder) {
  const email = holder === 'b' ? 'i4-b@example.test' : 'i4-a@example.test';
  const user = seededUsers.get(email);
  if (!user) throw new Error('The requested synthetic holder is not seeded');
  const [account, pending] = await Promise.all([
    upstreamJSON('/mvp/account/' + user.accountId, { token: user.accessToken }),
    upstreamJSON('/mvp/intents/pending', { token: user.accessToken }),
  ]);
  if (account.status !== 200 || pending.status !== 200)
    throw new Error('The V4.4B fixture could not read authenticated state');
  const { rows: [{ authority_id: environment }] } = await pool.query(
    'SELECT authority_id FROM public.lenver_environment WHERE singleton',
  );
  const result = await pool.query(
    'SELECT holder::pg_catalog.text AS holder, environment::pg_catalog.text AS environment, ' +
      'intent_key::pg_catalog.text AS "intentKey", operation, ' +
      'target_id::pg_catalog.text AS "targetId", terms, status, ' +
      'reserved_at AS "reservedAt", expires_at AS "expiresAt", ' +
      'terminal_at AS "terminalAt", acknowledged_at AS "acknowledgedAt" ' +
      'FROM public.mvp_write_intents ' +
      'WHERE holder = $1 AND terms->>\'description\' LIKE $2 ' +
      'ORDER BY reserved_at, intent_key',
    [user.principalId, '%V4.4B%'],
  );
  const intentRows = [];
  for (const intent of result.rows) {
    const stored = await pool.query(
      'SELECT response FROM public.idempotency_keys ' +
        'WHERE user_id = $1 AND idempotency_key = $2',
      [user.principalId, intent.intentKey],
    );
    const receipt = stored.rows[0]?.response || null;
    let movementCount = 0;
    if (receipt?.id) {
      const movement = await pool.query(
        'SELECT count(*)::int AS count FROM public.transactions ' +
          'WHERE user_id = $1 AND account_id = $2 AND id = $3',
        [user.principalId, intent.targetId, receipt.id],
      );
      movementCount = movement.rows[0].count;
    }
    intentRows.push({
      ...intent,
      receipt,
      receiptCount: stored.rowCount,
      movementCount,
    });
  }
  return {
    principalId: account.payload.principalId,
    environment,
    accountId: account.payload.account?.id || user.accountId,
    balanceMinor: account.payload.balanceMinor,
    revision: account.payload.revision,
    pendingIntentKeys: (pending.payload.intents || []).map((intent) => intent.intentKey),
    intentRows,
    fixture: {
      scenario: v44bScenario,
      capturedIntentKey: v44b.original?.key || null,
      reserveAttempts: v44b.reserveAttempts,
      writeAttempts: v44b.writeAttempts,
      receiptLookupCount: v44b.receiptLookupCount,
      receiptLookupMatched: v44b.receiptLookupMatched,
      sameKeyAndTerms: v44b.sameKeyAndTerms,
      sameReservationWindow: v44b.sameReservationWindow,
      closeStatus: v44b.closeStatus,
      originalWriteStatus: v44b.originalWriteStatus,
      concurrentReceipt: v44b.concurrentReceipt,
      lateWriteStatus: v44b.lateWriteStatus,
    },
  };
}

function matchesOriginal(path, incoming, body) {
  if (v44bScenario === 'disabled') return false;
  if (!['/mvp/transactions/reserve', '/mvp/transactions', '/mvp/transactions/receipt'].includes(path))
    return false;
  const key = incoming.headers['idempotency-key']?.toLowerCase();
  if (!v44b.original && path === '/mvp/transactions/reserve' && key) {
    v44b.original = {
      key,
      body,
      authorization: incoming.headers.authorization,
    };
  }
  if (!v44b.original || key !== v44b.original.key) return false;
  v44b.sameKeyAndTerms = v44b.sameKeyAndTerms && v44b.original.body.equals(body);
  return true;
}

async function attemptLateWrite() {
  if (!v44b.original) throw new Error('No V4.4B intent is available for the late-write check');
  const response = await upstreamJSON('/mvp/transactions', {
    method: 'POST',
    token: String(v44b.original.authorization || '').replace(/^Bearer\s+/i, ''),
    key: v44b.original.key,
    body: JSON.parse(v44b.original.body.toString('utf8')),
  });
  v44b.lateWriteStatus = response.status;
  return response;
}

function jsonResponse(outgoing, status, payload) {
  outgoing.writeHead(status, { 'Content-Type': 'application/json' })
    .end(JSON.stringify(payload));
}

function proxyAPI(incoming, outgoing) {
  const pathname = new URL(incoming.url, 'https://localhost').pathname;
  const chunks = [];
  incoming.on('data', (chunk) => chunks.push(chunk));
  incoming.on('end', () => {
    const body = Buffer.concat(chunks);
    const originalRequest = matchesOriginal(pathname, incoming, body);
    const originalKey = v44b.original &&
      incoming.headers['idempotency-key']?.toLowerCase() === v44b.original.key;
    if (originalRequest) {
      if (pathname === '/mvp/transactions/reserve') v44b.reserveAttempts += 1;
      if (pathname === '/mvp/transactions') v44b.writeAttempts += 1;
      if (pathname === '/mvp/transactions/receipt') v44b.receiptLookupCount += 1;
    }
    const proxied = request(
      upstream + incoming.url,
      { method: incoming.method, headers: incoming.headers },
      (reply) => {
        const parts = [];
        reply.on('data', (part) => parts.push(part));
        reply.on('end', () => {
          const response = Buffer.concat(parts);
          void (async () => {
            if (originalRequest && pathname === '/mvp/transactions/reserve' && reply.statusCode === 200) {
              const reservation = JSON.parse(response).intent;
              if (!v44b.firstReservation) {
                v44b.firstReservation = reservation;
              } else {
                v44b.sameReservationWindow =
                  v44b.sameReservationWindow !== false &&
                  v44b.firstReservation.reservedAt === reservation.reservedAt &&
                  v44b.firstReservation.expiresAt === reservation.expiresAt;
              }
              if (v44bScenario === 'reserve-loss' && v44b.reserveAttempts === 1) {
                console.log('I4 V4.4B reservation committed; HTTPS response intentionally dropped');
                return incoming.socket.destroy();
              }
              if (v44bScenario === 'stale-revision' && v44b.reserveAttempts === 1) {
                await createConcurrentRevision(
                  incoming.headers.authorization,
                  JSON.parse(body.toString('utf8')),
                );
              }
            }
            if (originalRequest && pathname === '/mvp/transactions' && reply.statusCode >= 400)
              v44b.originalWriteStatus = reply.statusCode;
            if (
              originalRequest && v44bScenario === 'commit-loss' &&
              pathname === '/mvp/transactions' && reply.statusCode === 201 &&
              v44b.writeAttempts === 1
            ) {
              console.log('I4 V4.4B transaction committed; HTTPS response intentionally dropped');
              return incoming.socket.destroy();
            }
            if (originalRequest && pathname === '/mvp/transactions/receipt') {
              try {
                v44b.receiptLookupMatched =
                  JSON.parse(response).receipt !== undefined && v44b.sameKeyAndTerms;
              } catch {}
            }
            if (originalKey && pathname === '/mvp/intents/close' && reply.statusCode === 200)
              v44b.closeStatus = JSON.parse(response).status;

            if (
              dropCorrectionResponse && incoming.method === 'POST' &&
              incoming.url === '/mvp/audited-changes' &&
              reply.statusCode === 201 &&
              JSON.parse(body).action === 'correct'
            ) {
              const key = incoming.headers['idempotency-key'];
              const receipt = JSON.parse(response);
              if (!interrupted) {
                interrupted = { key, body, receipt };
                console.log('I4 correction committed; HTTPS response intentionally dropped');
                return incoming.socket.destroy();
              }
              return outgoing.writeHead(500).end();
            }
            if (
              interrupted && incoming.method === 'POST' &&
              incoming.url === '/mvp/audited-changes/receipt' &&
              reply.statusCode === 200
            ) {
              const lookup = JSON.parse(response).receipt;
              if (
                !release || incoming.headers['idempotency-key'] !== interrupted.key ||
                !interrupted.body.equals(body) ||
                !isDeepStrictEqual(interrupted.receipt, lookup)
              ) return outgoing.writeHead(500).end();
              replayed = true;
              console.log('I4 original receipt recovered with the same key and frozen terms');
            }
            outgoing.writeHead(reply.statusCode, reply.headers).end(response);
          })().catch((error) => {
            console.error(error.message);
            if (!outgoing.headersSent) outgoing.writeHead(502).end();
            else outgoing.end();
          });
        });
      },
    );
    proxied.on('error', () => outgoing.writeHead(502).end());
    proxied.end(body);
  });
}

async function main() {
  const db = new URL(process.env.I4_FIXTURE_DATABASE_URL);
  const tls = process.env.I4_TLS_DIR;
  if (
    db.protocol !== 'postgresql:' ||
    !['127.0.0.1', 'localhost'].includes(db.hostname) ||
    !db.pathname.endsWith('_test') ||
    !tls
  ) {
    throw new Error('Use a loopback test database and local TLS files');
  }
  if (!['disabled', 'reserve-loss', 'commit-loss', 'stale-revision'].includes(v44bScenario))
    throw new Error('Unknown I4_V44B_SCENARIO');

  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
    }),
  );
  app.enableShutdownHooks();
  await app.listen(apiPort, '127.0.0.1');
  if (process.env.I4_SEED === '1') {
    await seed('i4-a@example.test');
    await seed('i4-b@example.test', process.env.I4_V42B_SUCCESSION === '1');
  }
  if (process.env.I4_SEED === 'existing') {
    for (const email of ['i4-a@example.test', 'i4-b@example.test']) {
      const login = await upstreamJSON('/auth/login', {
        method: 'POST', body: { email, password },
      });
      const accessToken = login.payload?.accessToken;
      if (login.status !== 200 || !accessToken)
        throw new Error(`Fixture login failed (${login.status})`);
      const account = await upstreamJSON('/mvp/account', { token: accessToken });
      if (account.status !== 200 || !account.payload?.account?.id)
        throw new Error(`Fixture account read failed (${account.status})`);
      seededUsers.set(email, {
        accessToken, principalId: account.payload.principalId, accountId: account.payload.account.id,
      });
    }
  }

  const tlsOptions = {
    key: readFileSync(join(tls, 'localhost.key')),
    cert: readFileSync(join(tls, 'localhost.pem')),
  };
  const server = createServer(tlsOptions, (incoming, outgoing) => {
    const url = new URL(incoming.url, 'https://localhost');
    if (incoming.method === 'POST' && url.pathname === '/__i4/release') {
      release = true;
      return outgoing.writeHead(204).end();
    }
    if (incoming.method === 'GET' && url.pathname === '/__i4/replay') {
      return outgoing.writeHead(200)
        .end(replayed ? 'verified' : interrupted ? 'interrupted' : 'pending');
    }
    if (incoming.method === 'GET' && url.pathname === '/__i4/v44b/state') {
      void readV44BState(url.searchParams.get('holder') || 'a')
        .then((state) => jsonResponse(outgoing, 200, state))
        .catch((error) => jsonResponse(outgoing, 500, { error: error.message }));
      return;
    }
    if (incoming.method === 'POST' && url.pathname === '/__i4/v44b/late-write') {
      void attemptLateWrite()
        .then((result) => jsonResponse(outgoing, 200, result))
        .catch((error) => jsonResponse(outgoing, 500, { error: error.message }));
      return;
    }
    proxyAPI(incoming, outgoing);
  });
  server.listen(httpsPort, '127.0.0.1', () => console.log('I4 HTTPS fixture ready'));
}

main().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
