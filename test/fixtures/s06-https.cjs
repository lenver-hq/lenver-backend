const { randomUUID } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { request } = require('node:http');
const { createServer } = require('node:https');
const { join } = require('node:path');
const { ValidationPipe } = require('@nestjs/common');
const { NestFactory } = require('@nestjs/core');
const { Pool } = require('pg');

async function main() {
  const databaseNames = [
    'S06_FIXTURE_DATABASE_URL', 'DATABASE_URL',
    'IDENTITY_DATABASE_URL', 'PROOF_ISSUER_DATABASE_URL',
  ];
  for (const name of databaseNames) {
    const url = new URL(process.env[name]);
    if (url.protocol !== 'postgresql:' || url.hostname !== 'localhost' ||
        url.pathname !== '/s06_ios_test' ||
        !/^\/private\/tmp\/lenver-s06-residual\.[a-z0-9]+\/socket$/i.test(url.searchParams.get('host') ?? '')) {
      throw new Error('S06 requires the disposable local fixture database');
    }
  }
  if (process.env.LENVER_LEGACY_ADOPTION_ENABLED !== '1' || process.env.NODE_ENV !== 'test') {
    throw new Error('S06 requires a test process with fixture adoption enabled');
  }
  const { AppModule } = require(process.env.S06_APP_MODULE);
  const app = await NestFactory.create(AppModule, { logger: false });
  app.useGlobalPipes(new ValidationPipe({
    whitelist: true, forbidNonWhitelisted: true, transform: true,
  }));
  await app.listen(0, '127.0.0.1');
  const upstream = await app.getUrl();
  const owner = new Pool({ connectionString: process.env.S06_FIXTURE_DATABASE_URL });
  const email = 's06@example.test';
  const password = 'fictional s06 password';
  async function post(path, body, expected, token, key) {
    const response = await fetch(upstream + path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(key ? { 'Idempotency-Key': key } : {}),
      },
      body: JSON.stringify(body),
    });
    if (response.status !== expected) throw new Error(`Fixture setup: ${path} returned ${response.status}`);
    return response.json();
  }
  if (process.env.S06_POST_ADOPTION_FIXTURE === '1') {
    const { accessToken } = await post('/auth/login', { email, password }, 200);
    const { rows: intents } = await owner.query(
      `SELECT i.intent_key, i.terms, i.status, i.acknowledged_at
       FROM mvp_write_intents i JOIN users u ON u.id = i.holder
       WHERE u.email = $1 AND i.operation = 'mvp.account.open' AND i.target_id IS NULL`,
      [email],
    );
    if (intents.length !== 1 || intents[0].status !== 'committed' || !intents[0].acknowledged_at) {
      throw new Error('S06 post-adoption fixture must contain one acknowledged adoption');
    }
    const lookup = await post(
      '/mvp/account/receipt', intents[0].terms, 200, accessToken, intents[0].intent_key,
    );
    if (lookup.receipt?.balanceMinor !== '82700' || lookup.receipt.revision !== '1') {
      throw new Error('S06 post-adoption fixture receipt must resolve to revision 1 / BRL 82700');
    }
    process.stdout.write('S06 post-adoption fixture verified: acknowledged receipt, BRL 82700\n');
  } else {
    await post('/auth/register', { email, password }, 201);
    await owner.query('UPDATE users SET email_verified_at = now() WHERE email = $1', [email]);
    const { accessToken } = await post('/auth/login', { email, password }, 200);
    const account = await post('/accounts', { name: 'Conta legada S06', currency: 'BRL' }, 201, accessToken, randomUUID());
    for (const [amountMinor, occurredAt, description] of [
      [5500, '2026-11-14T12:00:00Z', 'Despesa anterior à cobertura'],
      [1800, '2026-11-18T12:00:00Z', 'Café depois do início'],
    ]) {
      const body = {
        accountId: account.id, type: 'expense', amountMinor, currency: 'BRL',
        occurredAt, description, clientMutationId: randomUUID(),
      };
      const key = randomUUID();
      await post('/transactions/reserve', body, 200, accessToken, key);
      await post('/transactions', body, 201, accessToken, key);
    }
  }
  await owner.end();

  let confirmationAttempts = 0;
  const tls = process.env.S06_TLS_DIR;
  const server = createServer({
    key: readFileSync(join(tls, 'localhost.key')),
    cert: readFileSync(join(tls, 'localhost.pem')),
  }, (incoming, outgoing) => {
    if (incoming.method === 'GET' && incoming.url === '/__s06/ready') {
      outgoing.writeHead(204).end();
      return;
    }
    const route = incoming.url;
    const isConfirmation = incoming.method === 'POST' && route === '/mvp/account';
    const attempt = isConfirmation ? ++confirmationAttempts : 0;
    const upstreamRequest = request(upstream + route, {
      method: incoming.method, headers: incoming.headers,
    }, response => {
      if (isConfirmation || (incoming.method === 'POST' && route === '/mvp/account/receipt')) {
        process.stdout.write(`${route} HTTP ${response.statusCode} attempt ${attempt}\n`);
      }
      if (attempt === 1 && response.statusCode === 201) {
        response.resume();
        incoming.socket.destroy();
        return;
      }
      outgoing.writeHead(response.statusCode, response.headers);
      response.pipe(outgoing);
    });
    upstreamRequest.on('error', () => outgoing.destroy());
    incoming.pipe(upstreamRequest);
  });
  server.listen(55469, '127.0.0.1', () => process.stdout.write('S06 ready\n'));
}

main().catch(error => {
  process.stderr.write(`${error.message}\n`);
  process.exit(1);
});
