import { timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { composeRecoveryHost } from './host-composition';

const MAX_BODY = 16 * 1024;

function authorized(value: string | undefined, expected: string): boolean {
  const supplied = Buffer.from(value ?? '');
  const required = Buffer.from(expected);
  return (
    supplied.length === required.length && timingSafeEqual(supplied, required)
  );
}

function reject(response: ServerResponse, status: number) {
  response.writeHead(status, {
    'cache-control': 'no-store',
    'content-type': 'application/json',
  });
  response.end(JSON.stringify({ code: 'RECOVERY_HOST_UNAVAILABLE' }));
}

async function bodyOf(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of request) {
    const value: unknown = chunk;
    if (typeof value !== 'string' && !(value instanceof Uint8Array))
      throw new Error('Invalid recovery request body');
    const bytes = Buffer.from(value);
    length += bytes.length;
    if (length > MAX_BODY)
      throw new Error('Recovery request exceeds the limit');
    chunks.push(bytes);
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(
    Buffer.concat(chunks),
  );
}

async function main() {
  const path = process.env.LENVER_RECOVERY_HOST_CONFIG_PATH;
  if (!path) throw new Error('Recovery host configuration is required');
  const host = await composeRecoveryHost(path);
  const server = createServer(host.tls, (request, response) => {
    void (async () => {
      if (
        request.method !== 'POST' ||
        !['/v1/publications', '/v1/publications/confirm'].includes(
          request.url ?? '',
        ) ||
        !authorized(
          request.headers['x-lenver-recovery-relay'] as string | undefined,
          host.relayToken,
        )
      ) {
        reject(response, 403);
        return;
      }
      if (request.headers['content-type'] !== 'application/json') {
        reject(response, 415);
        return;
      }
      const body = await bodyOf(request);
      const forwarded = new Request('https://localhost' + request.url, {
        method: 'POST',
        headers: {
          authorization: request.headers.authorization ?? '',
          'content-type': 'application/json',
        },
        body,
      });
      const result = await host.handler(forwarded);
      response.writeHead(result.status, {
        'cache-control': 'no-store',
        'content-type': 'application/json',
      });
      response.end(await result.text());
    })().catch(() => {
      if (!response.headersSent) reject(response, 503);
      else response.destroy();
    });
  });
  server.requestTimeout = 35_000;
  server.headersTimeout = 10_000;
  server.on('close', () => host.journal.close());
  server.on('error', () => {
    process.stderr.write('Recovery host unavailable\n');
    process.exitCode = 1;
    server.close();
  });
  for (const signal of ['SIGTERM', 'SIGINT'] as const)
    process.once(signal, () => server.close());
  server.listen(host.port, '0.0.0.0');
}

if (require.main === module)
  void main().catch(() => {
    process.stderr.write('Recovery host configuration unavailable\n');
    process.exitCode = 1;
  });
