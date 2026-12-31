import { timingSafeEqual } from 'node:crypto';
import { readJson } from '../../src/modules/recovery/recovery-remote-protocol';

export type HostRelayEnvironment = {
  HOST_ORIGIN: string;
  HOST_RELAY_TOKEN: string;
  HOST_CLIENT_TOKEN: string;
};

const TOKEN = /^[A-Za-z0-9_-]{43,128}$/;

function matches(actual: string | null, expected: string) {
  if (!TOKEN.test(expected)) return false;
  const supplied = Buffer.from(actual ?? '');
  const required = Buffer.from('Bearer ' + expected);
  return (
    supplied.length === required.length && timingSafeEqual(supplied, required)
  );
}

// Only a single authenticated route is forwarded to the separately hosted
// journal. The host also requires its own relay credential.
export async function relayRecoveryHost(
  request: Request,
  env: HostRelayEnvironment,
  path: '/v1/publications' | '/v1/publications/confirm',
): Promise<Response> {
  const unavailable = (status: number) =>
    Response.json(
      { code: 'RECOVERY_HOST_UNAVAILABLE' },
      { status, headers: { 'cache-control': 'no-store' } },
    );
  try {
    const origin = new URL(env.HOST_ORIGIN);
    if (
      origin.protocol !== 'https:' ||
      origin.href !== origin.origin + '/' ||
      !TOKEN.test(env.HOST_RELAY_TOKEN) ||
      env.HOST_RELAY_TOKEN === env.HOST_CLIENT_TOKEN
    )
      return unavailable(503);
    if (
      request.method !== 'POST' ||
      new URL(request.url).pathname !== path ||
      !matches(request.headers.get('authorization'), env.HOST_CLIENT_TOKEN)
    )
      return unavailable(403);
    if (request.headers.get('content-type') !== 'application/json')
      return unavailable(415);
    const body = await readJson(request, 16 * 1024);
    const response = await fetch(new URL(path, origin), {
      method: 'POST',
      redirect: 'error',
      cache: 'no-store',
      signal: AbortSignal.timeout(30_000),
      headers: {
        authorization: 'Bearer ' + env.HOST_CLIENT_TOKEN,
        'content-type': 'application/json',
        'x-lenver-recovery-relay': env.HOST_RELAY_TOKEN,
      },
      body: JSON.stringify(body),
    });
    if (response.status !== 200) {
      await response.body?.cancel();
      return unavailable(503);
    }
    return Response.json(await readJson(response, 16 * 1024), {
      headers: { 'cache-control': 'no-store' },
    });
  } catch {
    return unavailable(503);
  }
}
