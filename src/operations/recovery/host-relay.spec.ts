import { relayRecoveryHost } from '../../../ops/recovery-workers/host-relay';

describe('recovery host relay', () => {
  const env = {
    HOST_ORIGIN: 'https://journal.example',
    HOST_RELAY_TOKEN: 'r'.repeat(43),
    HOST_CLIENT_TOKEN: 'c'.repeat(43),
  };
  const request = (token = env.HOST_CLIENT_TOKEN, path = '/v1/publications') =>
    new Request('https://j.example' + path, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + token,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ environmentId: 'staging' }),
    });

  afterEach(() => jest.restoreAllMocks());

  it('forwards only an authenticated scoped request over HTTPS', async () => {
    const forward = jest
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(Response.json({ outcome: 'accepted' }));
    const response = await relayRecoveryHost(
      request(),
      env,
      '/v1/publications',
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ outcome: 'accepted' });
    const [url, options] = forward.mock.calls[0];
    expect(url).toEqual(new URL('https://journal.example/v1/publications'));
    expect(options?.redirect).toBe('error');
    expect(new Headers(options?.headers).get('x-lenver-recovery-relay')).toBe(
      env.HOST_RELAY_TOKEN,
    );
  });

  it('rejects wrong credentials, routes and insecure origins without forwarding', async () => {
    const forward = jest.spyOn(globalThis, 'fetch');
    expect(
      (
        await relayRecoveryHost(
          request('x'.repeat(43)),
          env,
          '/v1/publications',
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await relayRecoveryHost(
          request(undefined, '/v1/other'),
          env,
          '/v1/publications',
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await relayRecoveryHost(
          request(),
          { ...env, HOST_ORIGIN: 'http://journal.example' },
          '/v1/publications',
        )
      ).status,
    ).toBe(503);
    expect(forward).not.toHaveBeenCalled();
  });
});
