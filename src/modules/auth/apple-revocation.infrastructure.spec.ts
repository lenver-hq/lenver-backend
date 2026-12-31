import { AppleApiClient } from './apple-api.client';

describe('Apple refresh token revocation', () => {
  afterEach(() => jest.restoreAllMocks());

  it('POSTs once to the official endpoint with the refresh token hint and a bounded request', async () => {
    const send = jest
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(null, { status: 200 }));
    const api = new AppleApiClient();
    await expect(
      api.revokeRefreshToken(
        'fixture-refresh',
        'fixture-client',
        'fixture-secret',
      ),
    ).resolves.toBe('revoked');
    expect(send).toHaveBeenCalledTimes(1);
    const [url, options] = send.mock.calls[0];
    expect(url).toBe('https://appleid.apple.com/auth/revoke');
    expect(options).toMatchObject({
      method: 'POST',
      redirect: 'error',
      signal: expect.any(AbortSignal),
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    });
    expect(Object.fromEntries(options!.body as URLSearchParams)).toEqual({
      client_id: 'fixture-client',
      client_secret: 'fixture-secret',
      token: 'fixture-refresh',
      token_type_hint: 'refresh_token',
    });
  });

  it.each([
    [200, null, 'revoked'],
    [200, '{"error":"invalid_client"}', 'indeterminate'],
    [204, null, 'indeterminate'],
    [302, null, 'indeterminate'],
    [400, '{"error":"invalid_grant"}', 'indeterminate'],
    [401, null, 'indeterminate'],
    [429, null, 'temporary_failure'],
    [503, null, 'temporary_failure'],
  ] as const)(
    'classifies HTTP %s / %s as %s',
    async (status, body, expected) => {
      jest
        .spyOn(globalThis, 'fetch')
        .mockResolvedValue(new Response(body, { status }));
      await expect(
        new AppleApiClient().revokeRefreshToken(
          'fixture',
          'fixture',
          'fixture',
        ),
      ).resolves.toBe(expected);
    },
  );

  it('preserves ambiguity when delivery or acknowledgement cannot be established', async () => {
    jest
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error('fixture connection lost'));
    await expect(
      new AppleApiClient().revokeRefreshToken('fixture', 'fixture', 'fixture'),
    ).resolves.toBe('indeterminate');
  });
});
