import { InternalServerErrorException } from '@nestjs/common';
import { createHash } from 'crypto';
import { AuthService } from './auth.service';
import { AuthConfig } from './auth.config';
import { AppleAuthError, AppleAuthErrorCode } from './apple-auth.errors';
import { recoveryWriterEvidenceStub } from '../recovery/recovery-writer-evidence.spec-helper';

const identityId = '10000000-0000-4000-8000-000000000002';
const ciphertext = 'ciphertext-sentinel';

function command([sql, values]: [string, unknown[]?]): string | undefined {
  if (sql.includes('apply_attested_identity_command'))
    return JSON.parse(String(values?.[3]))[0][0] as string;
}

function fixture(apple = true, validationDue = true) {
  const identity = {
    id: identityId,
    provider_subject: 'subject',
    validation_due: validationDue,
    provider_refresh_token_ciphertext: ciphertext,
    revoked_at: null as Date | null,
  };
  const session = {
    user_id: '10000000-0000-4000-8000-000000000001',
    auth_identity_id: apple ? identityId : null,
    family_id: '10000000-0000-4000-8000-000000000003',
    family_expires_at: new Date('2099-01-01'),
    revoked_at: null as Date | null,
  };
  const query = jest.fn((sql: string, _values?: unknown[]): Promise<{ rows: unknown[] }> => {
    if (sql.includes('FROM public.auth_identities'))
      return Promise.resolve({ rows: [identity] });
    if (sql.includes('FROM public.refresh_sessions'))
      return Promise.resolve({ rows: [session] });
    return Promise.resolve({ rows: [], rowCount: 1 });
  });
  const release = jest.fn();
  const validateRefreshToken = jest
    .fn<Promise<void>, [string, string]>()
    .mockResolvedValue();
  const decrypt = jest.fn().mockReturnValue('provider-token-sentinel');
  const service = new AuthService(
    {
      query,
      getClient: jest.fn().mockResolvedValue({ query, release }),
    } as never,
    {
      jwtSecret: 'unit-secret',
      jwtIssuer: 'test',
      jwtAudience: 'test',
      accessTokenSeconds: 900,
    } as AuthConfig,
    { validateRefreshToken } as never,
    { decrypt } as never,
    recoveryWriterEvidenceStub(),
  );
  return {
    service,
    identity,
    session,
    query,
    release,
    validateRefreshToken,
    decrypt,
  };
}

describe('Apple refresh decisions and transaction cleanup', () => {
  afterEach(() => jest.restoreAllMocks());

  it.each([false, true])(
    'does not contact Apple for password or a fresh identity (apple=%s)',
    async (apple) => {
      const f = fixture(apple, false);
      const response = await f.service.refresh('fintech-token');
      expect(response.expiresIn).toBe(900);
      expect(f.decrypt).not.toHaveBeenCalled();
      expect(f.validateRefreshToken).not.toHaveBeenCalled();
      const claims = f.service.verifyAccessToken(response.accessToken);
      expect(claims.authMethod).toBe(apple ? 'apple' : 'password');
      if (!apple)
        expect(
          f.query.mock.calls.some(([sql]) => sql.includes('auth_identities')),
        ).toBe(false);
    },
  );

  it('uses the database decision even when the Node clock differs, updating success before rotation', async () => {
    jest.spyOn(Date, 'now').mockReturnValue(0);
    const f = fixture();
    await f.service.refresh('fintech-token');
    expect(f.validateRefreshToken).toHaveBeenCalledWith(
      'provider-token-sentinel',
      'subject',
    );
    const sql = f.query.mock.calls.map(([statement]) => statement);
    const success = f.query.mock.calls.findIndex(
      (call) => command(call) === 'confirm_apple_validation',
    );
    expect(success).toBeGreaterThan(
      sql.findIndex((s) => s.includes('AS validation_due')),
    );
    expect(success).toBeLessThan(
      f.query.mock.calls.findIndex((call) => command(call) === 'issue_session'),
    );
    expect(sql.indexOf('COMMIT')).toBeGreaterThan(success);
    expect(f.validateRefreshToken.mock.invocationCallOrder[0]).toBeLessThan(
      f.query.mock.invocationCallOrder[sql.indexOf('BEGIN')],
    );
    expect(
      sql.findIndex((statement) =>
        statement.includes('public.lenver_lock_holder'),
      ),
    ).toBeLessThan(success);
  });

  it.each<AppleAuthErrorCode>([
    'APPLE_TOKEN_API_UNAVAILABLE',
    'INVALID_APPLE_CONFIGURATION',
    'INVALID_APPLE_TOKEN_RESPONSE',
    'INVALID_IDENTITY_TOKEN',
    'APPLE_TOKEN_REQUEST_REJECTED',
  ])('fails closed without writes for %s', async (code) => {
    const f = fixture();
    f.validateRefreshToken.mockRejectedValue(
      new AppleAuthError(code, 'secret-provider-detail'),
    );
    await expect(f.service.refresh('fintech-token')).rejects.toMatchObject({
      status: 503,
      message: 'Apple authentication is temporarily unavailable',
    });
    expect(
      f.query.mock.calls.some((call) => command(call) !== undefined),
    ).toBe(false);
    expect(f.query).not.toHaveBeenCalledWith('BEGIN');
    expect(f.release).not.toHaveBeenCalled();
  });

  it('sanitizes cipher failure before Apple and leaves the session untouched', async () => {
    const f = fixture();
    f.decrypt.mockImplementation(() => {
      throw new Error('key-and-token-sentinel');
    });
    await expect(f.service.refresh('fintech-token')).rejects.toMatchObject({
      status: 503,
      message: 'Apple authentication is temporarily unavailable',
    });
    expect(f.validateRefreshToken).not.toHaveBeenCalled();
    expect(
      f.query.mock.calls.some((call) => command(call) !== undefined),
    ).toBe(false);
  });

  it('commits only selective revocation before returning 401 for invalid_grant', async () => {
    const f = fixture();
    f.validateRefreshToken.mockRejectedValue(
      new AppleAuthError('APPLE_REFRESH_TOKEN_REJECTED', 'secret'),
    );
    await expect(f.service.refresh('fintech-token')).rejects.toMatchObject({
      status: 401,
      message: 'Invalid refresh token',
    });
    expect(f.query.mock.calls.map(command).filter(Boolean)).toEqual([
      'revoke_apple_identity', 'record_witness',
    ]);
    expect(f.query.mock.calls.at(-1)?.[0]).toBe('COMMIT');
  });

  it('rejects an already revoked identity without contacting Apple', async () => {
    const f = fixture();
    f.identity.revoked_at = new Date();
    await expect(f.service.refresh('fintech-token')).rejects.toMatchObject({
      status: 401,
    });
    expect(f.validateRefreshToken).not.toHaveBeenCalled();
    expect(f.query).toHaveBeenCalledWith('COMMIT');
  });

  it('backs off until exactly 60s, then permits the same refresh token', async () => {
    const now = jest.spyOn(Date, 'now').mockReturnValue(1_000);
    const f = fixture();
    f.validateRefreshToken.mockRejectedValueOnce(
      new Error('secret-network-detail'),
    );
    await expect(f.service.refresh('same-token')).rejects.toMatchObject({
      status: 503,
    });
    now.mockReturnValue(60_999);
    await expect(f.service.refresh('same-token')).rejects.toMatchObject({
      status: 503,
    });
    expect(f.validateRefreshToken).toHaveBeenCalledTimes(1);
    now.mockReturnValue(61_000);
    await expect(f.service.refresh('same-token')).resolves.toMatchObject({
      expiresIn: 900,
    });
    expect(f.validateRefreshToken).toHaveBeenCalledTimes(2);
  });

  it('bounds backoff storage, evicts oldest insertion, and removes expired entries', async () => {
    const now = jest.spyOn(Date, 'now').mockReturnValue(1_000);
    const f = fixture();
    // Seed capacity without making 10,000 unrelated authentication requests.
    const entries = f.service['appleValidationBackoff'];
    for (let i = 0; i < 10_000; i++)
      entries.set(`identity-fingerprint-${i}`, 61_000);
    f.validateRefreshToken.mockRejectedValue(new Error('secret'));
    await expect(f.service.refresh('same-token')).rejects.toMatchObject({
      status: 503,
    });
    expect(entries.size).toBe(10_000);
    expect(entries.has('identity-fingerprint-0')).toBe(false);
    expect(
      entries.get(
        `${identityId}:${createHash('sha256').update(ciphertext).digest('hex')}`,
      ),
    ).toBe(61_000);
    expect(JSON.stringify([...entries])).not.toContain(ciphertext);
    now.mockReturnValue(61_000);
    f.validateRefreshToken.mockResolvedValue();
    await f.service.refresh('same-token');
    expect(entries.size).toBe(0);
  });

  it.each([false, true])(
    'sanitizes failed revocation commit, cleans up and releases (rollback fails=%s)',
    async (rollbackFails) => {
      const f = fixture();
      f.validateRefreshToken.mockRejectedValue(
        new AppleAuthError('APPLE_REFRESH_TOKEN_REJECTED', 'secret'),
      );
      const execute = f.query.getMockImplementation()!;
      f.query.mockImplementation((sql: string, values?: unknown[]) => {
        if (sql === 'COMMIT' || (sql === 'ROLLBACK' && rollbackFails))
          return Promise.reject(new Error('postgres-secret-detail'));
        return execute(sql, values);
      });
      await expect(f.service.refresh('fintech-token')).rejects.toBeInstanceOf(
        InternalServerErrorException,
      );
      expect(f.query).toHaveBeenCalledWith('ROLLBACK');
      expect(f.release).toHaveBeenCalledWith(rollbackFails ? true : undefined);
    },
  );
});
