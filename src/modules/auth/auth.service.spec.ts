import { ForbiddenException } from '@nestjs/common';
import { AppleAuthError } from './apple-auth.errors';
import { AuthConfig } from './auth.config';
import { AuthPrincipal } from './auth.types';
import { AuthService } from './auth.service';
import { AppleAuthenticationDto } from './dto/apple-authentication.dto';
import { recoveryWriterEvidenceStub } from '../recovery/recovery-writer-evidence.spec-helper';

const dto: AppleAuthenticationDto = {
  identityToken: 'identity-token',
  authorizationCode: 'authorization-code',
  nonce: 'n'.repeat(43),
};
const currentPrincipal = {
  userId: '10000000-0000-4000-8000-000000000001',
  authMethod: 'password' as const,
  familyId: '10000000-0000-4000-8000-000000000009',
  expiresAt: Date.now() + 900_000,
};
const exchange = {
  subject: 'apple-subject',
  refreshToken: 'apple-refresh-token',
  isPrivateEmail: false,
};

describe('AuthService Apple linking', () => {
  it.each<AuthPrincipal>([
    { userId: '10000000-0000-4000-8000-000000000001', authMethod: 'apple' },
    { userId: '10000000-0000-4000-8000-000000000001' },
  ])(
    'rejects non-password origin before consuming Apple credentials',
    async (principal) => {
      const appleTokens = { exchangeAuthorizationCode: jest.fn() };
      const cipher = {
        assertConfigured: jest.fn(),
        encrypt: jest.fn(),
      };
      const db = {
        query: jest.fn((sql: string) =>
          Promise.resolve({
            rows:
              sql.includes('identity_method_receipts') ||
              sql.includes('identity_recovery_receipts')
                ? []
                : [
                    {
                      financialAccess: true,
                      email: 'synthetic@example.test',
                      passwordVerified: true,
                      hasPassword: true,
                      hasApple: false,
                    },
                  ],
          }),
        ),
        getClient: jest.fn(),
      };
      const service = new AuthService(
        db as never,
        {} as AuthConfig,
        appleTokens as never,
        cipher as never,
        recoveryWriterEvidenceStub(),
      );

      await expect(service.linkApple(principal, dto)).rejects.toBeInstanceOf(
        ForbiddenException,
      );
      expect(appleTokens.exchangeAuthorizationCode).not.toHaveBeenCalled();
      expect(cipher.assertConfigured).not.toHaveBeenCalled();
      expect(db.getClient).not.toHaveBeenCalled();
    },
  );

  it('exchanges once and does not create a Lenver session', async () => {
    const commands: string[] = [];
    const client = {
      query: jest.fn((text: string, values?: unknown[]) => {
        if (text.includes('apply_attested_identity_command'))
          commands.push(JSON.parse(String(values?.[3]))[0][0] as string);
        if (text.includes('FROM public.lenver_session_authority'))
          return Promise.resolve({ rows: [{ financialAccess: true }] });
        if (text.includes('password_hash = $2'))
          return Promise.resolve({ rowCount: 1 });
        if (text.includes('FROM public.auth_identities'))
          return Promise.resolve({ rows: [] });
        return Promise.resolve({ rows: [] });
      }),
      release: jest.fn(),
    };
    const appleTokens = {
      exchangeAuthorizationCode: jest.fn().mockResolvedValue(exchange),
    };
    const cipher = {
      assertConfigured: jest.fn(),
      encrypt: jest.fn().mockReturnValue('v1.iv.ciphertext.tag'),
    };
    const service = new AuthService(
      {
        query: jest.fn((sql: string) =>
          Promise.resolve({
            rows:
              sql.includes('identity_method_receipts') ||
              sql.includes('identity_recovery_receipts')
                ? []
                : [
                    {
                      financialAccess: true,
                      email: 'synthetic@example.test',
                      passwordVerified: true,
                      hasPassword: true,
                      hasApple: false,
                    },
                  ],
          }),
        ),
        getClient: jest.fn().mockResolvedValue(client),
      } as never,
      {} as AuthConfig,
      appleTokens as never,
      cipher as never,
      recoveryWriterEvidenceStub(),
    );

    jest.spyOn(service, 'provePassword').mockResolvedValue('hash');
    await expect(
      service.linkApple(currentPrincipal, dto),
    ).resolves.toBeUndefined();

    expect(appleTokens.exchangeAuthorizationCode).toHaveBeenCalledTimes(1);
    expect(appleTokens.exchangeAuthorizationCode).toHaveBeenCalledWith(
      dto.identityToken,
      dto.authorizationCode,
      dto.nonce,
    );
    expect(commands).toEqual(['create_apple_identity', 'record_method']);
    expect(client.query).toHaveBeenCalledWith('COMMIT');
  });

  it.each([
    'auth_identities_provider_provider_subject_key',
    'auth_identities_user_id_provider_key',
  ])('maps only expected identity constraint %s to 409', async (constraint) => {
    const client = {
      query: jest.fn((text: string) => {
        if (text.includes('FROM public.lenver_session_authority'))
          return Promise.resolve({ rows: [{ financialAccess: true }] });
        if (text.includes('password_hash = $2'))
          return Promise.resolve({ rowCount: 1 });
        if (text.includes('FROM public.auth_identities'))
          return Promise.resolve({ rows: [] });
        if (text.includes('apply_attested_identity_command')) {
          const error = new Error('unique violation') as Error & {
            code: string;
            constraint: string;
          };
          error.code = '23505';
          error.constraint = constraint;
          return Promise.reject(error);
        }
        return Promise.resolve({ rows: [] });
      }),
      release: jest.fn(),
    };
    const service = new AuthService(
      {
        query: jest.fn((sql: string) =>
          Promise.resolve({
            rows:
              sql.includes('identity_method_receipts') ||
              sql.includes('identity_recovery_receipts')
                ? []
                : [
                    {
                      financialAccess: true,
                      email: 'synthetic@example.test',
                      passwordVerified: true,
                      hasPassword: true,
                      hasApple: false,
                    },
                  ],
          }),
        ),
        getClient: jest.fn().mockResolvedValue(client),
      } as never,
      {} as AuthConfig,
      {
        exchangeAuthorizationCode: jest.fn().mockResolvedValue(exchange),
      } as never,
      {
        assertConfigured: jest.fn(),
        encrypt: jest.fn().mockReturnValue('ciphertext'),
      } as never,
      recoveryWriterEvidenceStub(),
    );

    jest.spyOn(service, 'provePassword').mockResolvedValue('hash');
    await expect(
      service.linkApple(currentPrincipal, dto),
    ).rejects.toMatchObject({
      status: 409,
      message: 'Apple identity cannot be linked',
    });
    expect(client.query).toHaveBeenCalledWith('ROLLBACK');
  });

  it('keeps unexpected unique violations internal', async () => {
    const client = {
      query: jest.fn((text: string) => {
        if (text.includes('FROM public.lenver_session_authority'))
          return Promise.resolve({ rows: [{ financialAccess: true }] });
        if (text.includes('password_hash = $2'))
          return Promise.resolve({ rowCount: 1 });
        if (text.includes('FROM public.auth_identities'))
          return Promise.resolve({ rows: [] });
        if (text.includes('apply_attested_identity_command')) {
          const error = new Error('unique violation') as Error & {
            code: string;
            constraint: string;
          };
          error.code = '23505';
          error.constraint = 'auth_identities_pkey';
          return Promise.reject(error);
        }
        return Promise.resolve({ rows: [] });
      }),
      release: jest.fn(),
    };
    const service = new AuthService(
      {
        query: jest.fn((sql: string) =>
          Promise.resolve({
            rows:
              sql.includes('identity_method_receipts') ||
              sql.includes('identity_recovery_receipts')
                ? []
                : [
                    {
                      financialAccess: true,
                      email: 'synthetic@example.test',
                      passwordVerified: true,
                      hasPassword: true,
                      hasApple: false,
                    },
                  ],
          }),
        ),
        getClient: jest.fn().mockResolvedValue(client),
      } as never,
      {} as AuthConfig,
      {
        exchangeAuthorizationCode: jest.fn().mockResolvedValue(exchange),
      } as never,
      {
        assertConfigured: jest.fn(),
        encrypt: jest.fn().mockReturnValue('ciphertext'),
      } as never,
      recoveryWriterEvidenceStub(),
    );

    jest.spyOn(service, 'provePassword').mockResolvedValue('hash');
    await expect(
      service.linkApple(currentPrincipal, dto),
    ).rejects.toMatchObject({
      code: '23505',
      constraint: 'auth_identities_pkey',
    });
  });

  it('sanitizes Apple failures without retrying', async () => {
    const exchangeAuthorizationCode = jest
      .fn()
      .mockRejectedValue(
        new AppleAuthError('INVALID_IDENTITY_TOKEN', 'provider detail'),
      );
    const service = new AuthService(
      {
        query: jest.fn((sql: string) =>
          Promise.resolve({
            rows:
              sql.includes('identity_method_receipts') ||
              sql.includes('identity_recovery_receipts')
                ? []
                : [
                    {
                      financialAccess: true,
                      email: 'synthetic@example.test',
                      passwordVerified: true,
                      hasPassword: true,
                      hasApple: false,
                    },
                  ],
          }),
        ),
      } as never,
      {} as AuthConfig,
      { exchangeAuthorizationCode } as never,
      { assertConfigured: jest.fn() } as never,
      recoveryWriterEvidenceStub(),
    );

    jest.spyOn(service, 'provePassword').mockResolvedValue('hash');
    await expect(
      service.linkApple(currentPrincipal, dto),
    ).rejects.toMatchObject({
      status: 401,
      message: 'Invalid Apple authentication',
    });
    expect(exchangeAuthorizationCode).toHaveBeenCalledTimes(1);
  });
});
