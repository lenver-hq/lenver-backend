import { RecoveryEpochService } from '../recovery/recovery-epoch';
import { RecoveryAdmissionService } from '../recovery/recovery-admission';
import {
  BadRequestException,
  ForbiddenException,
  UnauthorizedException,
} from '@nestjs/common';
import { AuthController } from './auth.controller';
import { AuthGuard } from './auth.guard';
import { AuthService } from './auth.service';
import { IdentityService } from './identity.service';
import { DatabaseService } from '../../common/database/database.service';

const envNames = [
  'LENVER_SYNTHETIC_STAGING',
  'LENVER_SYNTHETIC_STAGING_EMAILS',
] as const;
const original = new Map(envNames.map((name) => [name, process.env[name]]));

describe('synthetic staging authentication boundary', () => {
  let auth: Record<string, jest.Mock>;
  let identity: Record<string, jest.Mock>;
  let controller: AuthController;

  beforeEach(() => {
    process.env.LENVER_SYNTHETIC_STAGING = '1';
    process.env.LENVER_SYNTHETIC_STAGING_EMAILS = 'test@example.test';
    auth = {
      register: jest.fn(),
      login: jest.fn().mockResolvedValue({}),
      apple: jest.fn(),
      linkApple: jest.fn(),
      unlinkApple: jest.fn(),
    };
    identity = {
      requestRecovery: jest.fn(),
      resetPassword: jest.fn(),
      changePendingEmail: jest.fn(),
      requestPasswordLink: jest.fn(),
      linkPassword: jest.fn(),
    };
    controller = new AuthController(
      auth as unknown as AuthService,
      identity as unknown as IdentityService,
    );
  });

  afterAll(() => {
    for (const [name, value] of original) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  it('rejects real and unapproved addresses across credential flows before service calls', () => {
    const credentials = {
      email: 'person@example.com',
      password: 'synthetic-test',
    };
    const request = {
      headers: {},
      principal: { userId: 'synthetic-holder' },
    } as never;
    const realEmail = {
      email: 'person@example.com',
      code: '000000',
      newPassword: 'new-test-password',
    };

    expect(() => controller.register(credentials)).toThrow(BadRequestException);
    expect(() => controller.login(credentials, request)).toThrow(
      BadRequestException,
    );
    expect(() =>
      controller.requestRecovery({ email: credentials.email } as never),
    ).toThrow(BadRequestException);
    expect(() => controller.confirmRecovery(realEmail as never)).toThrow(
      BadRequestException,
    );
    expect(() =>
      controller.changePendingEmail(request, {
        ...realEmail,
        password: 'test',
      } as never),
    ).toThrow(BadRequestException);
    expect(() =>
      controller.requestPasswordLink(request, {
        ...realEmail,
        consent: true,
      } as never),
    ).toThrow(BadRequestException);
    expect(() => controller.linkPassword(request, realEmail as never)).toThrow(
      BadRequestException,
    );
    for (const method of Object.values(auth))
      expect(method).not.toHaveBeenCalled();
    for (const method of Object.values(identity))
      expect(method).not.toHaveBeenCalled();

    expect(() =>
      controller.login(
        { email: 'other@example.test', password: 'test' },
        request,
      ),
    ).toThrow(BadRequestException);
  });

  it('blocks Apple sign-in, linking and unlinking before Apple services run', () => {
    const request = {
      headers: {},
      principal: { userId: 'synthetic-holder' },
    } as never;
    const apple = {
      identityToken: 'synthetic-token',
      authorizationCode: 'synthetic-code',
      nonce: 'synthetic-nonce',
      consent: true,
      password: 'synthetic-password',
    } as never;

    expect(() => controller.apple(apple)).toThrow(ForbiddenException);
    expect(() => controller.linkApple(apple, request)).toThrow(
      ForbiddenException,
    );
    expect(() =>
      controller.unlinkApple(request, {
        password: 'synthetic-password',
      } as never),
    ).toThrow(ForbiddenException);
    expect(auth.apple).not.toHaveBeenCalled();
    expect(auth.linkApple).not.toHaveBeenCalled();
    expect(auth.unlinkApple).not.toHaveBeenCalled();
  });

  it('enforces the same boundary inside auth services, including Apple refresh', async () => {
    const query = jest.fn().mockResolvedValue({
      rows: [
        {
          user_id: 'synthetic-holder',
          auth_identity_id: 'apple-identity',
          family_id: 'synthetic-family',
          family_expires_at: new Date(Date.now() + 60_000),
          revoked_at: null,
          expired: false,
        },
      ],
    });
    const exchangeAuthorizationCode = jest.fn();
    const service = new AuthService(
      { query } as never,
      {} as never,
      { exchangeAuthorizationCode } as never,
      { assertConfigured: jest.fn() } as never,
    );
    const apple = {
      identityToken: 'synthetic-token',
      authorizationCode: 'synthetic-code',
      nonce: 'synthetic-nonce',
    } as never;
    const principal = {
      userId: 'synthetic-holder',
      authMethod: 'password' as const,
      familyId: 'synthetic-family',
      expiresAt: Date.now() + 60_000,
    };

    await expect(
      service.register({ email: 'person@example.com', password: 'test' }),
    ).rejects.toBeInstanceOf(BadRequestException);
    await expect(
      service.login({ email: 'person@example.com', password: 'test' }),
    ).rejects.toBeInstanceOf(BadRequestException);
    await expect(service.apple(apple)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    await expect(service.linkApple(principal, apple)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    await expect(service.unlinkApple(principal, 'test')).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    await expect(service.refresh('synthetic-refresh')).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(query).toHaveBeenCalledTimes(1);
    expect(exchangeAuthorizationCode).not.toHaveBeenCalled();
  });

  it('preserves real-email login when the lane is unset and accepts the listed synthetic identity', async () => {
    delete process.env.LENVER_SYNTHETIC_STAGING;
    await expect(
      controller.login({ email: 'person@example.com', password: 'test' }, {
        headers: {},
      } as never),
    ).resolves.toEqual({});
    expect(auth.login).toHaveBeenCalledTimes(1);

    process.env.LENVER_SYNTHETIC_STAGING = '1';
    await controller.login({ email: 'test@example.test', password: 'test' }, {
      headers: {},
    } as never);
    expect(auth.login).toHaveBeenCalledTimes(2);
  });

  it('rejects real or Apple identities from an existing access-token session', async () => {
    const principal = {
      userId: 'synthetic-holder',
      familyId: 'synthetic-family',
      authMethod: 'password',
      expiresAt: Date.now() + 60_000,
    };
    const request = { headers: { authorization: 'Bearer synthetic-token' } };
    const response = { setHeader: jest.fn() };
    const context = {
      switchToHttp: () => ({
        getRequest: () => request,
        getResponse: () => response,
      }),
    } as never;
    const authService = {
      verifyAccessToken: jest.fn().mockReturnValue(principal),
      assertNotSuppressed: jest.fn(),
    } as unknown as AuthService;
    const database = {
      query: jest.fn().mockResolvedValue({
        rows: [
          {
            email: 'person@example.com',
            passwordVerified: true,
            hasPassword: true,
            hasApple: false,
            financialAccess: true,
          },
        ],
      }),
    } as unknown as DatabaseService;
    const guard = new AuthGuard(
      authService,
      database,
      {
        withCurrent: <T>(work: () => Promise<T>) => work(),
      } as RecoveryEpochService,
      { isSyntheticLaneRequested: () => false } as RecoveryAdmissionService,
    );

    await expect(guard.canActivate(context)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(authService.assertNotSuppressed).not.toHaveBeenCalled();
    (database.query as jest.Mock).mockResolvedValue({
      rows: [
        {
          email: 'test@example.test',
          passwordVerified: true,
          hasPassword: true,
          hasApple: true,
          financialAccess: true,
        },
      ],
    });
    await expect(guard.canActivate(context)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });
});
