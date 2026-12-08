import { ServiceUnavailableException } from '@nestjs/common';
import type { ExecutionContext } from '@nestjs/common';
import { RecoveryAdmissionGuard } from './recovery-admission.guard';
import { RecoveryAdmissionService } from './recovery-admission';

describe('RecoveryAdmissionGuard', () => {
  it('keeps liveness and readiness probes reachable while fenced', async () => {
    const guard = new RecoveryAdmissionGuard({
      isWriterCovered: jest.fn().mockResolvedValue(false),
    } as unknown as RecoveryAdmissionService);

    await expect(guard.canActivate(context('GET', '/health'))).resolves.toBe(
      true,
    );
    await expect(guard.canActivate(context('GET', '/ready'))).resolves.toBe(
      true,
    );
  });

  it('blocks application routes when independent recovery proof is unavailable', async () => {
    const guard = new RecoveryAdmissionGuard({
      isWriterCovered: jest.fn().mockResolvedValue(false),
    } as unknown as RecoveryAdmissionService);

    await expect(
      guard.canActivate(context('POST', '/auth/login')),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
  });

  it('checks coverage for the resolved method and controller route', async () => {
    const isWriterCovered = jest
      .fn()
      .mockImplementation((writer: string) =>
        Promise.resolve(writer === 'POST /auth/login'),
      );
    const guard = new RecoveryAdmissionGuard({
      isWriterCovered,
    } as unknown as RecoveryAdmissionService);

    await expect(
      guard.canActivate(context('POST', '/login', '/auth')),
    ).resolves.toBe(true);
    await expect(
      guard.canActivate(context('POST', '/register', '/auth')),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
    expect(isWriterCovered).toHaveBeenNthCalledWith(1, 'POST /auth/login');
    expect(isWriterCovered).toHaveBeenNthCalledWith(2, 'POST /auth/register');
  });
});

function context(method: string, path: string, baseUrl = ''): ExecutionContext {
  return {
    switchToHttp: () => ({
      getRequest: () => ({
        method,
        path: `${baseUrl}${path}`,
        baseUrl,
        route: { path },
      }),
    }),
  } as unknown as ExecutionContext;
}
