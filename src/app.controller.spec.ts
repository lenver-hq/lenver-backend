import { ServiceUnavailableException } from '@nestjs/common';
import { DatabaseService } from './common/database/database.service';
import { AppController } from './app.controller';
import { RecoveryAdmissionService } from './modules/recovery/recovery-admission';

describe('AppController', () => {
  it('keeps liveness independent from database readiness', async () => {
    const database = {
      queryWithTimeout: jest
        .fn()
        .mockRejectedValue(new Error('database unavailable')),
    } as unknown as DatabaseService;
    const controller = new AppController(database, closedRecoveryAdmission());

    expect(controller.getServiceStatus()).toEqual({
      name: 'lenver-api',
      status: 'running',
    });
    expect(controller.getHealth()).toEqual({ status: 'dq014-invalid' });
    await expect(controller.getReadiness()).rejects.toBeInstanceOf(
      ServiceUnavailableException,
    );
  });

  it('reports ready only for the compatible database schema', async () => {
    const queryWithTimeout = jest.fn().mockResolvedValue({
      rows: [{ version: '20261205_v6a_coordinated_deletion' }],
    });
    const database = { queryWithTimeout } as unknown as DatabaseService;
    const controller = new AppController(database, openRecoveryAdmission());

    await expect(controller.getReadiness()).resolves.toEqual({
      status: 'ready',
    });
    expect(queryWithTimeout).toHaveBeenCalledWith(
      'SELECT version FROM public.lenver_schema_version WHERE singleton = true',
      1_500,
    );
  });

  it.each([
    { rows: [] },
    { rows: [{ version: '20261127_v1_method_receipts' }] },
    new Error('database details must not escape'),
  ])(
    'returns a generic unavailable response for incompatible readiness',
    async (result) => {
      const database = {
        queryWithTimeout: jest
          .fn()
          .mockImplementation(() =>
            result instanceof Error
              ? Promise.reject(result)
              : Promise.resolve(result),
          ),
      } as unknown as DatabaseService;
      const controller = new AppController(database, openRecoveryAdmission());

      await expect(controller.getReadiness()).rejects.toMatchObject({
        status: 503,
        response: { status: 'not_ready' },
      });
    },
  );
});

function closedRecoveryAdmission(): RecoveryAdmissionService {
  return {
    isOpen: jest.fn().mockResolvedValue(false),
  } as unknown as RecoveryAdmissionService;
}

function openRecoveryAdmission(): RecoveryAdmissionService {
  return {
    isOpen: jest.fn().mockResolvedValue(true),
  } as unknown as RecoveryAdmissionService;
}
