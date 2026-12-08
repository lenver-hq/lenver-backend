import { retryDeadlockedOperation } from './deadlock-retry';

describe('retryDeadlockedOperation', () => {
  it('retries a complete operation up to three times only for PostgreSQL 40P01', async () => {
    const operation = jest
      .fn()
      .mockRejectedValueOnce({ code: '40P01' })
      .mockRejectedValueOnce({ code: '40P01' })
      .mockResolvedValue('committed');

    await expect(retryDeadlockedOperation(operation)).resolves.toBe(
      'committed',
    );
    expect(operation).toHaveBeenCalledTimes(3);
  });

  it('propagates other errors without retrying', async () => {
    const error = { code: '23514' };
    const operation = jest.fn().mockRejectedValue(error);

    await expect(retryDeadlockedOperation(operation)).rejects.toBe(error);
    expect(operation).toHaveBeenCalledTimes(1);
  });

  it('propagates a deadlock after the bounded final attempt', async () => {
    const error = { code: '40P01' };
    const operation = jest.fn().mockRejectedValue(error);

    await expect(retryDeadlockedOperation(operation)).rejects.toBe(error);
    expect(operation).toHaveBeenCalledTimes(3);
  });
});
