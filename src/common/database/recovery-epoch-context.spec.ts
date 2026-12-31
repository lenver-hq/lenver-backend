import { ServiceUnavailableException } from '@nestjs/common';
import type { PoolClient } from 'pg';
import {
  beginAuthorizedTransaction,
  recoveryEpochContext,
  releaseTransactionClient,
} from './recovery-epoch-context';

const epoch = {
  epoch: '5',
  sourceGeneration: '123456789:1',
  schemaMarker: 'schema-v6b',
  replayDigest: 'a'.repeat(64),
  evidenceDigest: 'b'.repeat(64),
};

describe('authorized recovery transaction binding', () => {
  it('rolls back the transaction when epoch binding fails', async () => {
    const query = jest
      .fn<Promise<unknown>, [sql: string, params?: unknown[]]>()
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error('projection mismatch'))
      .mockResolvedValueOnce(undefined);
    const release = jest.fn();
    const client = { query, release } as unknown as PoolClient;

    await expect(
      recoveryEpochContext.run(epoch, () => beginAuthorizedTransaction(client)),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);

    expect(query.mock.calls.map(([sql]) => sql)).toEqual([
      'BEGIN',
      'SELECT public.bind_recovery_epoch($1,$2,$3,$4)',
      'ROLLBACK',
    ]);
    expect(release).not.toHaveBeenCalled();
  });

  it('leaves discard to the owner when rollback cannot confirm cleanup', async () => {
    const query = jest
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error('projection mismatch'))
      .mockRejectedValueOnce(new Error('rollback failed'));
    const release = jest.fn();
    const client = { query, release } as unknown as PoolClient;

    await expect(
      recoveryEpochContext.run(epoch, () => beginAuthorizedTransaction(client)),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);

    expect(release).not.toHaveBeenCalled();
    releaseTransactionClient(client);
    expect(release.mock.calls).toEqual([[true]]);
  });
});
