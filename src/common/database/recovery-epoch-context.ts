import { ServiceUnavailableException } from '@nestjs/common';
import { AsyncLocalStorage } from 'node:async_hooks';
import type { PoolClient } from 'pg';

export interface RecoveryEpoch {
  epoch: string;
  sourceGeneration: string;
  schemaMarker: string;
  replayDigest: string;
  evidenceDigest: string;
  fenceRevision?: string;
  fenceLeaseId?: string;
  fenceActive?: () => boolean;
  restoreId?: string;
  recoveryBindingDigest?: string;
  reconciliationDigest?: string;
  reopenReadbackDigest?: string;
  sealSequence?: number;
}

export const recoveryEpochContext = new AsyncLocalStorage<RecoveryEpoch>();

export async function beginAuthorizedTransaction(
  client: PoolClient,
  begin: 'BEGIN' | 'BEGIN ISOLATION LEVEL READ COMMITTED' = 'BEGIN',
) {
  assertRecoveryFenceActive();
  await client.query(begin);
  const current = recoveryEpochContext.getStore();
  if (current) {
    try {
      await client.query('SELECT public.bind_recovery_epoch($1,$2,$3,$4)', [
        current.epoch,
        current.sourceGeneration,
        current.schemaMarker,
        current.replayDigest,
      ]);
    } catch {
      try {
        await client.query('ROLLBACK');
      } catch {
        // A connection with unknown transaction state must never return to the pool.
        client.release(true);
      }
      throw new ServiceUnavailableException({ status: 'recovery_fenced' });
    }
  }
}

export function assertRecoveryFenceActive() {
  if (recoveryEpochContext.getStore()?.fenceActive?.() === false)
    throw new ServiceUnavailableException({ status: 'recovery_fenced' });
}
