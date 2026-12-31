import { ServiceUnavailableException } from '@nestjs/common';
import { AsyncLocalStorage } from 'node:async_hooks';
import type { PoolClient } from 'pg';

export interface RecoveryEpoch {
  // Only the explicitly configured PostgreSQL staging authority may set this.
  localStaging?: true;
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
  await executeTransactionCommand(client, begin);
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
      await rollbackTransaction(client);
      throw new ServiceUnavailableException({ status: 'recovery_fenced' });
    }
  }
}

export function assertRecoveryFenceActive() {
  if (recoveryEpochContext.getStore()?.fenceActive?.() === false)
    throw new ServiceUnavailableException({ status: 'recovery_fenced' });
}

// A later successful rollback cannot make an uncertain connection reusable.
const uncertainClients = new WeakSet<PoolClient>();

export function transactionStateIsUncertain(client: PoolClient): boolean {
  return uncertainClients.has(client);
}

async function executeTransactionCommand(
  client: PoolClient,
  command:
    'BEGIN' | 'BEGIN ISOLATION LEVEL READ COMMITTED' | 'COMMIT' | 'ROLLBACK',
): Promise<void> {
  try {
    await client.query(command);
  } catch (error) {
    uncertainClients.add(client);
    throw error;
  }
}

export function commitTransaction(client: PoolClient): Promise<void> {
  return executeTransactionCommand(client, 'COMMIT');
}

export async function rollbackTransaction(client: PoolClient): Promise<void> {
  // Cleanup must preserve the primary error. The owner discards on failure.
  await executeTransactionCommand(client, 'ROLLBACK').catch(() => undefined);
}

export function releaseTransactionClient(client: PoolClient): void {
  client.release(uncertainClients.delete(client) || undefined);
}
