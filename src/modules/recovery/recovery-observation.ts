import type { KeyObject } from 'node:crypto';
import {
  comparePostgresLsn,
  digestDocument,
  keyIdFor,
  signDocument,
  type LocalRecoveryEvidenceStore,
  type SignedDocument,
  type SignedEvidenceRecord,
} from './recovery-evidence';
import {
  inventoryReferenceKeyId,
  type InventoryCut,
  type InventoryPosition,
  type SignedRecoveryInventory,
} from './recovery-inventory';
import { capturePostgresRecoveryInventory } from './recovery-postgres-inventory';
import {
  reconcileRecoveryInventories,
  reconcileRecoveryEventLinks,
} from './recovery-reconciliation';
import { REQUIRED_RECOVERY_WRITER_DIGEST } from './recovery-writers';

export type VerifiedRecoveryCheckpoint = {
  environmentId: string;
  restoreId: string;
  restoreDetected: boolean;
  originId: string;
  destinationId: string;
  evidenceRef: string;
  schemaChecksum: string;
  reference: InventoryPosition;
  destination: InventoryPosition;
  // Historical position in the origin lineage. Destination WAL is independent.
  forkPosition: string;
  evidenceSequence: number;
  evidenceDigest: string;
  lineage: Array<InventoryPosition & { throughSequence: number }>;
};

export type SignedRestoreObservation = SignedDocument & {
  documentVersion: 2;
  environmentId: string;
  restoreId: string;
  restoreDetected: boolean;
  sourceGeneration: string;
  schemaMarker: string;
  sourcePosition: string;
  observedAt: string;
  schemaChecksum: string;
  referenceKeyId: string;
  checkpoint: VerifiedRecoveryCheckpoint;
  referenceInventoryDigest: string;
  destinationInventoryDigest: string;
  keyId: string;
};

type InventoryPool = Parameters<
  typeof capturePostgresRecoveryInventory
>[0]['pool'];

export function verifyObservationCheckpoint(
  checkpoint: VerifiedRecoveryCheckpoint,
  records: readonly SignedEvidenceRecord[],
): boolean {
  const { reference, destination, lineage } = checkpoint;
  const seal = records.at(-1);
  if (
    !checkpoint.environmentId ||
    !checkpoint.restoreId ||
    !checkpoint.originId ||
    !checkpoint.destinationId ||
    !checkpoint.evidenceRef ||
    typeof checkpoint.restoreDetected !== 'boolean' ||
    !/^[a-f0-9]{64}$/.test(checkpoint.schemaChecksum) ||
    !seal ||
    seal.eventType !== 'COVERAGE_SEAL' ||
    seal.writerCoverageDigest !== REQUIRED_RECOVERY_WRITER_DIGEST ||
    seal.environmentId !== checkpoint.environmentId ||
    seal.sequence !== checkpoint.evidenceSequence ||
    seal.digest !== checkpoint.evidenceDigest ||
    reference.sourceGeneration !== seal.sourceGeneration ||
    reference.schemaMarker !== seal.schemaMarker ||
    destination.schemaMarker !== reference.schemaMarker ||
    comparePostgresLsn(reference.sourcePosition, seal.sourcePosition) < 0 ||
    comparePostgresLsn(checkpoint.forkPosition, reference.sourcePosition) > 0 ||
    (checkpoint.restoreDetected
      ? checkpoint.originId === checkpoint.destinationId
      : checkpoint.originId !== checkpoint.destinationId ||
        destination.sourceGeneration !== reference.sourceGeneration ||
        comparePostgresLsn(
          checkpoint.forkPosition,
          reference.sourcePosition,
        ) !== 0) ||
    !Array.isArray(lineage) ||
    !lineage.length
  )
    return false;

  let through = 0;
  for (const range of lineage) {
    if (
      !Number.isSafeInteger(range.throughSequence) ||
      range.throughSequence <= through ||
      range.throughSequence > records.length
    )
      return false;
    for (; through < range.throughSequence; through++) {
      const record = records[through];
      if (
        record.sequence !== through + 1 ||
        record.environmentId !== checkpoint.environmentId ||
        record.sourceGeneration !== range.sourceGeneration ||
        record.schemaMarker !== range.schemaMarker ||
        comparePostgresLsn(record.sourcePosition, range.sourcePosition) > 0
      )
        return false;
    }
  }
  const last = lineage.at(-1);
  return (
    through === records.length &&
    last !== undefined &&
    last.sourceGeneration === reference.sourceGeneration &&
    last.schemaMarker === reference.schemaMarker &&
    comparePostgresLsn(last.sourcePosition, reference.sourcePosition) === 0
  );
}

export function matchesDestinationCheckpoint(
  observed: InventoryPosition,
  checkpoint: VerifiedRecoveryCheckpoint,
): boolean {
  const expected = checkpoint.destination;
  return (
    observed.sourceGeneration === expected.sourceGeneration &&
    observed.schemaMarker === expected.schemaMarker &&
    comparePostgresLsn(observed.sourcePosition, expected.sourcePosition) >= 0
  );
}

export function inventoryCutOf(
  checkpoint: VerifiedRecoveryCheckpoint,
  referenceKeyId: string,
): InventoryCut {
  return {
    ...checkpoint.reference,
    environmentId: checkpoint.environmentId,
    restoreId: checkpoint.restoreId,
    schemaChecksum: checkpoint.schemaChecksum,
    evidenceSequence: checkpoint.evidenceSequence,
    evidenceDigest: checkpoint.evidenceDigest,
    referenceKeyId,
  };
}

/**
 * The external adapter authenticates both read-only connections and verifies
 * the frozen checkpoint, historical fork, writer disposition and lineage.
 * PostgreSQL live provenance alone cannot establish those facts.
 */
export async function observeRecoveryCheckpoint(input: {
  verifyCheckpoint: () => Promise<
    | {
        checkpoint: VerifiedRecoveryCheckpoint;
        origin: InventoryPool;
        destination: InventoryPool;
      }
    | undefined
  >;
  evidenceStore: Pick<LocalRecoveryEvidenceStore, 'readVerifiedRecords'>;
  referenceKey: Buffer;
  privateKey: KeyObject;
  publicKey: KeyObject;
  now?: () => number;
}): Promise<{
  observation: SignedRestoreObservation;
  referenceInventory: SignedRecoveryInventory;
  destinationInventory: SignedRecoveryInventory;
  inventories: ReturnType<typeof reconcileRecoveryInventories>;
  events: ReturnType<typeof reconcileRecoveryEventLinks>;
}> {
  const verified = await input.verifyCheckpoint();
  if (!verified) throw new Error('Recovery checkpoint evidence is unavailable');
  const { checkpoint, origin, destination } = verified;
  const records = await input.evidenceStore.readVerifiedRecords();
  if (!verifyObservationCheckpoint(checkpoint, records))
    throw new Error('Recovery checkpoint watermark is incompatible');
  const referenceKeyId = inventoryReferenceKeyId(input.referenceKey);
  const cut = inventoryCutOf(checkpoint, referenceKeyId);
  const referenceInventory = await capturePostgresRecoveryInventory({
    ...input,
    pool: origin,
    cut,
    side: 'reference',
  });
  const destinationInventory = await capturePostgresRecoveryInventory({
    ...input,
    pool: destination,
    cut,
    side: 'destination',
  });
  const latest = await input.evidenceStore.readVerifiedRecords();
  if (
    !verifyObservationCheckpoint(checkpoint, latest) ||
    !matchesDestinationCheckpoint(destinationInventory.observation, checkpoint)
  )
    throw new Error('Recovery checkpoint changed during inventory collection');
  const inventories = reconcileRecoveryInventories({
    reference: referenceInventory,
    destination: destinationInventory,
    publicKey: input.publicKey,
    expectedCut: cut,
    expectedDestination: destinationInventory.observation,
  });
  const events = reconcileRecoveryEventLinks(
    referenceInventory,
    destinationInventory,
    records,
  );
  const observation = signDocument(
    {
      documentVersion: 2 as const,
      environmentId: checkpoint.environmentId,
      restoreId: checkpoint.restoreId,
      restoreDetected: checkpoint.restoreDetected,
      ...destinationInventory.observation,
      observedAt: new Date(input.now?.() ?? Date.now()).toISOString(),
      schemaChecksum: checkpoint.schemaChecksum,
      referenceKeyId,
      checkpoint,
      referenceInventoryDigest: digestDocument(referenceInventory),
      destinationInventoryDigest: digestDocument(destinationInventory),
      keyId: keyIdFor(input.publicKey),
    },
    input.privateKey,
  );
  return {
    observation,
    referenceInventory,
    destinationInventory,
    inventories,
    events,
  };
}
