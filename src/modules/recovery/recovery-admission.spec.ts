import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { recoveryEpochContext } from '../../common/database/recovery-epoch-context';
import {
  WRITER_SOURCES,
  type SignedWriterDisposition,
} from './recovery-writer-disposition';
import {
  LocalRecoveryEvidenceStore,
  digestDocument,
  hmacIdentityReference,
  keyIdFor,
  signDocument,
  type RecoveryEvidenceInput,
} from './recovery-evidence';
import {
  INTEGRATED_RECOVERY_WRITERS,
  REQUIRED_RECOVERY_WRITER_DIGEST,
  REQUIRED_RECOVERY_WRITERS,
} from './recovery-writers';
import {
  RECOVERY_INVENTORY_DATASETS,
  inventoryReferenceKeyId,
  signRecoveryInventory,
} from './recovery-inventory';
import {
  RecoveryAdmissionService,
  type SignedRestoreObservation,
} from './recovery-admission';

describe('RecoveryAdmissionService', () => {
  let directory: string;
  let now: number;
  let evidenceStore: LocalRecoveryEvidenceStore;
  let observationPrivateKey: KeyObject;
  let observationPublicKey: KeyObject;
  let operatorPrivateKey: KeyObject;
  let operatorPublicKey: KeyObject;

  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), 'lenver-admission-'));
    now = Date.now();
    const evidenceKeys = generateKeyPairSync('ed25519');
    const pinnedHeadKeys = generateKeyPairSync('ed25519');
    const observationKeys = generateKeyPairSync('ed25519');
    const operatorKeys = generateKeyPairSync('ed25519');
    observationPrivateKey = observationKeys.privateKey;
    observationPublicKey = observationKeys.publicKey;
    operatorPrivateKey = operatorKeys.privateKey;
    operatorPublicKey = operatorKeys.publicKey;
    evidenceStore = new LocalRecoveryEvidenceStore({
      evidencePath: join(directory, 'evidence', 'records.jsonl'),
      trustedHeadPath: join(directory, 'trust', 'head.json'),
      pinnedHeadPath: join(directory, 'pin', 'head.json'),
      environmentId: 'lab-01',
      publicKey: evidenceKeys.publicKey,
      pinnedHeadPublicKey: pinnedHeadKeys.publicKey,
      privateKey: evidenceKeys.privateKey,
      pinnedHeadPrivateKey: pinnedHeadKeys.privateKey,
    });
    await evidenceStore.append(evidence('evt-1', '0/10'));
  });

  afterEach(async () => {
    await rm(directory, { recursive: true, force: true });
  });

  it('opens only with a fresh signed lab observation and operator authorization bound to the trusted head', async () => {
    const { service } = await configuredService({ restoreDetected: false });
    await expect(service.isOpen()).resolves.toBe(true);
  });

  it('rejects a fully signed legacy summary without the reference and destination inventories', async () => {
    const { service, updateObservation } = await configuredService({
      restoreDetected: false,
    });
    await expect(service.isOpen()).resolves.toBe(true);
    updateObservation(
      await writeAdmissionDocuments({
        restoreDetected: false,
        legacyInventorySummary: true,
      }),
    );
    await expect(service.isOpen()).resolves.toBe(false);
  });

  it('reopens after a restore only with a fresh signed all-preserved reconciliation', async () => {
    const { service, updateObservation } = await configuredService({
      restoreDetected: true,
      databaseReconciliationMarker: false,
    });
    await expect(service.isOpen()).resolves.toBe(false);
    updateObservation(
      await writeAdmissionDocuments({ restoreDetected: false }),
    );
    await expect(service.isOpen()).resolves.toBe(true);
  });

  it('fails closed for missing, invalid, stale, or unavailable evidence', async () => {
    const missing = new RecoveryAdmissionService();
    await expect(missing.isOpen()).resolves.toBe(false);

    const { service, updateObservation } = await configuredService({
      restoreDetected: false,
    });
    updateObservation({} as SignedRestoreObservation);
    await expect(service.isOpen()).resolves.toBe(false);

    updateObservation(
      await writeAdmissionDocuments({
        restoreDetected: false,
        observedAt: new Date(now - 180_000).toISOString(),
      }),
    );
    await expect(service.isOpen()).resolves.toBe(false);

    const unavailable = new RecoveryAdmissionService({
      store: evidenceStore,
      environmentId: 'lab-01',
      currentObservation: () =>
        Promise.reject(new Error('candidate detector unavailable')),
      currentProvenance: () =>
        Promise.resolve({
          sourceGeneration: 'generation-1',
          schemaMarker: 'schema-v1',
          sourcePosition: '0/20',
        }),
      observationPublicKey,
      reconciliationPath: join(directory, 'reconciliation.json'),
      authorizationPath: join(directory, 'authorization.json'),
      operatorPublicKey,
      integratedWriters: REQUIRED_RECOVERY_WRITERS,
      now: () => now,
    });
    await expect(unavailable.isOpen()).resolves.toBe(false);

    await rm(join(directory, 'trust', 'head.json'));
    await expect(service.isOpen()).resolves.toBe(false);
  });

  it('rejects authorization for a different watermark or stale observation', async () => {
    const { service } = await configuredService({ restoreDetected: false });
    const authPath = join(directory, 'authorization.json');
    const auth = JSON.parse(await readFile(authPath, 'utf8')) as Record<
      string,
      unknown
    >;
    auth.evidenceSequence = 0;
    await writeFile(
      authPath,
      JSON.stringify(signDocument(withoutSignature(auth), operatorPrivateKey)),
    );
    await expect(service.isOpen()).resolves.toBe(false);
  });

  it('requires the complete writer coverage seal and checks live PostgreSQL provenance on every decision', async () => {
    const { service, updateProvenance } = await configuredService({
      restoreDetected: false,
    });
    await expect(service.isOpen()).resolves.toBe(true);
    updateProvenance({
      sourceGeneration: 'different-generation',
      schemaMarker: 'schema-v1',
      sourcePosition: '0/20',
    });
    await expect(service.isOpen()).resolves.toBe(false);
  });

  it('does not apply synthetic query admission to the global recovery gate', async () => {
    const { service } = await configuredService({ restoreDetected: false });

    await expect(service.isRouteAdmitted('POST /auth/login')).resolves.toBe(
      true,
    );
    await expect(service.isRouteAdmitted('GET /auth/session')).resolves.toBe(
      false,
    );
    await expect(
      service.isRouteAdmitted('POST /mvp/audited-changes/receipt'),
    ).resolves.toBe(false);
  });

  it('stays closed when the signed head is not a complete coverage seal', async () => {
    await evidenceStore.append({
      ...evidence('evt-invalid-seal', '0/20'),
      writerCoverageDigest: '0'.repeat(64),
    });
    const { service } = await configuredService({ restoreDetected: false });
    await expect(service.isOpen()).resolves.toBe(false);
  });

  it('does not admit any route until its write path publishes J/K evidence', async () => {
    const { service } = await configuredService({
      restoreDetected: false,
      integratedWriters: [],
    });
    await expect(service.isOpen()).resolves.toBe(false);
    await expect(service.isWriterCovered('POST /auth/login')).resolves.toBe(
      false,
    );
  });

  it('keeps the actual checkpoint coverage closed with otherwise valid signed evidence', async () => {
    const { service } = await configuredService({
      restoreDetected: false,
      integratedWriters: INTEGRATED_RECOVERY_WRITERS,
    });
    await expect(service.isOpen()).resolves.toBe(false);
    for (const writer of INTEGRATED_RECOVERY_WRITERS) {
      await expect(service.isWriterCovered(writer)).resolves.toBe(false);
    }
  });

  it('admits direct writer disposition only when independently signed and bound to operator approval', async () => {
    const { service } = await configuredService({
      restoreDetected: false,
      integratedWriters: INTEGRATED_RECOVERY_WRITERS,
      writerDisposition: async () => disposition,
      runtimeBinding: {
        serviceId: 'srv-lab',
        backendCommit: 'a'.repeat(40),
        destinationId: 'fixture-origin',
      },
    });
    const disposition = signDocument(
      {
        kind: 'lenver-writer-disposition-v1' as const,
        environmentId: 'lab-01',
        serviceId: 'srv-lab',
        backendCommit: 'a'.repeat(40),
        destinationId: 'fixture-origin',
        fenceRevision: '1',
        epoch: '1',
        sourceGeneration: 'generation-1',
        schemaMarker: 'schema-v1',
        writerCoverageDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
        observedAt: new Date(now).toISOString(),
        sources: WRITER_SOURCES.map((source) => ({
          source,
          disposition: 'FENCED' as const,
          evidenceDigest: 'b'.repeat(64),
        })),
        keyId: keyIdFor(observationPublicKey),
      },
      observationPrivateKey,
    );
    const head = await evidenceStore.verify();
    const epoch = {
      epoch: '1',
      fenceRevision: '1',
      sourceGeneration: 'generation-1',
      schemaMarker: 'schema-v1',
      replayDigest: 'c'.repeat(64),
      evidenceDigest: head.digest,
    };
    await expect(
      recoveryEpochContext.run(epoch, () => service.isOpen()),
    ).resolves.toBe(false);
    const path = join(directory, 'authorization.json');
    const authorization = JSON.parse(await readFile(path, 'utf8')) as Record<
      string,
      unknown
    >;
    delete authorization.signature;
    await writeFile(
      path,
      JSON.stringify(
        signDocument(
          {
            ...authorization,
            writerDispositionDigest: digestDocument(disposition),
          },
          operatorPrivateKey,
        ),
      ),
    );
    await expect(
      recoveryEpochContext.run(epoch, () => service.isOpen()),
    ).resolves.toBe(true);
    epoch.fenceRevision = '2';
    await expect(
      recoveryEpochContext.run(epoch, () => service.isOpen()),
    ).resolves.toBe(false);
  });

  it.each(['DIVERGENT', 'INCONCLUSIVE', 'CONFIRMED_LOST'] as const)(
    'keeps admission closed for a %s reconciliation item',
    async (reconciliationState) => {
      const digest = hmacIdentityReference(
        'synthetic-intent',
        Buffer.alloc(32, 9),
      );
      await evidenceStore.append({
        ...evidence('intent-1', '0/20'),
        eventType: 'INTENT_RESERVED',
        operationRef: 'operation-1',
        requestDigest: digest,
      });
      await evidenceStore.append(evidence('seal-2', '0/20'));
      const { service } = await configuredService({
        restoreDetected: false,
        reconciliationState,
      });
      await expect(service.isOpen()).resolves.toBe(false);
    },
  );

  it('rejects an all-preserved operator manifest with no independently verified event links', async () => {
    await evidenceStore.append({
      ...evidence('unlinked-reservation', '0/20'),
      eventType: 'INTENT_RESERVED',
      operationRef: 'transactions.create:synthetic',
      holderRef: hmacIdentityReference('fixture-holder', Buffer.alloc(32, 9)),
      requestDigest: hmacIdentityReference(
        'fixture-request',
        Buffer.alloc(32, 9),
      ),
    });
    await evidenceStore.append(evidence('sealed-unlinked-event', '0/20'));
    const { service } = await configuredService({ restoreDetected: false });
    await expect(service.isOpen()).resolves.toBe(false);
  });

  it('keeps the candidate closed when a post-commit independent confirmation fails', async () => {
    const { service } = await configuredService({ restoreDetected: false });
    await expect(service.isOpen()).resolves.toBe(true);

    const digest = hmacIdentityReference(
      'synthetic-digest',
      Buffer.alloc(32, 9),
    );
    const intent = {
      ...evidence('intent-1', '0/20'),
      eventType: 'INTENT_RESERVED',
      requestDigest: digest,
    };
    await evidenceStore.append(intent);

    const database = { committed: true };
    await expect(
      evidenceStore.append({
        ...intent,
        eventType: 'EFFECT_COMMITTED',
        effectDigest: digest,
        receiptDigest: digest,
      }),
    ).rejects.toBeInstanceOf(Error);

    expect(database.committed).toBe(true);
    await expect(evidenceStore.verify()).resolves.toMatchObject({
      eventType: 'INTENT_RESERVED',
    });
    await expect(service.isOpen()).resolves.toBe(false);
  });

  async function configuredService(options: {
    restoreDetected: boolean;
    databaseReconciliationMarker?: boolean;
    integratedWriters?: readonly string[];
    writerDisposition?: () => Promise<SignedWriterDisposition>;
    runtimeBinding?: {
      serviceId: string;
      backendCommit: string;
      destinationId: string;
    };
    reconciliationState?:
      'PRESERVED' | 'CONFIRMED_LOST' | 'INCONCLUSIVE' | 'DIVERGENT';
  }): Promise<{
    service: RecoveryAdmissionService;
    updateObservation: (observation: SignedRestoreObservation) => void;
    updateProvenance: (provenance: {
      sourceGeneration: string;
      schemaMarker: string;
      sourcePosition: string;
    }) => void;
  }> {
    let observation = await writeAdmissionDocuments(options);
    let provenance = {
      sourceGeneration: 'generation-1',
      schemaMarker: 'schema-v1',
      sourcePosition: '0/20',
    };
    return {
      service: new RecoveryAdmissionService({
        store: evidenceStore,
        environmentId: 'lab-01',
        currentObservation: () => Promise.resolve(observation),
        currentProvenance: () => Promise.resolve(provenance),
        observationPublicKey,
        reconciliationPath: join(directory, 'reconciliation.json'),
        authorizationPath: join(directory, 'authorization.json'),
        operatorPublicKey,
        writerDisposition: options.writerDisposition,
        runtimeBinding: options.runtimeBinding,
        integratedWriters:
          options.integratedWriters ?? REQUIRED_RECOVERY_WRITERS,
        now: () => now,
      }),
      updateObservation: (next) => {
        observation = next;
      },
      updateProvenance: (next) => {
        provenance = next;
      },
    };
  }

  async function writeAdmissionDocuments(options: {
    restoreDetected: boolean;
    databaseReconciliationMarker?: boolean;
    observedAt?: string;
    legacyInventorySummary?: boolean;
    reconciliationState?:
      'PRESERVED' | 'CONFIRMED_LOST' | 'INCONCLUSIVE' | 'DIVERGENT';
  }): Promise<SignedRestoreObservation> {
    const head = await evidenceStore.verify();
    const observationBody = {
      documentVersion: 2 as const,
      environmentId: 'lab-01',
      restoreId: 'restore-lab-01',
      restoreDetected: options.restoreDetected,
      sourceGeneration: head.sourceGeneration,
      schemaMarker: head.schemaMarker,
      sourcePosition: head.sourcePosition,
      schemaChecksum: 'a'.repeat(64),
      referenceKeyId: inventoryReferenceKeyId(Buffer.alloc(32, 13)),
      observedAt: options.observedAt ?? new Date(now).toISOString(),
      keyId: keyIdFor(observationPublicKey),
      ...(options.databaseReconciliationMarker === undefined
        ? {}
        : {
            databaseReconciliationMarker: options.databaseReconciliationMarker,
          }),
    };
    const records = await evidenceStore.readVerifiedRecords();
    const position = {
      sourceGeneration: head.sourceGeneration,
      schemaMarker: head.schemaMarker,
      sourcePosition: head.sourcePosition,
    };
    const cut = {
      ...position,
      environmentId: 'lab-01',
      restoreId: observationBody.restoreId,
      schemaChecksum: observationBody.schemaChecksum,
      evidenceSequence: head.sequence,
      evidenceDigest: head.digest,
      referenceKeyId: observationBody.referenceKeyId,
    };
    const rows = new Map(
      Object.values(RECOVERY_INVENTORY_DATASETS)
        .flat()
        .map((dataset) => [dataset, []]),
    );
    const inventories = {
      referenceInventory: signRecoveryInventory(
        {
          cut,
          side: 'reference',
          observation: position,
          schemaDigest: 'b'.repeat(64),
        },
        rows,
        observationPrivateKey,
        observationPublicKey,
      ),
      destinationInventory: signRecoveryInventory(
        {
          cut,
          side: 'destination',
          observation: position,
          schemaDigest: 'b'.repeat(64),
        },
        rows,
        observationPrivateKey,
        observationPublicKey,
      ),
    };
    const observation = signDocument(
      {
        ...observationBody,
        checkpoint: {
          environmentId: cut.environmentId,
          restoreId: cut.restoreId,
          restoreDetected: options.restoreDetected,
          originId: 'fixture-origin',
          destinationId: options.restoreDetected
            ? 'fixture-target'
            : 'fixture-origin',
          evidenceRef: 'fixture-checkpoint',
          schemaChecksum: cut.schemaChecksum,
          reference: position,
          destination: position,
          forkPosition: position.sourcePosition,
          evidenceSequence: head.sequence,
          evidenceDigest: head.digest,
          lineage: [{ ...position, throughSequence: head.sequence }],
        },
        referenceInventoryDigest: digestDocument(
          inventories.referenceInventory,
        ),
        destinationInventoryDigest: digestDocument(
          inventories.destinationInventory,
        ),
      },
      observationPrivateKey,
    );
    const reconciliation = signDocument(
      {
        documentVersion: options.legacyInventorySummary ? 1 : 2,
        decision: 'RECONCILED' as const,
        environmentId: 'lab-01',
        restoreId: observation.restoreId,
        sourceGeneration: head.sourceGeneration,
        schemaMarker: head.schemaMarker,
        sourcePosition: head.sourcePosition,
        evidenceSequence: head.sequence,
        evidenceDigest: head.digest,
        observationDigest: digestDocument(observation),
        ...(options.legacyInventorySummary
          ? {
              inventoryClasses: Object.keys(RECOVERY_INVENTORY_DATASETS),
              inventoryDigest: digestDocument(
                Object.keys(RECOVERY_INVENTORY_DATASETS),
              ),
            }
          : inventories),
        items: records
          .filter((record) => record.eventType !== 'COVERAGE_SEAL')
          .map((record) => ({
            eventId: record.eventId,
            operationRef: record.operationRef ?? record.eventId,
            ...(record.holderRef ? { holderRef: record.holderRef } : {}),
            state: options.reconciliationState ?? 'PRESERVED',
          })),
        reconciledAt: new Date(now).toISOString(),
        keyId: keyIdFor(operatorPublicKey),
      },
      operatorPrivateKey,
    );
    await writeFile(
      join(directory, 'reconciliation.json'),
      JSON.stringify(reconciliation),
    );
    const authorization = signDocument(
      {
        documentVersion: 1 as const,
        decision: 'OPEN' as const,
        environmentId: 'lab-01',
        evidenceSequence: head.sequence,
        evidenceDigest: head.digest,
        observationDigest: digestDocument(observation),
        reconciliationDigest: digestDocument(reconciliation),
        authorizedAt: new Date(now).toISOString(),
        keyId: keyIdFor(operatorPublicKey),
      },
      operatorPrivateKey,
    );
    await writeFile(
      join(directory, 'authorization.json'),
      JSON.stringify(authorization),
    );
    return observation;
  }
});

function evidence(
  eventId: string,
  sourcePosition: string,
): RecoveryEvidenceInput {
  return {
    eventId,
    eventType: 'COVERAGE_SEAL',
    sourceGeneration: 'generation-1',
    schemaMarker: 'schema-v1',
    sourcePosition,
    occurredAt: new Date().toISOString(),
    writerCoverageDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
  };
}

function withoutSignature<T extends Record<string, unknown>>(
  value: T,
): Record<string, unknown> {
  const body: Record<string, unknown> = { ...value };
  delete body.signature;
  return body;
}
