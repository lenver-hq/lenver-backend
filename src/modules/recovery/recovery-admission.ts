import { Injectable } from '@nestjs/common';
import { readFile } from 'node:fs/promises';
import { createPublicKey, type KeyObject } from 'node:crypto';
import {
  LocalRecoveryEvidenceStore,
  comparePostgresLsn,
  digestDocument,
  keyIdFor,
  verifyDocument,
  type SignedDocument,
  type SignedEvidenceRecord,
} from './recovery-evidence';
import type { PostgresRecoveryProvenance } from './recovery-postgres-observer';
import {
  INTEGRATED_RECOVERY_WRITERS,
  REQUIRED_RECOVERY_WRITER_DIGEST,
  REQUIRED_RECOVERY_WRITERS,
} from './recovery-writers';
import {
  REQUIRED_RECOVERY_INVENTORY_CLASSES,
  type SignedRecoveryReconciliationManifest,
} from './recovery-reconciliation';

const MAX_DOCUMENT_AGE_MILLISECONDS = 120_000;
const MAX_FUTURE_SKEW_MILLISECONDS = 30_000;

export type SignedRestoreObservation = SignedDocument & {
  documentVersion: 1;
  environmentId: string;
  restoreId: string;
  restoreDetected: boolean;
  sourceGeneration: string;
  schemaMarker: string;
  sourcePosition: string;
  observedAt: string;
  keyId: string;
};

export type SignedAdmissionAuthorization = SignedDocument & {
  documentVersion: 1;
  decision: 'OPEN';
  environmentId: string;
  evidenceSequence: number;
  evidenceDigest: string;
  observationDigest: string;
  reconciliationDigest: string;
  authorizedAt: string;
  keyId: string;
};

export type RecoveryAdmissionOptions = {
  store: LocalRecoveryEvidenceStore;
  environmentId: string;
  currentObservation: () => Promise<SignedRestoreObservation | undefined>;
  currentProvenance: () => Promise<PostgresRecoveryProvenance>;
  observationPublicKey: string | KeyObject;
  reconciliationPath: string;
  authorizationPath: string;
  operatorPublicKey: string | KeyObject;
  integratedWriters: readonly string[];
  now?: () => number;
};

@Injectable()
export class RecoveryAdmissionService {
  private readonly observationPublicKey?: KeyObject;
  private readonly operatorPublicKey?: KeyObject;
  private restoreDetected = false;

  constructor(private readonly options?: RecoveryAdmissionOptions) {
    if (!options) return;
    this.observationPublicKey =
      typeof options.observationPublicKey === 'string'
        ? createPublicKey(options.observationPublicKey)
        : options.observationPublicKey;
    this.operatorPublicKey =
      typeof options.operatorPublicKey === 'string'
        ? createPublicKey(options.operatorPublicKey)
        : options.operatorPublicKey;
  }

  async isOpen(): Promise<boolean> {
    if (!this.options || !this.observationPublicKey || !this.operatorPublicKey)
      return false;
    try {
      const head = await this.options.store.verify();
      const observation = await this.options.currentObservation();
      if (!observation) return false;
      if (observation.restoreDetected) this.restoreDetected = true;
      if (observation.restoreDetected) return false;
      const provenance = await this.options.currentProvenance();
      if (
        head.eventType !== 'COVERAGE_SEAL' ||
        head.writerCoverageDigest !== REQUIRED_RECOVERY_WRITER_DIGEST ||
        observation.documentVersion !== 1 ||
        observation.environmentId !== this.options.environmentId ||
        observation.keyId !== keyIdFor(this.observationPublicKey) ||
        typeof observation.restoreDetected !== 'boolean' ||
        typeof observation.restoreId !== 'string' ||
        observation.restoreId.length === 0 ||
        !verifyDocument(observation, this.observationPublicKey) ||
        !isFresh(observation.observedAt, this.options.now?.() ?? Date.now()) ||
        observation.sourceGeneration !== head.sourceGeneration ||
        observation.schemaMarker !== head.schemaMarker ||
        comparePostgresLsn(observation.sourcePosition, head.sourcePosition) <
          0 ||
        provenance.sourceGeneration !== observation.sourceGeneration ||
        provenance.schemaMarker !== observation.schemaMarker ||
        comparePostgresLsn(
          provenance.sourcePosition,
          observation.sourcePosition,
        ) < 0
      ) {
        return false;
      }

      const reconciliation =
        parseSignedDocument<SignedRecoveryReconciliationManifest>(
          await readFile(this.options.reconciliationPath, 'utf8'),
        );
      const records = await this.options.store.readVerifiedRecords();
      if (
        !isCompleteReconciliation(
          reconciliation,
          records,
          head,
          observation,
          this.options.environmentId,
          this.operatorPublicKey,
          this.options.now?.() ?? Date.now(),
        )
      )
        return false;

      const authorization = parseSignedDocument<SignedAdmissionAuthorization>(
        await readFile(this.options.authorizationPath, 'utf8'),
      );
      const authorized =
        authorization.documentVersion === 1 &&
        authorization.decision === 'OPEN' &&
        authorization.environmentId === this.options.environmentId &&
        authorization.keyId === keyIdFor(this.operatorPublicKey) &&
        verifyDocument(authorization, this.operatorPublicKey) &&
        isFresh(
          authorization.authorizedAt,
          this.options.now?.() ?? Date.now(),
        ) &&
        authorization.evidenceSequence === head.sequence &&
        authorization.evidenceDigest === head.digest &&
        authorization.observationDigest === digestDocument(observation) &&
        authorization.reconciliationDigest === digestDocument(reconciliation);
      if (!authorized) return false;
      if (
        !REQUIRED_RECOVERY_WRITERS.every((writer) =>
          this.options?.integratedWriters.includes(writer),
        )
      )
        return false;
      this.restoreDetected = false;
      return true;
    } catch {
      return false;
    }
  }

  async isWriterCovered(writer: string): Promise<boolean> {
    return (
      REQUIRED_RECOVERY_WRITERS.includes(writer) &&
      this.options?.integratedWriters.includes(writer) === true &&
      this.isOpen()
    );
  }
}

export async function createDefaultRecoveryAdmission(
  provenance: () => Promise<PostgresRecoveryProvenance>,
): Promise<RecoveryAdmissionService> {
  const environmentId = process.env.LENVER_RECOVERY_ENVIRONMENT_ID;
  const evidencePath = process.env.LENVER_RECOVERY_EVIDENCE_PATH;
  const trustedHeadPath = process.env.LENVER_RECOVERY_HEAD_PATH;
  const pinnedHeadPath = process.env.LENVER_RECOVERY_PIN_PATH;
  const observationPath = process.env.LENVER_RECOVERY_OBSERVATION_PATH;
  const reconciliationPath = process.env.LENVER_RECOVERY_RECONCILIATION_PATH;
  const authorizationPath = process.env.LENVER_RECOVERY_AUTHORIZATION_PATH;
  const evidencePublicKeyPath =
    process.env.LENVER_RECOVERY_EVIDENCE_PUBLIC_KEY_PATH;
  const pinnedHeadPublicKeyPath =
    process.env.LENVER_RECOVERY_PIN_PUBLIC_KEY_PATH;
  const observationPublicKeyPath =
    process.env.LENVER_RECOVERY_OBSERVATION_PUBLIC_KEY_PATH;
  const operatorPublicKeyPath =
    process.env.LENVER_RECOVERY_OPERATOR_PUBLIC_KEY_PATH;
  if (
    !environmentId ||
    !evidencePath ||
    !trustedHeadPath ||
    !pinnedHeadPath ||
    !observationPath ||
    !reconciliationPath ||
    !authorizationPath ||
    !evidencePublicKeyPath ||
    !pinnedHeadPublicKeyPath ||
    !observationPublicKeyPath ||
    !operatorPublicKeyPath
  ) {
    return new RecoveryAdmissionService();
  }

  try {
    const [
      publicKey,
      pinnedHeadPublicKey,
      observationPublicKey,
      operatorPublicKey,
    ] = await Promise.all([
      readFile(evidencePublicKeyPath, 'utf8'),
      readFile(pinnedHeadPublicKeyPath, 'utf8'),
      readFile(observationPublicKeyPath, 'utf8'),
      readFile(operatorPublicKeyPath, 'utf8'),
    ]);
    const store = new LocalRecoveryEvidenceStore({
      evidencePath,
      trustedHeadPath,
      pinnedHeadPath,
      environmentId,
      publicKey,
      pinnedHeadPublicKey,
    });
    return new RecoveryAdmissionService({
      store,
      environmentId,
      currentObservation: async () =>
        parseSignedDocument<SignedRestoreObservation>(
          await readFile(observationPath, 'utf8'),
        ),
      currentProvenance: provenance,
      observationPublicKey,
      reconciliationPath,
      authorizationPath,
      operatorPublicKey,
      integratedWriters: INTEGRATED_RECOVERY_WRITERS,
    });
  } catch {
    return new RecoveryAdmissionService();
  }
}

function isCompleteReconciliation(
  manifest: SignedRecoveryReconciliationManifest,
  records: SignedEvidenceRecord[],
  head: Awaited<ReturnType<LocalRecoveryEvidenceStore['verify']>>,
  observation: SignedRestoreObservation,
  environmentId: string,
  operatorKey: KeyObject,
  now: number,
): boolean {
  if (
    manifest.documentVersion !== 1 ||
    manifest.decision !== 'RECONCILED' ||
    manifest.environmentId !== environmentId ||
    manifest.restoreId !== observation.restoreId ||
    manifest.sourceGeneration !== observation.sourceGeneration ||
    manifest.schemaMarker !== observation.schemaMarker ||
    manifest.sourcePosition !== observation.sourcePosition ||
    manifest.evidenceSequence !== head.sequence ||
    manifest.evidenceDigest !== head.digest ||
    manifest.observationDigest !== digestDocument(observation) ||
    manifest.keyId !== keyIdFor(operatorKey) ||
    !verifyDocument(manifest, operatorKey) ||
    !isFresh(manifest.reconciledAt, now) ||
    !/^[a-f0-9]{64}$/i.test(manifest.inventoryDigest) ||
    JSON.stringify([...manifest.inventoryClasses].sort()) !==
      JSON.stringify(REQUIRED_RECOVERY_INVENTORY_CLASSES)
  )
    return false;

  const expected = records.filter(
    (record) => record.eventType !== 'COVERAGE_SEAL',
  );
  if (
    !Array.isArray(manifest.items) ||
    manifest.items.length !== expected.length
  )
    return false;
  const items = new Map(manifest.items.map((item) => [item.eventId, item]));
  if (items.size !== manifest.items.length) return false;
  return expected.every((record) => {
    const item = items.get(record.eventId);
    return (
      item?.state === 'PRESERVED' &&
      item.operationRef === (record.operationRef ?? record.eventId) &&
      item.holderRef === record.holderRef
    );
  });
}

function parseSignedDocument<T extends SignedDocument>(text: string): T {
  const value = JSON.parse(text) as unknown;
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new Error('Invalid recovery document');
  const document = value as Record<string, unknown>;
  if (typeof document.signature !== 'string')
    throw new Error('Unsigned recovery document');
  return document as T;
}

function isFresh(issuedAt: string, now: number): boolean {
  const issuedAtMilliseconds = Date.parse(issuedAt);
  return (
    Number.isFinite(issuedAtMilliseconds) &&
    issuedAtMilliseconds <= now + MAX_FUTURE_SKEW_MILLISECONDS &&
    now - issuedAtMilliseconds <= MAX_DOCUMENT_AGE_MILLISECONDS
  );
}
