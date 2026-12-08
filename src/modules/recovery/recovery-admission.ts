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
  SYNTHETIC_STAGING_QUERY_DIGEST,
  SYNTHETIC_STAGING_QUERY_ROUTES,
  SYNTHETIC_STAGING_WRITERS,
  SYNTHETIC_STAGING_WRITER_DIGEST,
} from './recovery-writers';
import {
  syntheticStagingEnabled,
  syntheticStagingRequested,
} from '../../common/synthetic-staging';
import {
  REQUIRED_RECOVERY_INVENTORY_CLASSES,
  type SignedRecoveryReconciliationManifest,
} from './recovery-reconciliation';

const MAX_DOCUMENT_AGE_MILLISECONDS = 120_000;
const MAX_FUTURE_SKEW_MILLISECONDS = 30_000;
const MAX_SYNTHETIC_ADMISSION_VALIDITY_MILLISECONDS = 24 * 60 * 60 * 1000;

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

type SyntheticLaneAdmissionOptions = {
  authorizationPath: string;
  publicKey: string | KeyObject;
  environmentId: string;
  serviceId: string;
  productionServiceId: string;
  serviceHostname: string;
  productionHostname: string;
  backendCommit: string;
  iosCommit: string;
  databaseId: string;
  productionDatabaseId: string;
  databaseTarget: string;
  productionDatabaseTarget: string;
  syntheticEmails: string;
  currentProvenance: () => Promise<PostgresRecoveryProvenance>;
  productionRuntime: boolean;
  stagingEnabled: boolean;
  now?: () => number;
};

export type SignedDisposableSyntheticAdmission = SignedDocument & {
  documentVersion: 1;
  profile: 'DISPOSABLE_SYNTHETIC';
  decision: 'OPEN';
  environmentId: string;
  serviceId: string;
  productionServiceId: string;
  serviceHostname: string;
  productionHostname: string;
  backendCommit: string;
  iosCommit: string;
  databaseId: string;
  productionDatabaseId: string;
  databaseTargetDigest: string;
  productionDatabaseTargetDigest: string;
  sourceGeneration: string;
  schemaMarker: string;
  syntheticIdentityDigest: string;
  requiredWritersDigest: string;
  syntheticWritersDigest: string;
  syntheticQueriesDigest: string;
  recoveryDeferrals: {
    independentJKCustody: 'DEFERRED_FOR_DISPOSABLE_LANE';
    d09RestoreDrills: 'DEFERRED_FOR_DISPOSABLE_LANE';
  };
  class39: {
    inventoryComplete: true;
    inventorySources: string[];
    inventoryCount: number;
    disposition: 'NO_ACTIVE_WRITERS' | 'ALL_DISABLED_OR_FENCED';
    inventoryDigest: string;
    evidenceDigest: string;
  };
  databaseGrants: {
    directDmlGrantCount: 0;
    evidenceDigest: string;
  };
  evidence: {
    isolationDigest: string;
    syntheticDataDigest: string;
    providerConfigurationDigest: string;
    disposalProcedureDigest: string;
  };
  issuedAt: string;
  expiresAt: string;
  keyId: string;
};

@Injectable()
export class RecoveryAdmissionService {
  private readonly observationPublicKey?: KeyObject;
  private readonly operatorPublicKey?: KeyObject;
  private readonly syntheticAdmissionPublicKey?: KeyObject;
  private restoreDetected = false;

  constructor(
    private readonly options?: RecoveryAdmissionOptions,
    private readonly syntheticLane?: SyntheticLaneAdmissionOptions,
    private readonly syntheticLaneRequested = false,
  ) {
    if (options) {
      this.observationPublicKey =
        typeof options.observationPublicKey === 'string'
          ? createPublicKey(options.observationPublicKey)
          : options.observationPublicKey;
      this.operatorPublicKey =
        typeof options.operatorPublicKey === 'string'
          ? createPublicKey(options.operatorPublicKey)
          : options.operatorPublicKey;
    }
    if (syntheticLane) {
      this.syntheticAdmissionPublicKey =
        typeof syntheticLane.publicKey === 'string'
          ? createPublicKey(syntheticLane.publicKey)
          : syntheticLane.publicKey;
    }
  }

  async isOpen(): Promise<boolean> {
    if (this.syntheticLaneRequested) return this.isSyntheticLaneOpen();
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
    if (this.syntheticLaneRequested)
      return (
        SYNTHETIC_STAGING_WRITERS.includes(writer) &&
        this.isOpen()
      );
    return (
      REQUIRED_RECOVERY_WRITERS.includes(writer) &&
      this.options?.integratedWriters.includes(writer) === true &&
      this.isOpen()
    );
  }

  async isRouteAdmitted(route: string): Promise<boolean> {
    if (!this.syntheticLaneRequested) return this.isWriterCovered(route);
    return (
      (SYNTHETIC_STAGING_QUERY_ROUTES.includes(route) ||
        SYNTHETIC_STAGING_WRITERS.includes(route)) &&
      this.isOpen()
    );
  }

  private async isSyntheticLaneOpen(): Promise<boolean> {
    const lane = this.syntheticLane;
    const publicKey = this.syntheticAdmissionPublicKey;
    if (!lane || !publicKey || !lane.stagingEnabled || !lane.productionRuntime)
      return false;
    try {
      const raw = await readFile(lane.authorizationPath, 'utf8');
      if (Buffer.byteLength(raw, 'utf8') > 32 * 1024) return false;
      const authorization =
        parseSignedDocument<SignedDisposableSyntheticAdmission>(raw);
      if (
        !isValidSyntheticLaneAuthorization(
          authorization,
          lane,
          publicKey,
          lane.now?.() ?? Date.now(),
        )
      ) {
        return false;
      }
      const provenance = await lane.currentProvenance();
      return (
        Date.parse(authorization.expiresAt) > (lane.now?.() ?? Date.now()) &&
        authorization.sourceGeneration === provenance.sourceGeneration &&
        authorization.schemaMarker === provenance.schemaMarker
      );
    } catch {
      return false;
    }
  }
}

export async function createDefaultRecoveryAdmission(
  provenance: () => Promise<PostgresRecoveryProvenance>,
): Promise<RecoveryAdmissionService> {
  if (syntheticStagingRequested()) {
    const authorizationPath =
      process.env.LENVER_SYNTHETIC_STAGING_ADMISSION_PATH;
    const publicKeyPath =
      process.env.LENVER_SYNTHETIC_STAGING_ADMISSION_PUBLIC_KEY_PATH;
    const environmentId =
      process.env.LENVER_SYNTHETIC_STAGING_ENVIRONMENT_ID;
    const serviceId = process.env.RENDER_SERVICE_ID;
    const serviceHostname = process.env.RENDER_EXTERNAL_HOSTNAME;
    const productionServiceId =
      process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_SERVICE_ID;
    const productionHostname =
      process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_HOST;
    const backendCommit = process.env.RENDER_GIT_COMMIT;
    const iosCommit = process.env.LENVER_SYNTHETIC_STAGING_IOS_COMMIT;
    const databaseId = process.env.LENVER_SYNTHETIC_STAGING_DATABASE_ID;
    const productionDatabaseId =
      process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_ID;
    const databaseTarget =
      process.env.LENVER_SYNTHETIC_STAGING_DATABASE_TARGET;
    const productionDatabaseTarget =
      process.env.LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_TARGET;
    const syntheticEmails = process.env.LENVER_SYNTHETIC_STAGING_EMAILS;
    if (
      !syntheticStagingEnabled() ||
      !authorizationPath ||
      !publicKeyPath ||
      !environmentId ||
      !serviceId ||
      !serviceHostname ||
      !productionServiceId ||
      !productionHostname ||
      !backendCommit ||
      !iosCommit ||
      !databaseId ||
      !productionDatabaseId ||
      !databaseTarget ||
      !productionDatabaseTarget ||
      !syntheticEmails
    ) {
      return new RecoveryAdmissionService(undefined, undefined, true);
    }
    try {
      const publicKey = await readFile(publicKeyPath, 'utf8');
      return new RecoveryAdmissionService(
        undefined,
        {
          authorizationPath,
          publicKey,
          environmentId,
          serviceId,
          productionServiceId,
          serviceHostname,
          productionHostname,
          backendCommit,
          iosCommit,
          databaseId,
          productionDatabaseId,
          databaseTarget,
          productionDatabaseTarget,
          syntheticEmails,
          currentProvenance: provenance,
          productionRuntime: process.env.NODE_ENV === 'production',
          stagingEnabled: syntheticStagingEnabled(),
        },
        true,
      );
    } catch {
      return new RecoveryAdmissionService(undefined, undefined, true);
    }
  }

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

function isValidSyntheticLaneAuthorization(
  authorization: SignedDisposableSyntheticAdmission,
  lane: SyntheticLaneAdmissionOptions,
  publicKey: KeyObject,
  now: number,
): boolean {
  const issuedAt = Date.parse(authorization.issuedAt);
  const expiresAt = Date.parse(authorization.expiresAt);
  const expectedDisposition =
    authorization.class39?.inventoryCount === 0
      ? 'NO_ACTIVE_WRITERS'
      : 'ALL_DISABLED_OR_FENCED';
  const inventorySources = [
    'application',
    'ci',
    'database',
    'manual',
    'platform',
  ];
  const databaseTargetDigest = digestSyntheticDatabaseTarget(
    lane.databaseTarget,
  );
  const productionDatabaseTargetDigest = digestSyntheticDatabaseTarget(
    lane.productionDatabaseTarget,
  );
  const syntheticIdentityDigest = digestSyntheticEmails(lane.syntheticEmails);
  const serviceHostname = normalizeHostname(lane.serviceHostname);
  const productionHostname = normalizeHostname(lane.productionHostname);
  if (
    !databaseTargetDigest ||
    !productionDatabaseTargetDigest ||
    !syntheticIdentityDigest ||
    !serviceHostname ||
    !productionHostname
  ) {
    return false;
  }
  return Boolean(
    authorization.documentVersion === 1 &&
      authorization.profile === 'DISPOSABLE_SYNTHETIC' &&
      authorization.decision === 'OPEN' &&
      authorization.environmentId === lane.environmentId &&
      lane.environmentId.toLowerCase() !== 'production' &&
      authorization.serviceId === lane.serviceId &&
      authorization.productionServiceId === lane.productionServiceId &&
      authorization.serviceId !== lane.productionServiceId &&
      authorization.serviceHostname === serviceHostname &&
      authorization.productionHostname === productionHostname &&
      authorization.serviceHostname !== authorization.productionHostname &&
      authorization.backendCommit === lane.backendCommit &&
      isCommitSha(lane.backendCommit) &&
      authorization.iosCommit === lane.iosCommit &&
      isCommitSha(lane.iosCommit) &&
      authorization.databaseId === lane.databaseId &&
      authorization.databaseId !== lane.productionDatabaseId &&
      authorization.databaseTargetDigest === databaseTargetDigest &&
      authorization.productionDatabaseId === lane.productionDatabaseId &&
      authorization.productionDatabaseTargetDigest ===
        productionDatabaseTargetDigest &&
      databaseTargetDigest !== productionDatabaseTargetDigest &&
      authorization.syntheticIdentityDigest === syntheticIdentityDigest &&
      authorization.requiredWritersDigest === REQUIRED_RECOVERY_WRITER_DIGEST &&
      authorization.syntheticWritersDigest === SYNTHETIC_STAGING_WRITER_DIGEST &&
      authorization.syntheticQueriesDigest === SYNTHETIC_STAGING_QUERY_DIGEST &&
      authorization.recoveryDeferrals?.independentJKCustody ===
        'DEFERRED_FOR_DISPOSABLE_LANE' &&
      authorization.recoveryDeferrals?.d09RestoreDrills ===
        'DEFERRED_FOR_DISPOSABLE_LANE' &&
      authorization.class39?.inventoryComplete === true &&
      Number.isInteger(authorization.class39.inventoryCount) &&
      authorization.class39.inventoryCount >= 0 &&
      authorization.class39.disposition === expectedDisposition &&
      isSha256(authorization.class39.inventoryDigest) &&
      isSha256(authorization.class39.evidenceDigest) &&
      authorization.databaseGrants?.directDmlGrantCount === 0 &&
      isSha256(authorization.databaseGrants.evidenceDigest) &&
      isSha256(authorization.evidence?.isolationDigest) &&
      isSha256(authorization.evidence?.syntheticDataDigest) &&
      isSha256(authorization.evidence?.providerConfigurationDigest) &&
      isSha256(authorization.evidence?.disposalProcedureDigest) &&
      issuedAt <= now + MAX_FUTURE_SKEW_MILLISECONDS &&
      Number.isFinite(expiresAt) &&
      expiresAt > now &&
      expiresAt > issuedAt &&
      expiresAt - issuedAt <= MAX_SYNTHETIC_ADMISSION_VALIDITY_MILLISECONDS &&
      authorization.keyId === keyIdFor(publicKey) &&
      verifyDocument(authorization, publicKey) &&
      // Requiring the same sources even for an empty list makes "no jobs" an attested inventory.
      JSON.stringify([...authorization.class39.inventorySources].sort()) ===
        JSON.stringify(inventorySources) &&
      authorization.class39.inventorySources.length === inventorySources.length,
  );
}

function digestSyntheticDatabaseTarget(value: string): string | undefined {
  try {
    const url = new URL(value);
    const sslmodes = url.searchParams.getAll('sslmode');
    if (
      !['postgres:', 'postgresql:'].includes(url.protocol) ||
      !url.hostname ||
      !url.port ||
      !/^\d+$/.test(url.port) ||
      !url.pathname ||
      url.pathname === '/' ||
      url.username ||
      url.password ||
      url.hash ||
      sslmodes.length !== 1 ||
      !['require', 'verify-full'].includes(sslmodes[0]) ||
      [...url.searchParams.keys()].some((key) => key !== 'sslmode')
    ) {
      return undefined;
    }
    return digestDocument({
      protocol: url.protocol,
      host: url.hostname.toLowerCase(),
      port: url.port,
      database: url.pathname,
      sslmode: sslmodes[0],
    });
  } catch {
    return undefined;
  }
}

function digestSyntheticEmails(value: string): string | undefined {
  const emails = value
    .split(',')
    .map((email) => email.trim().toLowerCase())
    .sort();
  if (
    emails.length === 0 ||
    emails.some(
      (email) =>
        !/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@example\.test$/.test(email),
    ) ||
    new Set(emails).size !== emails.length
  ) {
    return undefined;
  }
  return digestDocument(emails);
}

function normalizeHostname(value: string): string | undefined {
  const hostname = value.trim().toLowerCase().replace(/\.$/, '');
  return /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(hostname)
    ? hostname
    : undefined;
}

function isCommitSha(value: string): boolean {
  return /^[a-f0-9]{40}(?:[a-f0-9]{24})?$/i.test(value);
}

function isSha256(value: unknown): value is string {
  return typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value);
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
