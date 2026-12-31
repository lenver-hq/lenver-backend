import { recoveryEpochContext } from '../../common/database/recovery-epoch-context';
import type { RecoveryEpoch } from '../../common/database/recovery-epoch-context';
import { isRecoveryEpoch, type RecoveryEpochService } from './recovery-epoch';
import {
  DIRECT_WRITERS,
  verifyWriterDisposition,
  type SignedWriterDisposition,
} from './recovery-writer-disposition';
import { Injectable } from '@nestjs/common';
import { readFile } from 'node:fs/promises';
import { createPublicKey, type KeyObject } from 'node:crypto';
import {
  type RecoveryEvidenceReader,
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
  reconcileRecoveryInventories,
  reconcileRecoveryEventLinks,
  type SignedRecoveryReconciliationManifest,
} from './recovery-reconciliation';
import {
  verifyRecoveryReplayPlan,
  type RecoveryReplayPlan,
} from './recovery-epoch-replay';

import {
  inventoryCutOf,
  matchesDestinationCheckpoint,
  verifyObservationCheckpoint,
  type SignedRestoreObservation,
} from './recovery-observation';
export type { SignedRestoreObservation } from './recovery-observation';

const MAX_DOCUMENT_AGE_MILLISECONDS = 120_000;
const MAX_FUTURE_SKEW_MILLISECONDS = 30_000;
const MAX_SYNTHETIC_ADMISSION_VALIDITY_MILLISECONDS = 24 * 60 * 60 * 1000;

export type SignedAdmissionAuthorization = SignedDocument & {
  documentVersion: 1;
  decision: 'OPEN';
  environmentId: string;
  evidenceSequence: number;
  evidenceDigest: string;
  observationDigest: string;
  reconciliationDigest: string;
  authorizedAt: string;
  writerDispositionDigest?: string;
  keyId: string;
};

export type RecoveryAdmissionOptions = {
  store: RecoveryEvidenceReader;
  environmentId: string;
  currentObservation: () => Promise<SignedRestoreObservation | undefined>;
  currentProvenance: () => Promise<PostgresRecoveryProvenance>;
  observationPublicKey: string | KeyObject;
  reconciliationPath: string;
  authorizationPath: string;
  operatorPublicKey: string | KeyObject;
  writerDisposition?: () => Promise<SignedWriterDisposition>;
  runtimeBinding?: {
    serviceId: string;
    backendCommit: string;
    destinationId: string;
  };
  integratedWriters: readonly string[];
  now?: () => number;
  epochs?: RecoveryEpochService;
};

export function recoveryAdmissionRouteKey(request: {
  method: string;
  baseUrl?: string;
  path?: string;
  route?: { path?: unknown };
}): string {
  const routePath =
    typeof request.route?.path === 'string' ? request.route.path : request.path;
  const path = `/${[request.baseUrl, routePath]
    .filter(Boolean)
    .join('/')}`.replace(/\/{2,}/g, '/');
  const canonicalPath = path.replace(/^\/v1(?=\/auth\/)/, '');
  return `${request.method.toUpperCase()} ${canonicalPath}`;
}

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
  recoveryEpoch: string;
  recoveryReplayDigest: string;
  recoveryEvidenceDigest: string;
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
    private readonly recoveredRuntime?: {
      epochs: RecoveryEpochService;
      integratedWriters: readonly string[];
    },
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
    try {
      const epochs = this.recoveredRuntime?.epochs ?? this.options?.epochs;
      return await (epochs
        ? epochs.withCurrent(() => this.verifyAdmission())
        : this.verifyAdmission());
    } catch {
      return false;
    }
  }

  private async verifyAdmission(): Promise<boolean> {
    const epoch = recoveryEpochContext.getStore();
    if (epoch?.reopenReadbackDigest) {
      return REQUIRED_RECOVERY_WRITERS.every(
        (writer) =>
          // This disposition is covered by the signed recovery review.
          writer === 'authorized direct SQL/job writers' ||
          this.recoveredRuntime?.integratedWriters.includes(writer),
      );
    }
    if (!this.options || !this.observationPublicKey || !this.operatorPublicKey)
      return false;
    try {
      const latest = epoch?.fenceRevision
        ? undefined
        : await this.options.store.verify();
      const records = await this.options.store.readVerifiedRecords();
      const head =
        latest ??
        records.find((record) => record.digest === epoch?.evidenceDigest);
      if (!head) return false;
      const sealedPrefix = records.slice(0, head.sequence);
      const observation = await this.options.currentObservation();
      if (!observation) return false;
      if (observation.restoreDetected) this.restoreDetected = true;
      if (observation.restoreDetected) return false;
      const provenance = await this.options.currentProvenance();
      if (
        head.eventType !== 'COVERAGE_SEAL' ||
        head.writerCoverageDigest !== REQUIRED_RECOVERY_WRITER_DIGEST ||
        observation.documentVersion !== 2 ||
        observation.environmentId !== this.options.environmentId ||
        observation.keyId !== keyIdFor(this.observationPublicKey) ||
        typeof observation.restoreDetected !== 'boolean' ||
        typeof observation.restoreId !== 'string' ||
        observation.restoreId.length === 0 ||
        (epoch?.restoreId !== undefined &&
          epoch.restoreId !== observation.restoreId) ||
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
      if (
        (epoch?.reconciliationDigest !== undefined &&
          epoch.reconciliationDigest !== digestDocument(reconciliation)) ||
        !isCompleteReconciliation(
          reconciliation,
          epoch?.fenceRevision ? sealedPrefix : records,
          head,
          observation,
          this.options.environmentId,
          this.operatorPublicKey,
          this.observationPublicKey,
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
        !REQUIRED_RECOVERY_WRITERS.every(
          (writer) =>
            writer === DIRECT_WRITERS ||
            this.options?.integratedWriters.includes(writer),
        )
      )
        return false;
      if (!this.options.integratedWriters.includes(DIRECT_WRITERS)) {
        const binding = this.options.runtimeBinding;
        if (
          !binding ||
          !epoch?.fenceRevision ||
          !this.options.writerDisposition ||
          binding.destinationId !== observation.checkpoint.destinationId ||
          keyIdFor(this.observationPublicKey) ===
            keyIdFor(this.operatorPublicKey)
        )
          return false;
        const proof = await this.options.writerDisposition();
        if (
          !verifyWriterDisposition(proof, {
            ...binding,
            environmentId: this.options.environmentId,
            fenceRevision: epoch.fenceRevision,
            epoch: epoch.epoch,
            provenance,
            authorizationDigest: authorization.writerDispositionDigest,
            publicKey: this.observationPublicKey,
            now: this.options.now?.() ?? Date.now(),
          })
        )
          return false;
      }
      this.restoreDetected = false;
      return true;
    } catch {
      return false;
    }
  }

  async isWriterCovered(writer: string): Promise<boolean> {
    if (this.syntheticLaneRequested)
      return SYNTHETIC_STAGING_WRITERS.includes(writer) && this.isOpen();
    return (
      REQUIRED_RECOVERY_WRITERS.includes(writer) &&
      (
        this.recoveredRuntime?.integratedWriters ??
        this.options?.integratedWriters
      )?.includes(writer) === true &&
      this.isOpen()
    );
  }

  async isRouteAdmitted(route: string): Promise<boolean> {
    if (!this.syntheticLaneRequested) {
      if (
        this.recoveredRuntime &&
        (route === 'GET /accounts' ||
          SYNTHETIC_STAGING_QUERY_ROUTES.includes(route))
      ) {
        try {
          return await this.recoveredRuntime.epochs.withCurrent(
            async () =>
              Boolean(recoveryEpochContext.getStore()?.reopenReadbackDigest) &&
              this.verifyAdmission(),
          );
        } catch {
          return false;
        }
      }
      return this.isWriterCovered(route);
    }
    return (
      (SYNTHETIC_STAGING_QUERY_ROUTES.includes(route) ||
        SYNTHETIC_STAGING_WRITERS.includes(route)) &&
      this.isOpen()
    );
  }

  isSyntheticLaneRequested(): boolean {
    return this.syntheticLaneRequested;
  }

  async withSyntheticEpoch<T>(
    route: string,
    work: () => Promise<T>,
  ): Promise<T> {
    if (
      !this.syntheticLaneRequested ||
      (!SYNTHETIC_STAGING_WRITERS.includes(route) &&
        !SYNTHETIC_STAGING_QUERY_ROUTES.includes(route))
    )
      throw new Error('Synthetic recovery authority is unavailable');
    const epoch = await this.currentSyntheticEpoch();
    if (!epoch)
      throw new Error('Synthetic recovery authorization is unavailable');
    return recoveryEpochContext.run(Object.freeze(epoch), work);
  }

  async currentSyntheticEpoch(): Promise<RecoveryEpoch | undefined> {
    const lane = this.syntheticLane;
    const key = this.syntheticAdmissionPublicKey;
    if (!this.syntheticLaneRequested || !lane || !key) return undefined;
    const authorization = await this.readSyntheticAuthorization(lane, key);
    if (!authorization) return undefined;
    return {
      epoch: authorization.recoveryEpoch,
      sourceGeneration: authorization.sourceGeneration,
      schemaMarker: authorization.schemaMarker,
      replayDigest: authorization.recoveryReplayDigest,
      evidenceDigest: authorization.recoveryEvidenceDigest,
      reconciliationDigest: digestDocument(authorization),
      restoreId: `synthetic:${authorization.databaseId}`,
      recoveryBindingDigest: digestDocument(authorization),
      fenceActive: () => Date.now() < Date.parse(authorization.expiresAt),
    };
  }

  private async isSyntheticLaneOpen(): Promise<boolean> {
    const lane = this.syntheticLane;
    const publicKey = this.syntheticAdmissionPublicKey;
    if (!lane || !publicKey || !lane.stagingEnabled || !lane.productionRuntime)
      return false;
    return Boolean(await this.readSyntheticAuthorization(lane, publicKey));
  }

  private async readSyntheticAuthorization(
    lane: SyntheticLaneAdmissionOptions,
    publicKey: KeyObject,
  ): Promise<SignedDisposableSyntheticAdmission | undefined> {
    if (!lane.stagingEnabled || !lane.productionRuntime) return undefined;
    try {
      const raw = await readFile(lane.authorizationPath, 'utf8');
      if (Buffer.byteLength(raw, 'utf8') > 32 * 1024) return undefined;
      const authorization =
        parseSignedDocument<SignedDisposableSyntheticAdmission>(raw);
      if (
        !isValidSyntheticLaneAuthorization(
          authorization,
          lane,
          publicKey,
          lane.now?.() ?? Date.now(),
        )
      )
        return undefined;
      const provenance = await lane.currentProvenance();
      return Date.parse(authorization.expiresAt) >
        (lane.now?.() ?? Date.now()) &&
        authorization.sourceGeneration === provenance.sourceGeneration &&
        authorization.schemaMarker === provenance.schemaMarker
        ? authorization
        : undefined;
    } catch {
      return undefined;
    }
  }
}

export async function createDefaultRecoveryAdmission(
  provenance: () => Promise<PostgresRecoveryProvenance>,
  store: RecoveryEvidenceReader | null,
  epochs: RecoveryEpochService,
): Promise<RecoveryAdmissionService> {
  const syntheticLaneAdmission =
    await createDefaultSyntheticLaneAdmission(provenance);
  if (syntheticLaneAdmission) return syntheticLaneAdmission;

  const recoveredRuntime = {
    epochs,
    integratedWriters: INTEGRATED_RECOVERY_WRITERS,
  };
  const recoveredOnly = () =>
    new RecoveryAdmissionService(undefined, undefined, false, recoveredRuntime);
  const environmentId = process.env.LENVER_RECOVERY_ENVIRONMENT_ID;
  const observationPath = process.env.LENVER_RECOVERY_OBSERVATION_PATH;
  const reconciliationPath = process.env.LENVER_RECOVERY_RECONCILIATION_PATH;
  const authorizationPath = process.env.LENVER_RECOVERY_AUTHORIZATION_PATH;
  const observationPublicKeyPath =
    process.env.LENVER_RECOVERY_OBSERVATION_PUBLIC_KEY_PATH;
  const operatorPublicKeyPath =
    process.env.LENVER_RECOVERY_OPERATOR_PUBLIC_KEY_PATH;
  const writerDispositionPath =
    process.env.LENVER_RECOVERY_WRITER_DISPOSITION_PATH;
  if (
    !environmentId ||
    !store ||
    !observationPath ||
    !reconciliationPath ||
    !authorizationPath ||
    !observationPublicKeyPath ||
    !operatorPublicKeyPath
  ) {
    return recoveredOnly();
  }

  try {
    const [observationPublicKey, operatorPublicKey] = await Promise.all([
      readFile(observationPublicKeyPath, 'utf8'),
      readFile(operatorPublicKeyPath, 'utf8'),
    ]);
    if (
      ![observationPublicKey, operatorPublicKey].every((pem) =>
        pem.trim().startsWith('-----BEGIN PUBLIC KEY-----'),
      )
    )
      return recoveredOnly();
    return new RecoveryAdmissionService(
      {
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
        writerDisposition: writerDispositionPath
          ? async () =>
              parseSignedDocument<SignedWriterDisposition>(
                await readFile(writerDispositionPath, 'utf8'),
              )
          : undefined,
        runtimeBinding: {
          serviceId: process.env.RENDER_SERVICE_ID ?? '',
          backendCommit: process.env.RENDER_GIT_COMMIT ?? '',
          destinationId: process.env.LENVER_RECOVERY_DATABASE_TARGET_ID ?? '',
        },
        integratedWriters: INTEGRATED_RECOVERY_WRITERS,
        epochs,
      },
      undefined,
      false,
      recoveredRuntime,
    );
  } catch {
    return recoveredOnly();
  }
}

export async function createDefaultSyntheticLaneAdmission(
  provenance: () => Promise<PostgresRecoveryProvenance>,
): Promise<RecoveryAdmissionService | undefined> {
  if (!syntheticStagingRequested()) return undefined;

  const authorizationPath = process.env.LENVER_SYNTHETIC_STAGING_ADMISSION_PATH;
  const publicKeyPath =
    process.env.LENVER_SYNTHETIC_STAGING_ADMISSION_PUBLIC_KEY_PATH;
  const environmentId = process.env.LENVER_SYNTHETIC_STAGING_ENVIRONMENT_ID;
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
  const databaseTarget = process.env.LENVER_SYNTHETIC_STAGING_DATABASE_TARGET;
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
    isRecoveryEpoch(authorization.recoveryEpoch) &&
    isSha256(authorization.recoveryReplayDigest) &&
    isSha256(authorization.recoveryEvidenceDigest) &&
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

export function isCompleteReconciliation(
  manifest: SignedRecoveryReconciliationManifest,
  records: SignedEvidenceRecord[],
  head: Awaited<ReturnType<RecoveryEvidenceReader['verify']>>,
  observation: SignedRestoreObservation,
  environmentId: string,
  operatorKey: KeyObject,
  inventoryKey: KeyObject,
  now: number,
): boolean {
  if (
    manifest.documentVersion !== 2 ||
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
    records.at(-1)?.digest !== head.digest ||
    !verifyObservationCheckpoint(observation.checkpoint, records) ||
    observation.checkpoint.environmentId !== environmentId ||
    observation.checkpoint.restoreId !== observation.restoreId ||
    observation.checkpoint.restoreDetected !== observation.restoreDetected ||
    observation.checkpoint.schemaChecksum !== observation.schemaChecksum ||
    !matchesDestinationCheckpoint(observation, observation.checkpoint) ||
    observation.referenceInventoryDigest !==
      digestDocument(manifest.referenceInventory) ||
    observation.destinationInventoryDigest !==
      digestDocument(manifest.destinationInventory)
  )
    return false;

  const inventory = reconcileRecoveryInventories({
    reference: manifest.referenceInventory,
    destination: manifest.destinationInventory,
    publicKey: inventoryKey,
    expectedCut: inventoryCutOf(
      observation.checkpoint,
      observation.referenceKeyId,
    ),
    expectedDestination: {
      sourceGeneration: observation.sourceGeneration,
      schemaMarker: observation.schemaMarker,
      sourcePosition: observation.sourcePosition,
    },
  });
  const expected = reconcileRecoveryEventLinks(
    manifest.referenceInventory,
    manifest.destinationInventory,
    records,
  );
  if (inventory.environmentBlocked || expected.some((item) => item.blocked))
    return false;
  const outcomes = new Map(expected.map((item) => [item.eventId, item]));
  const deletedHolders = new Set(
    records
      .filter((record) => record.eventType === 'DELETION_DATA_PURGED')
      .flatMap((record) =>
        record.holderRef && outcomes.get(record.eventId)?.blocked === false
          ? [record.holderRef]
          : [],
      ),
  );
  const expiredHolders = new Set(
    records
      .filter((record) => record.eventType === 'DELETION_STATUS_EXPIRED')
      .flatMap((record) =>
        record.holderRef &&
        outcomes.get(record.eventId)?.state === 'LEGITIMATELY_REMOVED'
          ? [record.holderRef]
          : [],
      ),
  );
  const confirmedProviderHolders = new Set(
    records
      .filter((record) => record.eventType === 'PROVIDER_REVOCATION_CONFIRMED')
      .flatMap((record) =>
        record.holderRef && outcomes.get(record.eventId)?.blocked === false
          ? [record.holderRef]
          : [],
      ),
  );
  const financialDatasets = new Set([
    'accounts',
    'categories',
    'mvp_accounts',
    'transactions',
    'mvp_balance_checks',
    'mvp_expense_recoveries',
    'mvp_movement_versions',
    'mvp_check_replacements',
    'mvp_base_versions',
    'mvp_attribution_versions',
    'mvp_check_resolution_events',
    'mvp_check_resolution_state',
    'idempotency_keys',
    'mvp_protected_receipt_anchors',
    'account_creation_receipts',
  ]);
  const inventoryResolved = inventory.findings.every((finding) => {
    if (
      finding.dataset === 'refresh_sessions' &&
      (finding.state === 'CONFIRMED_LOST' || finding.state === 'DIVERGENT')
    )
      return true;
    if (
      finding.dataset &&
      financialDatasets.has(finding.dataset) &&
      finding.state === 'CONFIRMED_LOST' &&
      finding.holderRef &&
      deletedHolders.has(finding.holderRef)
    )
      return true;
    if (
      ['users', 'auth_identities'].includes(finding.dataset ?? '') &&
      finding.state === 'CONFIRMED_LOST' &&
      finding.holderRef &&
      deletedHolders.has(finding.holderRef)
    )
      return true;
    if (
      finding.dataset === 'account_deletion_requests' &&
      finding.state === 'CONFIRMED_LOST' &&
      finding.holderRef &&
      expiredHolders.has(finding.holderRef)
    )
      return true;
    if (
      ['provider_revocation_state', 'provider_revocation_evidence'].includes(
        finding.dataset ?? '',
      ) &&
      finding.state === 'CONFIRMED_LOST' &&
      finding.holderRef &&
      confirmedProviderHolders.has(finding.holderRef)
    )
      return true;
    return false;
  });
  if (!inventoryResolved) return false;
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
      record.blocked === false &&
      item?.state === record.state &&
      item.operationRef === record.operationRef &&
      item.holderRef === record.holderRef
    );
  });
}

/** Validate the sealed source and permit only restrictions the signed replay can restore. */
export function isReplayableReconciliation(
  manifest: SignedRecoveryReconciliationManifest,
  records: SignedEvidenceRecord[],
  head: Awaited<ReturnType<RecoveryEvidenceReader['verify']>>,
  observation: SignedRestoreObservation,
  environmentId: string,
  operatorKey: KeyObject,
  inventoryKey: KeyObject,
  referenceKey: Buffer,
  plan: RecoveryReplayPlan,
  now: number,
): boolean {
  if (
    manifest.documentVersion !== 2 ||
    manifest.decision !== 'RECONCILING' ||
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
    records.at(-1)?.digest !== head.digest ||
    !verifyObservationCheckpoint(observation.checkpoint, records) ||
    observation.checkpoint.environmentId !== environmentId ||
    observation.checkpoint.restoreId !== observation.restoreId ||
    observation.checkpoint.restoreDetected !== observation.restoreDetected ||
    observation.checkpoint.schemaChecksum !== observation.schemaChecksum ||
    !matchesDestinationCheckpoint(observation, observation.checkpoint) ||
    observation.referenceInventoryDigest !==
      digestDocument(manifest.referenceInventory) ||
    observation.destinationInventoryDigest !==
      digestDocument(manifest.destinationInventory) ||
    !verifyRecoveryReplayPlan(records, plan, referenceKey)
  )
    return false;

  const { referenceInventory: reference, destinationInventory: destination } =
    manifest;
  const expectedCut = inventoryCutOf(
    observation.checkpoint,
    observation.referenceKeyId,
  );
  const inventory = reconcileRecoveryInventories({
    reference,
    destination,
    publicKey: inventoryKey,
    expectedCut,
    expectedDestination: {
      sourceGeneration: observation.sourceGeneration,
      schemaMarker: observation.schemaMarker,
      sourcePosition: observation.sourcePosition,
    },
  });
  if (inventory.environmentBlocked) return false;

  const deletionOperationRefs = new Set(
    plan.tombstones.map(({ evidence }) => evidence.operationRef),
  );
  const replayedHolderRefs = new Set(
    plan.blockedHolders.map(({ holderRef }) => holderRef),
  );
  const revokedIdentityRefs = new Set(
    plan.revokedAppleMethods.map(({ identityRef }) => identityRef),
  );
  const expiredHolderRefs = new Set(
    records
      .filter((record) => record.eventType === 'DELETION_STATUS_EXPIRED')
      .flatMap((record) => (record.holderRef ? [record.holderRef] : [])),
  );
  const financialDatasets = new Set([
    'accounts',
    'categories',
    'mvp_accounts',
    'transactions',
    'mvp_balance_checks',
    'mvp_expense_recoveries',
    'mvp_movement_versions',
    'mvp_check_replacements',
    'mvp_base_versions',
    'mvp_attribution_versions',
    'mvp_check_resolution_events',
    'mvp_check_resolution_state',
    'idempotency_keys',
    'mvp_protected_receipt_anchors',
    'account_creation_receipts',
  ]);
  if (
    inventory.findings.some((finding) => {
      if (
        finding.state === 'DIVERGENT' &&
        finding.dataset === 'refresh_sessions'
      )
        return false;
      if (
        finding.state === 'CONFIRMED_LOST' &&
        finding.dataset === 'account_deletion_tombstones' &&
        finding.holderRef &&
        replayedHolderRefs.has(finding.holderRef)
      )
        return false;
      if (
        finding.state === 'CONFIRMED_LOST' &&
        finding.dataset === 'account_deletion_requests' &&
        finding.holderRef &&
        expiredHolderRefs.has(finding.holderRef)
      )
        return false;
      if (
        (finding.state === 'CONFIRMED_LOST' || finding.state === 'DIVERGENT') &&
        finding.dataset === 'account_deletion_requests' &&
        finding.holderRef &&
        plan.tombstones.some(
          ({ evidence }) => evidence.holderRef === finding.holderRef,
        )
      )
        return false;
      if (
        (finding.state === 'CONFIRMED_LOST' || finding.state === 'DIVERGENT') &&
        finding.dataset &&
        financialDatasets.has(finding.dataset) &&
        finding.holderRef &&
        replayedHolderRefs.has(finding.holderRef)
      )
        return false;
      if (
        finding.state === 'DIVERGENT' &&
        finding.dataset === 'users' &&
        finding.holderRef &&
        replayedHolderRefs.has(finding.holderRef)
      )
        return false;
      if (
        finding.state === 'DIVERGENT' &&
        finding.dataset === 'auth_identities' &&
        finding.holderRef &&
        plan.revokedAppleMethods.some(
          (method) => method.evidence.holderRef === finding.holderRef,
        )
      )
        return false;
      if (
        finding.state === 'CONFIRMED_LOST' &&
        finding.dataset &&
        ['provider_revocation_state', 'provider_revocation_evidence'].includes(
          finding.dataset,
        ) &&
        finding.holderRef &&
        plan.revokedAppleMethods.some(
          (method) => method.evidence.holderRef === finding.holderRef,
        )
      )
        return false;
      return true;
    })
  )
    return false;

  const expectedEvents = reconcileRecoveryEventLinks(
    reference,
    destination,
    records,
  );
  if (
    !Array.isArray(manifest.items) ||
    manifest.items.length !== expectedEvents.length
  )
    return false;
  const items = new Map(manifest.items.map((item) => [item.eventId, item]));
  if (items.size !== manifest.items.length) return false;
  const eventsById = new Map(records.map((record) => [record.eventId, record]));
  return expectedEvents.every((event) => {
    const item = items.get(event.eventId);
    if (
      !item ||
      item.operationRef !== event.operationRef ||
      item.holderRef !== event.holderRef ||
      item.state !== event.state
    )
      return false;
    if (
      event.state === 'PRESERVED' ||
      event.state === 'LEGITIMATELY_REMOVED' ||
      event.state === 'REJECTED_NO_COMMIT'
    )
      return true;
    const record = eventsById.get(event.eventId);
    if (!record) return false;
    const deletionOperation = record.operationRef
      ? deletionOperationRefs.has(record.operationRef)
      : false;
    const replayableEvent =
      (deletionOperation &&
        [
          'DELETION_REQUEST_PREPARED',
          'DELETION_IDENTITY_PREPARED',
          'DELETION_ACCEPTED',
          'SESSION_REVOKED',
          'IDENTITY_SUPPRESSED',
          'DELETION_PURGE_PREPARED',
          'DELETION_DATA_PURGED',
        ].includes(record.eventType)) ||
      (record.eventType === 'PROVIDER_REVOCATION_CONFIRMED' &&
        record.identityRef &&
        revokedIdentityRefs.has(record.identityRef));
    if (!replayableEvent) return false;
    return (
      event.state === 'INCONCLUSIVE' ||
      event.state === 'CONFIRMED_LOST' ||
      (event.state === 'DIVERGENT' && record.eventType === 'SESSION_REVOKED')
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

export function isFresh(issuedAt: string, now: number): boolean {
  const issuedAtMilliseconds = Date.parse(issuedAt);
  return (
    Number.isFinite(issuedAtMilliseconds) &&
    issuedAtMilliseconds <= now + MAX_FUTURE_SKEW_MILLISECONDS &&
    now - issuedAtMilliseconds <= MAX_DOCUMENT_AGE_MILLISECONDS
  );
}
