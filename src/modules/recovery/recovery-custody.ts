import { appleDeletionTerminalEvents } from './deletion-provider-evidence';
import type { KeyObject } from 'node:crypto';
import {
  canonicalJson,
  comparePostgresLsn,
  digestDocument,
  keyIdFor,
  RecoveryEvidenceError,
  recoveryEvidenceInputOf,
  type RecoveryEvidenceInput,
  type RecoveryEvidenceStore,
  type SignedDocument,
  type SignedEvidenceRecord,
  type VerifiedRecoveryHead,
  validateRecoveryEvidenceInput,
  verifyRecoveryEvidenceSnapshot,
} from './recovery-evidence';
import {
  assertRecoveryFenceActive,
  recoveryEpochContext,
} from '../../common/database/recovery-epoch-context';

export const RECOVERY_CUSTODY = Symbol('RECOVERY_CUSTODY');

export type RetainedEvidenceObject = {
  versionId: string;
  retentionMode: 'COMPLIANCE';
  retainUntil: string;
  body: string;
};

export interface RecoveryCustodyReader {
  /**
   * Read the latest independently anchored pin and the exact versions it
   * references. The connector must establish currentness through a
   * linearizable read and authenticate version/retention metadata from the
   * custodian. An eventually consistent or caller-selected pin is insufficient.
   */
  readCurrent(environmentId: string): Promise<{
    records: readonly RetainedEvidenceObject[];
    anchor: RetainedEvidenceObject;
    pin: RetainedEvidenceObject;
  }>;
}

export type RecoveryPublicationRequest = Readonly<{
  environmentId: string;
  fenceRevision: string;
  leaseId: string;
  expectedPinVersion: string;
  expectedHeadDigest: string;
  input: RecoveryEvidenceInput;
}>;

export interface RecoveryCustodyPublisher {
  /**
   * Submit a typed request to an independent producer. It checks the active
   * fence revision, environment, workload and operation evidence before
   * signing, appends conditionally and publishes the independent pin.
   * It must return conflict only when no append was accepted.
   */
  requestAppend(
    request: RecoveryPublicationRequest,
  ): Promise<'accepted' | 'conflict'>;
}

const RUNTIME_EVIDENCE_EVENTS = new Set([
  'INTENT_RESERVED',
  'EFFECT_COMMITTED',
  'INTENT_CLOSED_NO_EFFECT',
  'DELETION_REQUEST_PREPARED',
  'DELETION_REJECTED_NO_COMMIT',
  'DELETION_IDENTITY_PREPARED',
  'DELETION_ACCEPTED',
  'SESSION_REVOKED',
  'IDENTITY_SUPPRESSED',
  'DELETION_PURGE_PREPARED',
  'DELETION_DATA_PURGED',
  'DELETION_PROVIDER_SIMULATED',
  'DELETION_APPLE_PREPARED',
  ...Object.values(appleDeletionTerminalEvents),
  'DELETION_STATUS_EXPIRY_PREPARED',
  'DELETION_STATUS_EXPIRED',
]);

export function isRuntimeRecoveryEvent(eventType: string): boolean {
  return RUNTIME_EVIDENCE_EVENTS.has(eventType);
}

export type RecoveryCustodyPin = SignedDocument & {
  custodyVersion: 1;
  versionsDigest: string;
  pinnedAt: string;
};

export type RecoveryCustodyCheckpoint = {
  head: VerifiedRecoveryHead;
  records: SignedEvidenceRecord[];
  pinVersion: string;
};

export function custodyVersionsDigest(
  records: readonly RetainedEvidenceObject[],
  anchor: RetainedEvidenceObject,
) {
  return digestDocument({
    records: records.map(({ versionId }) => versionId),
    anchor: anchor.versionId,
  });
}

export class VerifiedRecoveryCustody implements RecoveryEvidenceStore {
  private highest?: {
    sequence: number;
    digest: string;
    versionsDigest: string;
    pinnedAt: number;
  };

  constructor(
    private readonly reader: RecoveryCustodyReader,
    private readonly publisher: RecoveryCustodyPublisher,
    private readonly trust: {
      environmentId: string;
      logPublicKey: KeyObject;
      pinPublicKey: KeyObject;
      maxPinAgeMs: number;
      minimumRetentionUntil: (
        object: SignedEvidenceRecord | 'anchor' | 'pin',
      ) => number;
      now?: () => number;
    },
  ) {
    const { logPublicKey, pinPublicKey, maxPinAgeMs } = trust;
    if (
      logPublicKey.type !== 'public' ||
      pinPublicKey.type !== 'public' ||
      keyIdFor(logPublicKey) === keyIdFor(pinPublicKey) ||
      !trust.environmentId ||
      !Number.isSafeInteger(maxPinAgeMs) ||
      maxPinAgeMs <= 0
    )
      throw new RecoveryEvidenceError('Invalid custody trust configuration');
  }

  hasIndependentAuthorityKey(key: KeyObject): boolean {
    const id = keyIdFor(key);
    return (
      id !== keyIdFor(this.trust.logPublicKey) &&
      id !== keyIdFor(this.trust.pinPublicKey)
    );
  }

  async readCheckpoint(): Promise<RecoveryCustodyCheckpoint> {
    const { environmentId, logPublicKey, pinPublicKey } = this.trust;
    const { records, anchor, pin } =
      await this.reader.readCurrent(environmentId);
    const now = this.trust.now?.() ?? Date.now();
    if (!hasBoundedRecordCount(records))
      throw new RecoveryEvidenceError('Custody chain size is invalid');
    const all = [...records, anchor, pin];
    if (
      all.some(
        (object) =>
          !object ||
          typeof object.versionId !== 'string' ||
          !object.versionId ||
          object.versionId.length > 1024 ||
          typeof object.body !== 'string' ||
          object.retentionMode !== 'COMPLIANCE' ||
          !(Date.parse(object.retainUntil) > now),
      ) ||
      new Set(all.map((object) => object.versionId)).size !== all.length ||
      all.reduce((total, object) => total + Buffer.byteLength(object.body), 0) >
        64 * 1024 * 1024 ||
      records.some((object) => /[\r\n]/.test(object.body))
    ) {
      throw new RecoveryEvidenceError(
        'Custody versions or retention are invalid',
      );
    }
    const snapshot = verifyRecoveryEvidenceSnapshot(
      records.map((object) => object.body).join('\n') + '\n',
      anchor.body,
      pin.body,
      environmentId,
      logPublicKey,
      pinPublicKey,
    );
    const signedPin = JSON.parse(pin.body) as RecoveryCustodyPin;
    const pinnedAt = Date.parse(signedPin.pinnedAt);
    if (
      !snapshot.head ||
      signedPin.custodyVersion !== 1 ||
      signedPin.versionsDigest !== custodyVersionsDigest(records, anchor) ||
      !(pinnedAt <= now && now - pinnedAt <= this.trust.maxPinAgeMs) ||
      ![
        { metadata: anchor, subject: 'anchor' as const },
        { metadata: pin, subject: 'pin' as const },
        ...snapshot.records.map((subject, index) => ({
          metadata: records[index],
          subject,
        })),
      ].every(({ metadata, subject }) => {
        const minimum = this.trust.minimumRetentionUntil(subject);
        return (
          Number.isFinite(minimum) &&
          Date.parse(metadata.retainUntil) >= minimum
        );
      })
    ) {
      throw new RecoveryEvidenceError('Custody checkpoint is unavailable');
    }
    let previousEpoch = 0n;
    const positions = new Map<string, string>();
    for (const record of snapshot.records) {
      const epoch =
        record.authorityEpoch === undefined
          ? 0n
          : BigInt(record.authorityEpoch);
      const previousPosition = positions.get(record.sourceGeneration);
      if (
        epoch < previousEpoch ||
        (previousPosition !== undefined &&
          comparePostgresLsn(record.sourcePosition, previousPosition) < 0)
      )
        throw new RecoveryEvidenceError(
          'Custody epoch or source position regressed',
        );
      previousEpoch = epoch;
      positions.set(record.sourceGeneration, record.sourcePosition);
    }
    const recordVersionIds = records.map(({ versionId }) => versionId);
    const high = this.highest;
    if (
      high &&
      (snapshot.records[high.sequence - 1]?.digest !== high.digest ||
        digestDocument(recordVersionIds.slice(0, high.sequence)) !==
          high.versionsDigest ||
        pinnedAt < high.pinnedAt)
    )
      throw new RecoveryEvidenceError('Custody head regressed or forked');
    this.highest = {
      sequence: snapshot.head.sequence,
      digest: snapshot.head.digest,
      versionsDigest: digestDocument(recordVersionIds),
      pinnedAt,
    };
    return {
      head: snapshot.head,
      records: snapshot.records,
      pinVersion: pin.versionId,
    };
  }

  async verify() {
    return (await this.readCheckpoint()).head;
  }

  async readVerifiedRecords() {
    return (await this.readCheckpoint()).records;
  }

  readVerifiedRecordsWithoutAppendLock() {
    return this.readVerifiedRecords();
  }

  async appendIf(
    decide: (
      records: readonly SignedEvidenceRecord[],
    ) => RecoveryEvidenceInput | undefined,
  ) {
    const scope = recoveryEpochContext.getStore();
    if (!scope?.fenceRevision || !scope.fenceLeaseId || !scope.fenceActive)
      throw new RecoveryEvidenceError(
        'Custody write requires a verified fence',
      );
    assertRecoveryFenceActive();
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const snapshot = await this.readCheckpoint();
      const seal = snapshot.records.findIndex(
        (record) => record.digest === scope.evidenceDigest,
      );
      if (
        seal < 0 ||
        snapshot.records
          .slice(seal + 1)
          .some(
            (record) =>
              String(record.authorityEpoch) !== scope.epoch ||
              record.sourceGeneration !== scope.sourceGeneration ||
              record.schemaMarker !== scope.schemaMarker,
          )
      )
        throw new RecoveryEvidenceError(
          'Custody head does not extend the active epoch',
        );
      assertRecoveryFenceActive();
      const input = decide(snapshot.records);
      if (!input) return snapshot.head;
      if (
        !isRuntimeRecoveryEvent(input.eventType) ||
        input.sourceGeneration !== scope.sourceGeneration ||
        input.schemaMarker !== scope.schemaMarker
      )
        throw new RecoveryEvidenceError(
          'Custody write is outside its authority',
        );
      const event = { ...input, authorityEpoch: scope.epoch };
      validateRecoveryEvidenceInput(event);
      assertRecoveryFenceActive();
      const outcome = await this.publisher.requestAppend({
        environmentId: this.trust.environmentId,
        expectedPinVersion: snapshot.pinVersion,
        expectedHeadDigest: snapshot.head.digest,
        fenceRevision: scope.fenceRevision,
        leaseId: scope.fenceLeaseId,
        input: event,
      });
      if (outcome === 'conflict') continue;
      if (outcome !== 'accepted') break;
      const confirmed = await this.readCheckpoint();
      assertRecoveryFenceActive();
      const next = confirmed.records[snapshot.head.sequence];
      if (
        next?.eventId === event.eventId &&
        canonicalJson(recoveryEvidenceInputOf(next)) === canonicalJson(event) &&
        confirmed.records
          .slice(snapshot.head.sequence)
          .every(
            (record) =>
              String(record.authorityEpoch) === scope.epoch &&
              record.sourceGeneration === scope.sourceGeneration &&
              record.schemaMarker === scope.schemaMarker,
          )
      )
        return confirmed.head;
      break;
    }
    throw new RecoveryEvidenceError('Custody append is inconclusive');
  }
}

function hasBoundedRecordCount(records: unknown): boolean {
  return (
    Array.isArray(records) && records.length > 0 && records.length <= 100_000
  );
}
