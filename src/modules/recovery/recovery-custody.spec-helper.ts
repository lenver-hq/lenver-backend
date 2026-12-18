import { RecoveryCustodyProducer } from './recovery-custody-publisher';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import {
  type RecoveryCustodyReader,
  type RetainedEvidenceObject,
  VerifiedRecoveryCustody,
  custodyVersionsDigest,
} from './recovery-custody';
import {
  CustodyRecoveryEpochAuthority,
  type RecoveryFenceReader,
  type SignedRecoveryFence,
} from './recovery-custody-authority';
import {
  digestDocument,
  keyIdFor,
  type RecoveryEvidenceInput,
  type SignedEvidenceRecord,
  signDocument,
} from './recovery-evidence';
import type { PostgresRecoveryProvenance } from './recovery-postgres-observer';
import { REQUIRED_RECOVERY_WRITER_DIGEST } from './recovery-writers';

type Snapshot = Awaited<ReturnType<RecoveryCustodyReader['readCurrent']>>;
type FenceBody = Omit<SignedRecoveryFence, 'signature'>;

export function createCustodyFixture(
  initialDestination: PostgresRecoveryProvenance,
  origin = initialDestination,
  initialEpoch = '1',
  replayDigest = 'a'.repeat(64),
) {
  let now = Date.now();
  let destination = initialDestination;
  const environmentId = 'synthetic-custody';
  const log = generateKeyPairSync('ed25519');
  const pin = generateKeyPairSync('ed25519');
  const admin = generateKeyPairSync('ed25519');
  const retained: RetainedEvidenceObject[] = [];
  let head: SignedEvidenceRecord | undefined;
  let latest: Snapshot;
  let grant: SignedRecoveryFence;
  const activeLeases = new Set<string>();
  let waiting: (() => void) | undefined;
  let fencing = false;
  let available = true;
  let skipPin = false;
  let conflicts = 0;
  let attempts = 0;

  function object(body: unknown): RetainedEvidenceObject {
    return {
      versionId: randomUUID(),
      body: JSON.stringify(body),
      retentionMode: 'COMPLIANCE',
      retainUntil: new Date(now + 86_400_000).toISOString(),
    };
  }
  function append(input: RecoveryEvidenceInput) {
    const body = {
      ...input,
      evidenceVersion: 1 as const,
      environmentId,
      sequence: (head?.sequence ?? 0) + 1,
      previousDigest: head?.digest ?? '0'.repeat(64),
      keyId: keyIdFor(log.publicKey),
    };
    const digest = digestDocument(body);
    head = {
      ...body,
      digest,
      signature: sign(
        null,
        Buffer.from(digest, 'hex'),
        log.privateKey,
      ).toString('base64'),
    };
    retained.push(object(head));
    return head;
  }
  function publishPin() {
    if (!head) throw new Error('No fixture records');
    const anchorBody = {
      evidenceVersion: head.evidenceVersion,
      environmentId,
      sequence: head.sequence,
      eventId: head.eventId,
      digest: head.digest,
      sourceGeneration: head.sourceGeneration,
      schemaMarker: head.schemaMarker,
      sourcePosition: head.sourcePosition,
      keyId: keyIdFor(log.publicKey),
    };
    const anchor = object(signDocument(anchorBody, log.privateKey));
    latest = {
      records: [...retained],
      anchor,
      pin: object(
        signDocument(
          {
            ...anchorBody,
            keyId: keyIdFor(pin.publicKey),
            custodyVersion: 1,
            versionsDigest: custodyVersionsDigest(retained, anchor),
            pinnedAt: new Date(now).toISOString(),
          },
          pin.privateKey,
        ),
      ),
    };
  }
  function checkpoint(epoch: string, source = origin) {
    const event = append({
      ...source,
      occurredAt: new Date(now).toISOString(),
      eventId: randomUUID(),
      eventType: 'COVERAGE_SEAL',
      writerCoverageDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
      authorityEpoch: epoch,
    });
    publishPin();
    return { sealSequence: event.sequence, evidenceDigest: event.digest };
  }
  function signGrant(changes: Partial<FenceBody> = {}) {
    return signDocument(
      {
        kind: 'lenver-recovery-fence-v1',
        keyId: keyIdFor(admin.publicKey),
        environmentId,
        revision: '1',
        epoch: initialEpoch,
        state: 'ACTIVE',
        restoreId: 'synthetic-restore',
        originId: 'synthetic-target',
        destinationId: 'synthetic-target',
        origin,
        destination,
        ...linked,
        observationDigest: digestDocument({
          sourceGeneration: initialDestination.sourceGeneration,
          schemaMarker: initialDestination.schemaMarker,
          sourcePosition: initialDestination.sourcePosition,
        }),
        reconciliationDigest: 'b'.repeat(64),
        replayDigest,
        ...changes,
      },
      admin.privateKey,
    ) as SignedRecoveryFence;
  }
  const linked = checkpoint(initialEpoch);
  grant = signGrant();
  const reader: RecoveryCustodyReader = {
    readCurrent(scope) {
      if (!available || scope !== environmentId)
        return Promise.reject(new Error('Fixture unavailable'));
      return Promise.resolve(structuredClone(latest));
    },
  };
  const publisher = new RecoveryCustodyProducer(
    {
      underLiveLease(request, publish) {
        if (
          !activeLeases.has(request.leaseId) ||
          grant.state !== 'ACTIVE' ||
          request.environmentId !== environmentId ||
          request.fenceRevision !== grant.revision ||
          request.input.authorityEpoch !== grant.epoch
        )
          return Promise.reject(
            new Error('Fixture publication has no active lease'),
          );
        return publish();
      },
    },
    {
      append(request) {
        attempts++;
        if (conflicts > 0) {
          conflicts--;
          return Promise.resolve('conflict');
        }
        if (
          request.expectedHeadDigest !== head?.digest ||
          request.expectedPinVersion !== latest.pin.versionId
        )
          return Promise.resolve('conflict');
        const record = append(request.input);
        return Promise.resolve({
          environmentId,
          sequence: record.sequence,
          digest: record.digest,
          eventId: record.eventId,
          previousDigest: record.previousDigest,
          objectVersionId: retained[record.sequence - 1].versionId,
        });
      },
    },
    {
      confirm(record) {
        if (record.digest !== head?.digest)
          return Promise.reject(new Error('Fixture pin conflict'));
        if (!skipPin) publishPin();
        return Promise.resolve();
      },
    },
  );
  const fence: RecoveryFenceReader = {
    async withLease(scope, work) {
      if (scope !== environmentId || fencing) throw new Error('Fixture fenced');
      const leaseId = randomUUID();
      activeLeases.add(leaseId);
      try {
        return await work(structuredClone(grant), leaseId);
      } finally {
        activeLeases.delete(leaseId);
        if (activeLeases.size === 0) waiting?.();
      }
    },
  };
  const custody = new VerifiedRecoveryCustody(reader, publisher, {
    environmentId,
    logPublicKey: log.publicKey,
    pinPublicKey: pin.publicKey,
    maxPinAgeMs: 10_000,
    minimumRetentionUntil: () => now + 60_000,
    now: () => now,
  });
  function authority(
    readReleasedProjection?: (grant: SignedRecoveryFence) => Promise<boolean>,
  ) {
    return new CustodyRecoveryEpochAuthority(fence, custody, {
      environmentId,
      authorityPublicKey: admin.publicKey,
      expectedDestinationId: 'synthetic-target',
      currentDestination: () => Promise.resolve(destination),
      readReleasedProjection,
    });
  }
  return {
    custody,
    authority,
    signGrant,
    checkpoint,
    publishPin,
    append,
    currentGrant: () => structuredClone(grant),
    setGrant: (value: SignedRecoveryFence) => {
      grant = value;
    },
    setDestination: (value: PostgresRecoveryProvenance) => {
      destination = value;
    },
    snapshot: () => structuredClone(latest),
    replaceFirstVersion: () => {
      retained[0] = { ...retained[0], versionId: randomUUID() };
      publishPin();
    },
    restoreSnapshot: (value: Snapshot) => {
      latest = value;
    },
    setAvailable: (value: boolean) => {
      available = value;
    },
    setSkipPin: (value: boolean) => {
      skipPin = value;
    },
    setConflicts: (value: number) => {
      conflicts = value;
    },
    advanceClock: (milliseconds: number) => {
      now += milliseconds;
    },
    attempts: () => attempts,
    async fenceAfterDrain(changes: Partial<FenceBody>) {
      fencing = true;
      try {
        if (activeLeases.size)
          await new Promise<void>((resolve) => {
            waiting = resolve;
          });
        grant = signGrant({ ...changes, state: 'FENCED' });
      } finally {
        waiting = undefined;
        fencing = false;
      }
    },
  };
}
