import { createPublicKey, type KeyObject } from 'node:crypto';
import type {
  B2RetainedEvidenceReader,
  B2RetainedEvidenceWriter,
} from './recovery-b2-reader';
import {
  custodyVersionsDigest,
  type RetainedEvidenceObject,
} from './recovery-custody';
import type { RecoveryAuthorityClient } from './recovery-remote-connectors';
import {
  checkpoint,
  MAX_RECORDS,
  object,
  pinPointer,
  samePointer,
  type Checkpoint,
} from './recovery-remote-protocol';
import {
  digestDocument,
  keyIdFor,
  signDocument,
  verifyRecoveryEvidenceSnapshot,
} from './recovery-evidence';

type EvidenceVersions = {
  recordVersions: string[];
  anchorVersion: string;
};

// Run in K's trust domain. Only the first call writes B2. Persist its returned
// version before commit; a retry must reuse exactly the retained version.
export class RetainedRecoveryPinPublisher {
  private readonly pinPublicKey: KeyObject;

  constructor(
    private readonly environmentId: string,
    private readonly logPublicKey: KeyObject,
    private readonly pinPrivateKey: KeyObject,
    private readonly minimumRetentionUntil: number,
    private readonly logObjects: Pick<B2RetainedEvidenceReader, 'read'>,
    private readonly pinObjects: Pick<B2RetainedEvidenceReader, 'read'>,
    private readonly pinWriter: Pick<B2RetainedEvidenceWriter, 'append'>,
    private readonly authorities: {
      indexRead: RecoveryAuthorityClient;
      indexWrite: RecoveryAuthorityClient;
      floorRead: RecoveryAuthorityClient;
      floorWrite: RecoveryAuthorityClient;
    },
  ) {
    this.pinPublicKey = createPublicKey(pinPrivateKey);
    if (keyIdFor(logPublicKey) === keyIdFor(this.pinPublicKey))
      throw new Error('Recovery pin requires independent signing authority');
  }

  async retain(
    expected: Checkpoint | null,
    versions: EvidenceVersions,
  ): Promise<Checkpoint> {
    this.assertExtension(expected, versions);
    const { anchor, records } = await this.readEvidence(versions);
    const { signature, ...head } = object(JSON.parse(anchor.body));
    void signature;
    const pin = signDocument(
      {
        ...head,
        keyId: keyIdFor(this.pinPublicKey),
        custodyVersion: 1,
        versionsDigest: custodyVersionsDigest(records, anchor),
        pinnedAt: new Date().toISOString(),
      },
      this.pinPrivateKey,
    );
    const body = JSON.stringify(pin);
    const headDigest = this.verify(records, anchor, body, expected);
    const pinVersion = await this.pinWriter.append(
      `pin-${records.length}-${headDigest}`,
      body,
    );
    const readback = await this.pinObjects.read(pinVersion);
    this.assertRetained(readback);
    if (readback.body !== body || readback.versionId !== pinVersion)
      throw new Error('Recovery pin immutable readback differs');
    return checkpoint(
      {
        ...versions,
        environmentId: this.environmentId,
        sequence: records.length,
        headDigest,
        pinVersion,
      },
      this.environmentId,
    );
  }

  async commit(
    expected: Checkpoint | null,
    candidate: Checkpoint,
    publicationId?: string,
  ): Promise<Checkpoint> {
    const next = checkpoint(candidate, this.environmentId);
    this.assertExtension(expected, next);
    const [{ anchor, records }, pin] = await Promise.all([
      this.readEvidence(next),
      this.pinObjects.read(next.pinVersion),
    ]);
    this.assertRetained(pin);
    if (
      pin.versionId !== next.pinVersion ||
      this.verify(records, anchor, pin.body, expected) !== next.headDigest
    )
      throw new Error('Recovery checkpoint does not match its retained pin');
    const compareTo = expected ? pinPointer(expected) : null;
    const update = {
      environmentId: this.environmentId,
      expected: compareTo,
      next,
    };
    // Advance the independent floor first. Between the two durable commits,
    // disagreement denies reads. A recovery attempt reuses this same pointer.
    const advanced = pinPointer(
      await this.authorities.floorWrite.post('/v1/pin-floor/advance', {
        ...update,
        next: pinPointer(next),
        publicationId,
      }),
    );
    if (!samePointer(next, advanced))
      throw new Error('Independent pin floor was not confirmed');
    await this.authorities.indexWrite.post('/v1/checkpoint/commit', {
      ...update,
      authorization: signDocument(
        {
          kind: 'lenver-custody-k-commit-v1',
          digest: digestDocument(update),
        },
        this.pinPrivateKey,
      ),
    });
    const observed = checkpoint(
      await this.authorities.indexRead.post('/v1/checkpoint/current', {
        environmentId: this.environmentId,
      }),
      this.environmentId,
    );
    const floor = pinPointer(
      await this.authorities.floorRead.post('/v1/pin-floor/current', {
        environmentId: this.environmentId,
      }),
    );
    if (
      digestDocument(observed) !== digestDocument(next) ||
      !samePointer(observed, floor)
    )
      throw new Error('Recovery checkpoint publication is inconclusive');
    return observed;
  }

  private assertExtension(expected: Checkpoint | null, next: EvidenceVersions) {
    const current = expected && checkpoint(expected, this.environmentId);
    if (
      next.recordVersions.length < 1 ||
      next.recordVersions.length > MAX_RECORDS ||
      new Set([...next.recordVersions, next.anchorVersion]).size !==
        next.recordVersions.length + 1 ||
      (current &&
        (next.recordVersions.length !== current.sequence + 1 ||
          !current.recordVersions.every(
            (version, i) => version === next.recordVersions[i],
          )))
    )
      throw new Error(
        'Recovery checkpoint is not an append to its predecessor',
      );
  }

  private async readEvidence(versions: EvidenceVersions) {
    const anchor = await this.logObjects.read(versions.anchorVersion);
    this.assertRetained(anchor);
    if (anchor.versionId !== versions.anchorVersion)
      throw new Error('Recovery anchor version differs');
    const records: RetainedEvidenceObject[] = [];
    for (const version of versions.recordVersions) {
      const record = await this.logObjects.read(version);
      this.assertRetained(record);
      if (record.versionId !== version)
        throw new Error('Recovery record version differs');
      records.push(record);
    }
    return { anchor, records };
  }

  private assertRetained(value: RetainedEvidenceObject) {
    const until = Date.parse(value.retainUntil);
    if (
      value.retentionMode !== 'COMPLIANCE' ||
      !Number.isFinite(this.minimumRetentionUntil) ||
      !(until > Date.now()) ||
      until < this.minimumRetentionUntil
    )
      throw new Error('Recovery retention is outside K policy');
  }

  private verify(
    records: RetainedEvidenceObject[],
    anchor: RetainedEvidenceObject,
    body: string,
    expected: Checkpoint | null,
  ): string {
    const result = verifyRecoveryEvidenceSnapshot(
      records.map((record) => record.body).join('\n') + '\n',
      anchor.body,
      body,
      this.environmentId,
      this.logPublicKey,
      this.pinPublicKey,
    );
    const pin = object(JSON.parse(body));
    if (
      !result.head ||
      pin.custodyVersion !== 1 ||
      typeof pin.pinnedAt !== 'string' ||
      !(
        Date.now() - Date.parse(pin.pinnedAt) >= 0 &&
        Date.now() - Date.parse(pin.pinnedAt) <= 5 * 60_000
      ) ||
      pin.versionsDigest !== custodyVersionsDigest(records, anchor) ||
      (expected &&
        result.records[expected.sequence - 1]?.digest !== expected.headDigest)
    )
      throw new Error('Recovery checkpoint digest or history differs');
    return result.head.digest;
  }
}
