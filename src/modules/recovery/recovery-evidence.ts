import { constants } from 'node:fs';
import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
  type KeyObject,
} from 'node:crypto';
import { lstat, mkdir, open, readFile, rename, unlink } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { DatabaseSync } from 'node:sqlite';

export const RECOVERY_EVIDENCE_VERSION = 1 as const;
const ZERO_DIGEST = '0'.repeat(64);
const MAX_EVIDENCE_BYTES = 64 * 1024 * 1024;
const MAX_HEAD_BYTES = 16 * 1024;
const SQLITE_BUSY = 5;

export type RecoveryEvidenceInput = {
  eventId: string;
  eventType: string;
  sourceGeneration: string;
  schemaMarker: string;
  sourcePosition: string;
  occurredAt: string;
  operationRef?: string;
  holderRef?: string;
  requestDigest?: string;
  effectDigest?: string;
  receiptDigest?: string;
  previousRevision?: string;
  revision?: string;
  writerCoverageDigest?: string;
  authorityEpoch?: number;
  identityRef?: string;
  suppressionUntil?: string;
};

type EvidenceBody = RecoveryEvidenceInput & {
  evidenceVersion: typeof RECOVERY_EVIDENCE_VERSION;
  environmentId: string;
  sequence: number;
  previousDigest: string;
  keyId: string;
};

export type SignedEvidenceRecord = EvidenceBody & {
  digest: string;
  signature: string;
};

export type TrustedRecoveryHead = {
  evidenceVersion: typeof RECOVERY_EVIDENCE_VERSION;
  environmentId: string;
  sequence: number;
  eventId: string;
  digest: string;
  sourceGeneration: string;
  schemaMarker: string;
  sourcePosition: string;
  keyId: string;
  signature: string;
};

export type VerifiedRecoveryHead = TrustedRecoveryHead & {
  eventType: string;
  requestDigest?: string;
  writerCoverageDigest?: string;
};

type VerifiedRecoverySnapshot = {
  records: SignedEvidenceRecord[];
  head?: VerifiedRecoveryHead;
};

export type SignedDocument = Record<string, unknown> & { signature: string };

export class RecoveryEvidenceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RecoveryEvidenceError';
  }
}

export function canonicalJson(value: unknown): string {
  if (Array.isArray(value))
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record)
      .filter((key) => record[key] !== undefined)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

export function digestDocument(value: unknown): string {
  return createHash('sha256').update(canonicalJson(value)).digest('hex');
}

export function hmacIdentityReference(
  normalizedIdentity: string,
  key: string | Buffer,
): string {
  return hmacRecoveryReference(normalizedIdentity, key);
}

export function hmacRecoveryReference(
  value: string,
  key: string | Buffer,
): string {
  const secret = Buffer.isBuffer(key) ? key : Buffer.from(key, 'utf8');
  if (secret.length < 32 || value.trim().length === 0)
    throw new RecoveryEvidenceError('Recovery reference input is invalid');
  return `hmac-sha256:v1:${createHmac('sha256', secret)
    .update(value, 'utf8')
    .digest('hex')}`;
}

export function keyIdFor(publicKey: string | KeyObject): string {
  const key =
    typeof publicKey === 'string' ? createPublicKey(publicKey) : publicKey;
  if (key.asymmetricKeyType !== 'ed25519')
    throw new RecoveryEvidenceError('Recovery signatures require Ed25519 keys');
  return createHash('sha256')
    .update(key.export({ format: 'der', type: 'spki' }))
    .digest('hex')
    .slice(0, 24);
}

export function signDocument<T extends Record<string, unknown>>(
  body: T,
  privateKey: string | KeyObject,
): T & { signature: string } {
  const key =
    typeof privateKey === 'string' ? createPrivateKey(privateKey) : privateKey;
  if (key.asymmetricKeyType !== 'ed25519')
    throw new RecoveryEvidenceError('Recovery signatures require Ed25519 keys');
  return {
    ...body,
    signature: sign(null, Buffer.from(canonicalJson(body)), key).toString(
      'base64',
    ),
  };
}

export function verifyDocument(
  document: SignedDocument,
  publicKey: string | KeyObject,
): boolean {
  if (typeof document.signature !== 'string') return false;
  const key =
    typeof publicKey === 'string' ? createPublicKey(publicKey) : publicKey;
  const { signature, ...body } = document;
  try {
    const signatureBytes = Buffer.from(signature, 'base64');
    return (
      signatureBytes.length === 64 &&
      verify(null, Buffer.from(canonicalJson(body)), key, signatureBytes)
    );
  } catch {
    return false;
  }
}

// shortcut: local pin detects rollback while it survives; replace it with provider-backed monotonic storage before promotion.
export class LocalRecoveryEvidenceStore {
  private readonly publicKey: KeyObject;
  private readonly keyId: string;
  private readonly pinnedHeadPublicKey: KeyObject;
  private readonly pinnedHeadKeyId: string;
  constructor(
    private readonly options: {
      evidencePath: string;
      trustedHeadPath: string;
      pinnedHeadPath: string;
      environmentId: string;
      publicKey: string | KeyObject;
      pinnedHeadPublicKey: string | KeyObject;
      privateKey?: string | KeyObject;
      pinnedHeadPrivateKey?: string | KeyObject;
    },
  ) {
    if (
      resolve(dirname(options.evidencePath)) ===
        resolve(dirname(options.trustedHeadPath)) ||
      resolve(dirname(options.evidencePath)) ===
        resolve(dirname(options.pinnedHeadPath)) ||
      resolve(dirname(options.trustedHeadPath)) ===
        resolve(dirname(options.pinnedHeadPath))
    ) {
      throw new RecoveryEvidenceError(
        'Evidence, trusted head, and monotonic pin must use separate directories',
      );
    }
    this.publicKey =
      typeof options.publicKey === 'string'
        ? createPublicKey(options.publicKey)
        : options.publicKey;
    this.keyId = keyIdFor(this.publicKey);
    this.pinnedHeadPublicKey =
      typeof options.pinnedHeadPublicKey === 'string'
        ? createPublicKey(options.pinnedHeadPublicKey)
        : options.pinnedHeadPublicKey;
    this.pinnedHeadKeyId = keyIdFor(this.pinnedHeadPublicKey);
    if (this.keyId === this.pinnedHeadKeyId)
      throw new RecoveryEvidenceError(
        'The log and pin must use different keys',
      );
    if (
      options.privateKey &&
      keyIdFor(createPublicKey(options.privateKey)) !== this.keyId
    )
      throw new RecoveryEvidenceError(
        'Evidence signing key does not match its verifier',
      );
    if (
      options.pinnedHeadPrivateKey &&
      keyIdFor(createPublicKey(options.pinnedHeadPrivateKey)) !==
        this.pinnedHeadKeyId
    )
      throw new RecoveryEvidenceError(
        'Pin signing key does not match its verifier',
      );
  }

  async append(input: RecoveryEvidenceInput): Promise<VerifiedRecoveryHead> {
    return this.withAppendLock(async () =>
      this.appendLocked(input, await this.readSnapshot()),
    );
  }

  appendIf(
    decide: (
      records: readonly SignedEvidenceRecord[],
    ) => RecoveryEvidenceInput | undefined,
  ): Promise<VerifiedRecoveryHead | undefined> {
    return this.withAppendLock(async () => {
      const snapshot = await this.readSnapshot();
      const input = decide(snapshot.records);
      if (!input) return snapshot.head;
      const written = await this.appendLocked(input, snapshot);
      const verified = await this.readSnapshot();
      if (verified.head?.digest !== written.digest) {
        throw new RecoveryEvidenceError(
          'Written evidence could not be verified',
        );
      }
      return verified.head;
    });
  }

  verify(): Promise<VerifiedRecoveryHead> {
    return this.withAppendLock(async () => {
      const { head } = await this.readSnapshot();
      if (!head) throw new RecoveryEvidenceError('Evidence log is empty');
      return head;
    });
  }

  private async readSnapshot(): Promise<VerifiedRecoverySnapshot> {
    const [hasLog, hasHead, hasPin] = await Promise.all([
      fileExists(this.options.evidencePath),
      fileExists(this.options.trustedHeadPath),
      fileExists(this.options.pinnedHeadPath),
    ]);
    if (!hasLog && !hasHead && !hasPin) return { records: [] };
    const [recordsText, anchorText, pinText] = await Promise.all([
      readBoundedFile(this.options.evidencePath, MAX_EVIDENCE_BYTES),
      readBoundedFile(this.options.trustedHeadPath, MAX_HEAD_BYTES),
      readBoundedFile(this.options.pinnedHeadPath, MAX_HEAD_BYTES),
    ]);
    if (!recordsText.endsWith('\n'))
      throw new RecoveryEvidenceError(
        'Evidence log has an incomplete final record',
      );

    const lines = recordsText.slice(0, -1).split('\n');
    if (lines.length === 0 || lines.some((line) => line.length === 0))
      throw new RecoveryEvidenceError('Evidence log is empty or malformed');

    let previousDigest = ZERO_DIGEST;
    const eventIds = new Set<string>();
    const records: SignedEvidenceRecord[] = [];
    let lastRecord: SignedEvidenceRecord | undefined;
    for (let index = 0; index < lines.length; index += 1) {
      const record = parseRecord(lines[index]);
      if (
        record.evidenceVersion !== RECOVERY_EVIDENCE_VERSION ||
        record.environmentId !== this.options.environmentId ||
        record.sequence !== index + 1 ||
        record.previousDigest !== previousDigest ||
        record.keyId !== this.keyId ||
        eventIds.has(record.eventId)
      ) {
        throw new RecoveryEvidenceError(
          'Evidence sequence or identity is invalid',
        );
      }
      eventIds.add(record.eventId);
      const { digest, signature, ...body } = record;
      const expectedDigest = digestDocument(body);
      if (
        digest !== expectedDigest ||
        !verify(
          null,
          Buffer.from(digest, 'hex'),
          this.publicKey,
          Buffer.from(signature, 'base64'),
        )
      ) {
        throw new RecoveryEvidenceError(
          'Evidence signature or digest is invalid',
        );
      }
      previousDigest = digest;
      lastRecord = record;
      records.push(record);
    }

    const anchor = parseHead(JSON.parse(anchorText) as unknown);
    const pin = parseHead(JSON.parse(pinText) as unknown);
    if (
      !verifyDocument(anchor, this.publicKey) ||
      !verifyDocument(pin, this.pinnedHeadPublicKey) ||
      anchor.evidenceVersion !== RECOVERY_EVIDENCE_VERSION ||
      anchor.environmentId !== this.options.environmentId ||
      anchor.keyId !== this.keyId ||
      pin.evidenceVersion !== RECOVERY_EVIDENCE_VERSION ||
      pin.environmentId !== this.options.environmentId ||
      pin.keyId !== this.pinnedHeadKeyId ||
      !lastRecord ||
      anchor.sequence !== lastRecord.sequence ||
      anchor.eventId !== lastRecord.eventId ||
      anchor.digest !== lastRecord.digest ||
      anchor.sourceGeneration !== lastRecord.sourceGeneration ||
      anchor.schemaMarker !== lastRecord.schemaMarker ||
      anchor.sourcePosition !== lastRecord.sourcePosition ||
      pin.sequence !== anchor.sequence ||
      pin.eventId !== anchor.eventId ||
      pin.digest !== anchor.digest ||
      pin.sourceGeneration !== anchor.sourceGeneration ||
      pin.schemaMarker !== anchor.schemaMarker ||
      pin.sourcePosition !== anchor.sourcePosition
    ) {
      throw new RecoveryEvidenceError(
        'Trusted head does not match the verified evidence log',
      );
    }
    return {
      records,
      head: {
        ...anchor,
        eventType: lastRecord.eventType,
        requestDigest: lastRecord.requestDigest,
        writerCoverageDigest: lastRecord.writerCoverageDigest,
      },
    };
  }

  readVerifiedRecords(): Promise<SignedEvidenceRecord[]> {
    return this.withAppendLock(async () => (await this.readSnapshot()).records);
  }

  async isIdentitySuppressed(
    identityRef: string,
    now = Date.now(),
  ): Promise<boolean> {
    if (!isHmacReference(identityRef))
      throw new RecoveryEvidenceError('Identity reference is invalid');
    const records = await this.readVerifiedRecords();
    if (!records.length)
      throw new RecoveryEvidenceError('Evidence log is empty');
    let suppressedUntil: string | undefined;
    for (const record of records) {
      if (record.identityRef !== identityRef) continue;
      if (record.eventType === 'IDENTITY_SUPPRESSED')
        suppressedUntil = record.suppressionUntil;
      if (record.eventType === 'IDENTITY_SUPPRESSION_RELEASED')
        suppressedUntil = undefined;
    }
    return Boolean(suppressedUntil && Date.parse(suppressedUntil) > now);
  }

  private async appendLocked(
    input: RecoveryEvidenceInput,
    { head: current, records }: VerifiedRecoverySnapshot,
  ): Promise<VerifiedRecoveryHead> {
    if (!this.options.privateKey)
      throw new RecoveryEvidenceError('Append signing key is unavailable');
    if (!this.options.pinnedHeadPrivateKey)
      throw new RecoveryEvidenceError('Pinned head signing key is unavailable');
    validateInput(input);
    if (records.some((record) => record.eventId === input.eventId)) {
      throw new RecoveryEvidenceError(
        'Evidence event identifier already exists',
      );
    }
    if (current && current.environmentId !== this.options.environmentId)
      throw new RecoveryEvidenceError('Evidence environment does not match');
    if (
      current &&
      lsnValue(input.sourcePosition) < lsnValue(current.sourcePosition)
    ) {
      throw new RecoveryEvidenceError(
        'Evidence source position cannot move backwards',
      );
    }
    const sequence = (current?.sequence ?? 0) + 1;
    const body: EvidenceBody = {
      evidenceVersion: RECOVERY_EVIDENCE_VERSION,
      environmentId: this.options.environmentId,
      sequence,
      ...input,
      previousDigest: current?.digest ?? ZERO_DIGEST,
      keyId: this.keyId,
    };
    const digest = digestDocument(body);
    const record: SignedEvidenceRecord = {
      ...body,
      digest,
      signature: sign(
        null,
        Buffer.from(digest, 'hex'),
        this.options.privateKey,
      ).toString('base64'),
    };
    const anchorBody = {
      evidenceVersion: RECOVERY_EVIDENCE_VERSION,
      environmentId: this.options.environmentId,
      sequence,
      eventId: input.eventId,
      digest,
      sourceGeneration: input.sourceGeneration,
      schemaMarker: input.schemaMarker,
      sourcePosition: input.sourcePosition,
      keyId: this.keyId,
    };
    const anchor = signDocument(anchorBody, this.options.privateKey);
    const pin = signDocument(
      { ...anchorBody, keyId: this.pinnedHeadKeyId },
      this.options.pinnedHeadPrivateKey,
    );

    await mkdir(dirname(this.options.evidencePath), {
      recursive: true,
      mode: 0o700,
    });
    await mkdir(dirname(this.options.trustedHeadPath), {
      recursive: true,
      mode: 0o700,
    });
    await mkdir(dirname(this.options.pinnedHeadPath), {
      recursive: true,
      mode: 0o700,
    });
    const log = await open(
      this.options.evidencePath,
      constants.O_WRONLY |
        constants.O_APPEND |
        constants.O_CREAT |
        constants.O_NOFOLLOW,
      0o600,
    );
    try {
      await log.writeFile(`${JSON.stringify(record)}\n`, 'utf8');
      await log.sync();
    } finally {
      await log.close();
    }
    await atomicWrite(
      this.options.trustedHeadPath,
      `${JSON.stringify(anchor)}\n`,
    );
    await atomicWrite(this.options.pinnedHeadPath, `${JSON.stringify(pin)}\n`);
    return {
      ...anchor,
      eventType: input.eventType,
      requestDigest: input.requestDigest,
      writerCoverageDigest: input.writerCoverageDigest,
    };
  }

  private async withAppendLock<T>(operation: () => Promise<T>): Promise<T> {
    // Reuse the old lock path so the former directory-based adapter cannot acquire it.
    const lockPath = `${this.options.evidencePath}.lock`;
    await mkdir(dirname(lockPath), { recursive: true, mode: 0o700 });
    const file = await lstat(lockPath).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== 'ENOENT') throw error;
      return undefined;
    });
    if (file && (!file.isFile() || (file.mode & 0o022) !== 0)) {
      throw new RecoveryEvidenceError(
        'Evidence lock is not a regular protected file',
      );
    }

    // shortcut: SQLite's OS lock is for a single host with a shared local filesystem, replace before multi-host use.
    // The sidecar stores no evidence and must stay at the same inode while writers run.
    const lock = new DatabaseSync(lockPath, { timeout: 0 });
    const deadline = performance.now() + 10_000;
    try {
      for (;;) {
        try {
          lock.exec('BEGIN IMMEDIATE');
          break;
        } catch (error) {
          if ((error as { errcode?: number }).errcode !== SQLITE_BUSY)
            throw error;
          if (performance.now() >= deadline) {
            throw new RecoveryEvidenceError(
              'Evidence append lock is unavailable',
            );
          }
          await delay(10);
        }
      }
      return await operation();
    } finally {
      lock.close();
    }
  }
}

async function readBoundedFile(path: string, limit: number): Promise<string> {
  const info = await lstat(path);
  if (
    !info.isFile() ||
    info.isSymbolicLink() ||
    info.size > limit ||
    (info.mode & 0o077) !== 0
  )
    throw new RecoveryEvidenceError(
      'Recovery evidence file is not a bounded regular file',
    );
  return readFile(path, 'utf8');
}

async function fileExists(path: string): Promise<boolean> {
  try {
    const info = await lstat(path);
    if (!info.isFile() || info.isSymbolicLink() || (info.mode & 0o077) !== 0)
      throw new RecoveryEvidenceError(
        'Recovery evidence path is not a private regular file',
      );
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw error;
  }
}

async function atomicWrite(path: string, contents: string): Promise<void> {
  await fileExists(path);
  const temporaryPath = `${path}.${randomUUID()}.tmp`;
  const handle = await open(temporaryPath, 'wx', 0o600);
  try {
    await handle.writeFile(contents, 'utf8');
    await handle.sync();
  } finally {
    await handle.close();
  }
  try {
    await rename(temporaryPath, path);
    const directory = await open(dirname(path), constants.O_RDONLY);
    try {
      await directory.sync();
    } finally {
      await directory.close();
    }
  } catch (error) {
    await unlink(temporaryPath).catch(() => undefined);
    throw error;
  }
}

function parseRecord(value: string): SignedEvidenceRecord {
  const record = JSON.parse(value) as Partial<SignedEvidenceRecord>;
  if (
    typeof record.evidenceVersion !== 'number' ||
    typeof record.environmentId !== 'string' ||
    typeof record.sequence !== 'number' ||
    typeof record.eventId !== 'string' ||
    typeof record.eventType !== 'string' ||
    typeof record.sourceGeneration !== 'string' ||
    typeof record.schemaMarker !== 'string' ||
    typeof record.sourcePosition !== 'string' ||
    typeof record.occurredAt !== 'string' ||
    typeof record.previousDigest !== 'string' ||
    typeof record.keyId !== 'string' ||
    typeof record.digest !== 'string' ||
    typeof record.signature !== 'string'
  ) {
    throw new RecoveryEvidenceError('Evidence record is malformed');
  }
  return record as SignedEvidenceRecord;
}

function parseHead(value: unknown): TrustedRecoveryHead {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new RecoveryEvidenceError('Trusted head is malformed');
  const head = value as Partial<TrustedRecoveryHead>;
  if (
    typeof head.evidenceVersion !== 'number' ||
    typeof head.environmentId !== 'string' ||
    typeof head.sequence !== 'number' ||
    typeof head.eventId !== 'string' ||
    typeof head.digest !== 'string' ||
    typeof head.sourceGeneration !== 'string' ||
    typeof head.schemaMarker !== 'string' ||
    typeof head.sourcePosition !== 'string' ||
    typeof head.keyId !== 'string' ||
    typeof head.signature !== 'string'
  ) {
    throw new RecoveryEvidenceError('Trusted head is malformed');
  }
  return head as TrustedRecoveryHead;
}

function validateInput(input: RecoveryEvidenceInput): void {
  const allowedKeys = new Set([
    'eventId',
    'eventType',
    'sourceGeneration',
    'schemaMarker',
    'sourcePosition',
    'occurredAt',
    'operationRef',
    'holderRef',
    'requestDigest',
    'effectDigest',
    'receiptDigest',
    'previousRevision',
    'revision',
    'writerCoverageDigest',
    'authorityEpoch',
    'identityRef',
    'suppressionUntil',
  ]);
  if (Object.keys(input).some((key) => !allowedKeys.has(key)))
    throw new RecoveryEvidenceError(
      'Evidence input contains an unsupported field',
    );
  for (const value of [
    input.eventId,
    input.eventType,
    input.sourceGeneration,
    input.schemaMarker,
    input.sourcePosition,
    input.occurredAt,
  ]) {
    if (
      typeof value !== 'string' ||
      value.trim().length === 0 ||
      value.length > 256
    )
      throw new RecoveryEvidenceError('Evidence input is invalid');
  }
  if (!/^[A-Z][A-Z0-9_]{1,63}$/.test(input.eventType))
    throw new RecoveryEvidenceError('Evidence event type is invalid');
  if (Number.isNaN(Date.parse(input.occurredAt)))
    throw new RecoveryEvidenceError('Evidence timestamp is invalid');
  lsnValue(input.sourcePosition);
  for (const digest of [
    input.requestDigest,
    input.effectDigest,
    input.receiptDigest,
  ]) {
    if (digest !== undefined && !isHmacReference(digest))
      throw new RecoveryEvidenceError('Evidence digest is invalid');
  }
  if (
    input.writerCoverageDigest !== undefined &&
    !/^[a-f0-9]{64}$/i.test(input.writerCoverageDigest)
  )
    throw new RecoveryEvidenceError('Writer coverage digest is invalid');
  for (const revision of [input.previousRevision, input.revision]) {
    if (revision !== undefined && !/^(0|[1-9]\d{0,37})$/.test(revision))
      throw new RecoveryEvidenceError('Evidence revision is invalid');
  }
  for (const reference of [input.operationRef]) {
    if (
      reference !== undefined &&
      (reference.length === 0 || reference.length > 256)
    )
      throw new RecoveryEvidenceError('Evidence reference is invalid');
  }
  if (input.holderRef !== undefined && !isHmacReference(input.holderRef))
    throw new RecoveryEvidenceError('Holder reference must be pseudonymized');
  if (input.identityRef !== undefined && !isHmacReference(input.identityRef))
    throw new RecoveryEvidenceError('Identity reference must be pseudonymized');
  if (
    input.eventType === 'IDENTITY_SUPPRESSED' &&
    (!input.identityRef ||
      !input.suppressionUntil ||
      !Number.isFinite(Date.parse(input.suppressionUntil)))
  ) {
    throw new RecoveryEvidenceError('Identity suppression window is invalid');
  }
  if (
    input.eventType === 'IDENTITY_SUPPRESSION_RELEASED' &&
    !input.identityRef
  ) {
    throw new RecoveryEvidenceError('Identity suppression release is invalid');
  }
  if (
    input.suppressionUntil !== undefined &&
    !Number.isFinite(Date.parse(input.suppressionUntil))
  ) {
    throw new RecoveryEvidenceError('Identity suppression window is invalid');
  }
  if (
    input.authorityEpoch !== undefined &&
    (!Number.isSafeInteger(input.authorityEpoch) || input.authorityEpoch < 0)
  ) {
    throw new RecoveryEvidenceError('Evidence authority epoch is invalid');
  }
}

function isHmacReference(value: string): boolean {
  return /^hmac-sha256:v1:[a-f0-9]{64}$/i.test(value);
}

// shortcut: compares PostgreSQL LSNs for the local lab adapter; replace with provider-specific position checks before Neon integration.
function lsnValue(value: string): bigint {
  const match = /^([a-f0-9]{1,8})\/([a-f0-9]{1,8})$/i.exec(value);
  if (!match)
    throw new RecoveryEvidenceError('Source position is not a PostgreSQL LSN');
  return (BigInt(`0x${match[1]}`) << 32n) | BigInt(`0x${match[2]}`);
}

export function comparePostgresLsn(left: string, right: string): number {
  const leftValue = lsnValue(left);
  const rightValue = lsnValue(right);
  return leftValue === rightValue ? 0 : leftValue < rightValue ? -1 : 1;
}
