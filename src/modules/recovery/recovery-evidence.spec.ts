import { generateKeyPairSync } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import {
  LocalRecoveryEvidenceStore,
  RecoveryEvidenceError,
  hmacIdentityReference,
  type RecoveryEvidenceInput,
} from './recovery-evidence';
import { REQUIRED_RECOVERY_WRITER_DIGEST } from './recovery-writers';

describe('LocalRecoveryEvidenceStore', () => {
  let directory: string;
  let store: LocalRecoveryEvidenceStore;

  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), 'lenver-jk-'));
    store = createStore(directory);
  });

  afterEach(async () => {
    await rm(directory, { recursive: true, force: true });
  });

  it('signs and chains versioned records against an independently stored head', async () => {
    const first = await store.append(evidence('evt-1', '0/10'));
    const second = await store.append(evidence('evt-2', '0/20'));

    expect(second.sequence).toBe(2);
    expect(second.digest).not.toBe(first.digest);
    await expect(store.verify()).resolves.toMatchObject(second);
  });

  it('detects altered, truncated, or rolled-back evidence while the trusted head remains current', async () => {
    await store.append(evidence('evt-1', '0/10'));
    const logPath = join(directory, 'evidence', 'records.jsonl');
    const firstLog = await readFile(logPath, 'utf8');
    const firstHead = await readFile(
      join(directory, 'trust', 'head.json'),
      'utf8',
    );
    await store.append(evidence('evt-2', '0/20'));
    const original = await readFile(logPath, 'utf8');
    const lines = original.trimEnd().split('\n');
    const altered = JSON.parse(lines[0]) as Record<string, unknown>;
    altered.eventType = 'DELETION_ACCEPTED';
    await writeFile(logPath, `${JSON.stringify(altered)}\n${lines[1]}\n`);
    await expect(store.verify()).rejects.toBeInstanceOf(RecoveryEvidenceError);

    await writeFile(logPath, original);
    await writeFile(logPath, `${lines[0]}\n`);
    await expect(store.verify()).rejects.toBeInstanceOf(RecoveryEvidenceError);

    await writeFile(logPath, firstLog);
    await writeFile(join(directory, 'trust', 'head.json'), firstHead);
    await expect(store.verify()).rejects.toBeInstanceOf(RecoveryEvidenceError);
  });

  it('rejects a key mismatch, missing file, and duplicate event identifiers', async () => {
    await store.append(evidence('evt-1', '0/10'));
    const wrongKeyStore = createStore(directory, true);
    await expect(wrongKeyStore.verify()).rejects.toBeInstanceOf(
      RecoveryEvidenceError,
    );
    await expect(
      store.append(evidence('evt-1', '0/20')),
    ).rejects.toBeInstanceOf(RecoveryEvidenceError);

    await rm(join(directory, 'trust', 'head.json'));
    await expect(store.verify()).rejects.toBeDefined();
  });

  it('rejects a source LSN that moves behind the last trusted position', async () => {
    await store.append(evidence('evt-1', '0/20'));
    await expect(
      store.append(evidence('evt-2', '0/1f')),
    ).rejects.toBeInstanceOf(RecoveryEvidenceError);
  });

  it('serializes concurrent appends from separate processes', async () => {
    const evidenceKeys = generateKeyPairSync('ed25519');
    const pinKeys = generateKeyPairSync('ed25519');
    const worker = `
      const { LocalRecoveryEvidenceStore } = require('./src/modules/recovery/recovery-evidence');
      const store = new LocalRecoveryEvidenceStore({
        evidencePath: process.env.EVIDENCE_PATH,
        trustedHeadPath: process.env.HEAD_PATH,
        pinnedHeadPath: process.env.PIN_PATH,
        environmentId: 'lab-01',
        publicKey: process.env.EVIDENCE_PUBLIC_KEY,
        privateKey: process.env.EVIDENCE_PRIVATE_KEY,
        pinnedHeadPublicKey: process.env.PIN_PUBLIC_KEY,
        pinnedHeadPrivateKey: process.env.PIN_PRIVATE_KEY,
      });
      store.append({
        eventId: process.env.EVENT_ID,
        eventType: 'COVERAGE_SEAL',
        sourceGeneration: 'generation-1',
        schemaMarker: 'schema-v1',
        sourcePosition: '0/20',
        occurredAt: new Date().toISOString(),
        writerCoverageDigest: process.env.WRITER_COVERAGE_DIGEST,
      }).then(() => process.exit(0), (error) => {
        process.stderr.write(error.message);
        process.exit(1);
      });
    `;
    const run = promisify(execFile);
    const privatePem = (key: typeof evidenceKeys.privateKey) =>
      key.export({ format: 'pem', type: 'pkcs8' }).toString();
    const publicPem = (key: typeof evidenceKeys.publicKey) =>
      key.export({ format: 'pem', type: 'spki' }).toString();
    const paths = {
      EVIDENCE_PATH: join(directory, 'evidence', 'records.jsonl'),
      HEAD_PATH: join(directory, 'trust', 'head.json'),
      PIN_PATH: join(directory, 'pin', 'head.json'),
      EVIDENCE_PUBLIC_KEY: publicPem(evidenceKeys.publicKey),
      EVIDENCE_PRIVATE_KEY: privatePem(evidenceKeys.privateKey),
      PIN_PUBLIC_KEY: publicPem(pinKeys.publicKey),
      PIN_PRIVATE_KEY: privatePem(pinKeys.privateKey),
      WRITER_COVERAGE_DIGEST: REQUIRED_RECOVERY_WRITER_DIGEST,
    };
    const children = Array.from({ length: 4 }, (_, index) =>
      run(
        process.execPath,
        ['-r', require.resolve('ts-node/register'), '-e', worker],
        {
          cwd: process.cwd(),
          env: {
            ...process.env,
            ...paths,
            EVENT_ID: `child-${index}`,
          },
        },
      ),
    );
    await Promise.all(children);

    const verifier = new LocalRecoveryEvidenceStore({
      evidencePath: paths.EVIDENCE_PATH,
      trustedHeadPath: paths.HEAD_PATH,
      pinnedHeadPath: paths.PIN_PATH,
      environmentId: 'lab-01',
      publicKey: paths.EVIDENCE_PUBLIC_KEY,
      pinnedHeadPublicKey: paths.PIN_PUBLIC_KEY,
    });
    await expect(verifier.verify()).resolves.toMatchObject({ sequence: 4 });
  });

  it('stores only HMAC identity references and expires suppression without a permanent signup ban', async () => {
    const identity = 'email:normalized-user@example.test';
    const identityRef = hmacIdentityReference(identity, Buffer.alloc(32, 7));
    const now = Date.now();
    const suppressionUntil = new Date(now + 60_000).toISOString();

    await store.append({
      ...evidence('suppress-1', '0/10'),
      eventType: 'IDENTITY_SUPPRESSED',
      identityRef,
      suppressionUntil,
    });
    await expect(store.isIdentitySuppressed(identityRef, now)).resolves.toBe(
      true,
    );
    await expect(
      store.isIdentitySuppressed(identityRef, now + 60_001),
    ).resolves.toBe(false);
    await store.append({
      ...evidence('release-1', '0/20'),
      eventType: 'IDENTITY_SUPPRESSION_RELEASED',
      identityRef,
    });
    await expect(
      store.isIdentitySuppressed(identityRef, now + 1),
    ).resolves.toBe(false);
    await expect(
      store.append({
        ...evidence('raw-identity', '0/20'),
        holderRef: identity,
      }),
    ).rejects.toBeInstanceOf(RecoveryEvidenceError);
  });
});

function createStore(
  directory: string,
  wrongKey = false,
): LocalRecoveryEvidenceStore {
  const signing = generateKeyPairSync('ed25519');
  const pin = generateKeyPairSync('ed25519');
  const keyPair = wrongKey ? generateKeyPairSync('ed25519') : signing;
  const privateKey = keyPair.privateKey
    .export({ format: 'pem', type: 'pkcs8' })
    .toString();
  const publicKey = keyPair.publicKey
    .export({ format: 'pem', type: 'spki' })
    .toString();
  return new LocalRecoveryEvidenceStore({
    evidencePath: join(directory, 'evidence', 'records.jsonl'),
    trustedHeadPath: join(directory, 'trust', 'head.json'),
    pinnedHeadPath: join(directory, 'pin', 'head.json'),
    environmentId: 'lab-01',
    publicKey,
    pinnedHeadPublicKey: pin.publicKey,
    privateKey,
    pinnedHeadPrivateKey: pin.privateKey,
  });
}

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
