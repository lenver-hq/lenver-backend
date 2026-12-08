import { spawn, type ChildProcess } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { appendFile, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  LocalRecoveryEvidenceStore,
  hmacRecoveryReference,
} from './recovery-evidence';
import { RecoveryWriterEvidenceService } from './recovery-writer-evidence';

const worker = `
  const { LocalRecoveryEvidenceStore } = require('./src/modules/recovery/recovery-evidence');
  const { RecoveryWriterEvidenceService } = require('./src/modules/recovery/recovery-writer-evidence');
  const { once } = require('node:events');

  process.once('message', async ({ options, mode, action, requestHash, effect, revision }) => {
    const store = new LocalRecoveryEvidenceStore(options);
    const hang = () => new Promise(() => {});
    if (mode === 'before') {
      store.readSnapshot = async () => { process.send('locked'); await hang(); };
    }
    if (mode === 'after') {
      const append = store.appendLocked.bind(store);
      store.appendLocked = async (...args) => {
        await append(...args);
        process.send('durable');
        await hang();
      };
    }
    const writer = new RecoveryWriterEvidenceService({
      store,
      referenceKey: Buffer.alloc(32, 1),
      provenance: async () => {
        if (mode === 'barrier') {
          const proceed = once(process, 'message');
          process.send('observing');
          await proceed;
        }
        return { sourceGeneration: 'generation-1', schemaMarker: 'schema-1', sourcePosition: '0/10' };
      },
    });
    try {
      if (action === 'reserve') await writer.reserve('lab:key', 'holder', requestHash);
      else await writer.confirm('lab:key', 'holder', requestHash, effect, { id: 'receipt' }, revision);
      process.send({ status: 200 }, () => process.disconnect());
    } catch (error) {
      process.send({ status: error.getStatus?.() ?? 500 }, () => process.disconnect());
    }
  });
`;

const source = {
  sourceGeneration: 'generation-1',
  schemaMarker: 'schema-1',
  sourcePosition: '0/10',
};
const requestHash = 'a'.repeat(64);
const effect = { id: 'effect' };
const revision = { previousRevision: '1', revision: '2' };

describe('local J/K writer concurrency', () => {
  let directory: string;
  let options: ConstructorParameters<typeof LocalRecoveryEvidenceStore>[0];
  let store: LocalRecoveryEvidenceStore;
  let service: RecoveryWriterEvidenceService;
  const children: ChildProcess[] = [];

  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), 'lenver-jk-concurrent-'));
    const keys = generateKeyPairSync('ed25519');
    const pin = generateKeyPairSync('ed25519');
    options = {
      evidencePath: join(directory, 'log', 'records.jsonl'),
      trustedHeadPath: join(directory, 'head', 'head.json'),
      pinnedHeadPath: join(directory, 'pin', 'pin.json'),
      environmentId: 'lab',
      publicKey: keys.publicKey
        .export({ format: 'pem', type: 'spki' })
        .toString(),
      privateKey: keys.privateKey
        .export({ format: 'pem', type: 'pkcs8' })
        .toString(),
      pinnedHeadPublicKey: pin.publicKey
        .export({ format: 'pem', type: 'spki' })
        .toString(),
      pinnedHeadPrivateKey: pin.privateKey
        .export({ format: 'pem', type: 'pkcs8' })
        .toString(),
    };
    store = new LocalRecoveryEvidenceStore(options);
    service = new RecoveryWriterEvidenceService({
      store,
      provenance: () => Promise.resolve(source),
      referenceKey: Buffer.alloc(32, 1),
    });
  });

  afterEach(async () => {
    await Promise.all(
      children.splice(0).map(async (child) => {
        if (child.exitCode === null && child.signalCode === null)
          await kill(child);
      }),
    );
    await rm(directory, { recursive: true, force: true });
  });

  function start(
    action: 'reserve' | 'confirm',
    input: {
      mode?: 'barrier' | 'before' | 'after';
      requestHash?: string;
      effect?: object;
    } = {},
  ) {
    const child = spawn(
      process.execPath,
      ['-r', require.resolve('ts-node/register/transpile-only'), '-e', worker],
      { stdio: ['ignore', 'ignore', 'ignore', 'ipc'] },
    );
    children.push(child);
    child.send({
      options,
      mode: 'barrier',
      action,
      requestHash,
      effect,
      revision,
      ...input,
    });
    return child;
  }

  async function race(first: ChildProcess, second: ChildProcess) {
    expect(await Promise.all([message(first), message(second)])).toEqual([
      'observing',
      'observing',
    ]);
    const results = Promise.all([message(first), message(second)]);
    first.send('go');
    second.send('go');
    const responses = (await results) as { status: number }[];
    return responses.map(({ status }) => status).sort((a, b) => a - b);
  }

  it('writes one logical intent and one terminal for identical concurrent calls in separate processes', async () => {
    expect(await race(start('reserve'), start('reserve'))).toEqual([200, 200]);
    expect(await race(start('confirm'), start('confirm'))).toEqual([200, 200]);
    const records = await store.readVerifiedRecords();
    expect(records.map((record) => record.eventType)).toEqual([
      'INTENT_RESERVED',
      'EFFECT_COMMITTED',
    ]);
    expect(records[0].requestDigest).toBe(records[1].requestDigest);
  }, 15_000);

  it('rejects divergent reservation terms and divergent terminal effects at the same logical key', async () => {
    expect(
      await race(
        start('reserve'),
        start('reserve', { requestHash: 'b'.repeat(64) }),
      ),
    ).toEqual([200, 409]);
    const [intent] = await store.readVerifiedRecords();
    const selectedHash =
      intent.requestDigest ===
      hmacRecoveryReference(requestHash, Buffer.alloc(32, 1))
        ? requestHash
        : 'b'.repeat(64);
    expect(
      await race(
        start('confirm', { requestHash: selectedHash }),
        start('confirm', {
          requestHash: selectedHash,
          effect: { id: 'different-effect' },
        }),
      ),
    ).toEqual([200, 503]);
    await expect(store.verify()).resolves.toMatchObject({ sequence: 2 });
  }, 15_000);

  it('isolates holder keys and allows another same-terms key after the original terminal', async () => {
    const first = 'mvp.check.confirm:key-1';
    const second = 'mvp.check.confirm:key-2';
    await expect(service.reserve(first, 'holder', requestHash)).resolves.toBe(
      true,
    );
    await expect(
      service.reserve(
        'transactions.create:key-1',
        'another-holder',
        requestHash,
      ),
    ).resolves.toBe(true);
    await expect(
      service.reserve(second, 'holder', requestHash),
    ).rejects.toMatchObject({ status: 409 });
    await service.confirm(
      first,
      'holder',
      requestHash,
      effect,
      { id: 'receipt' },
      revision,
    );
    await expect(service.reserve(second, 'holder', requestHash)).resolves.toBe(
      true,
    );
  });

  it('releases a dead holder and recovers a durable terminal whose response was lost', async () => {
    const before = start('reserve', { mode: 'before' });
    expect(await message(before)).toBe('locked');
    const reservation = service.reserve('lab:key', 'holder', requestHash);
    await kill(before);
    await expect(reservation).resolves.toBe(true);

    const after = start('confirm', { mode: 'after' });
    expect(await message(after)).toBe('durable');
    await kill(after);
    await expect(
      service.confirm(
        'lab:key',
        'holder',
        requestHash,
        effect,
        { id: 'receipt' },
        revision,
      ),
    ).resolves.toMatchObject({ sequence: 2, eventType: 'EFFECT_COMMITTED' });
    await expect(
      service.confirm('lab:key', 'holder', requestHash, effect, {
        id: 'receipt',
      }),
    ).rejects.toMatchObject({ status: 503 });
    expect(
      (await store.readVerifiedRecords()).map((record) => record.eventType),
    ).toEqual(['INTENT_RESERVED', 'EFFECT_COMMITTED']);
  }, 15_000);

  it('preserves a torn tail verbatim and fences retry when its durability cannot be established', async () => {
    await service.reserve('lab:key', 'holder', requestHash);
    await appendFile(options.evidencePath, '{"eventId":');
    const torn = await readFile(options.evidencePath);
    await expect(
      service.confirm(
        'lab:key',
        'holder',
        requestHash,
        effect,
        { id: 'receipt' },
        revision,
      ),
    ).rejects.toMatchObject({ status: 503 });
    await expect(readFile(options.evidencePath)).resolves.toEqual(torn);
  });
});

async function message(child: ChildProcess): Promise<unknown> {
  const [data] = (await once(child, 'message', {
    signal: AbortSignal.timeout(8_000),
  })) as [unknown];
  return data;
}

async function kill(child: ChildProcess) {
  const exit = once(child, 'exit', { signal: AbortSignal.timeout(8_000) });
  child.kill('SIGKILL');
  await exit;
}
