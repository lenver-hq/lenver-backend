import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { RecoveryAuthority } from '../../../ops/recovery-workers/authorities';
import { B2RetainedEvidenceReader } from './recovery-b2-reader';
import { VerifiedRecoveryCustody } from './recovery-custody';
import { RecoveryCustodyProducer } from './recovery-custody-publisher';
import { digestDocument, keyIdFor, signDocument } from './recovery-evidence';
import {
  B2RecoveryLogWriter,
  FencedRecoveryPublication,
  JournaledPinConfirmation,
} from './recovery-j-publisher';
import { IndependentPinCoordinator } from './recovery-pin-coordinator';
import {
  jPublicationEndpoint,
  kConfirmationEndpoint,
  RemotePinConfirmation,
} from './recovery-publication-http';
import { RetainedRecoveryPinPublisher } from './recovery-pin-publisher';
import {
  RecoveryAuthorityClient,
  RemoteRecoveryCustody,
  RemoteRecoveryFence,
} from './recovery-remote-connectors';

const environmentId = 'test-staging';
const source = {
  sourceGeneration: 'test-generation',
  schemaMarker: 'test-marker',
  sourcePosition: '0/11',
};
const horizon = Date.now() + 60 * 60_000;

function keys() {
  return generateKeyPairSync('ed25519');
}
function publicPem(key: ReturnType<typeof keys>['publicKey']) {
  return key.export({ type: 'spki', format: 'pem' }).toString();
}
function authority(
  kind: 'pin' | 'fence',
  key: ReturnType<typeof keys>['publicKey'],
) {
  const secret = (character: string) => character.repeat(43);
  const env = {
    AUTHORITY: kind,
    ENVIRONMENT_ID: environmentId,
    RUNTIME_TOKEN: secret('r'),
    ADMIN_TOKEN: secret('a'),
    PUBLISHER_TOKEN: secret('p'),
    FLOOR_WRITER_TOKEN: secret('f'),
    AUTHORITY_PUBLIC_KEY: publicPem(key),
    AUTHORITY_OBJECT: {
      idFromName: (name: string) => name,
      get: () => {
        throw new Error('Fixture invokes the Durable Object directly');
      },
    },
  };
  let state = new Map<string, unknown>();
  const context = {
    storage: {
      kv: {
        get: <T>(key: string) =>
          structuredClone(state.get(key)) as T | undefined,
        put: <T>(key: string, value: T) => {
          state.set(key, structuredClone(value));
        },
      },
      transactionSync: <T>(work: () => T) => {
        const prior = structuredClone(state);
        try {
          return work();
        } catch (error) {
          state = prior;
          throw error;
        }
      },
    },
  };
  let server = new RecoveryAuthority(context, env);
  const runtime = `https://lenver.${kind}.workers.dev`;
  const local: typeof fetch = (input, init) =>
    server.fetch(new Request(input, init));
  return {
    reader: new RecoveryAuthorityClient(runtime, env.RUNTIME_TOKEN, local),
    admin: new RecoveryAuthorityClient(runtime, env.ADMIN_TOKEN, local),
    publisher: new RecoveryAuthorityClient(runtime, env.PUBLISHER_TOKEN, local),
    floorWriter: new RecoveryAuthorityClient(
      runtime,
      env.FLOOR_WRITER_TOKEN,
      local,
    ),
    snapshot: () => structuredClone(state),
    restore(saved: Map<string, unknown>) {
      state = structuredClone(saved);
      server = new RecoveryAuthority(context, env);
    },
  };
}

function b2(label: string, capabilities = ['readFiles', 'readFileRetentions']) {
  const config = {
    accountId: label,
    bucketId: label,
    prefix: `${label}/`,
    applicationKeyId: 'test',
    applicationKey: 'test',
  };
  const values = new Map<string, { name: string; body: string }>();
  const request: typeof fetch = async (input) => {
    const url = new URL(input.toString());
    if (url.pathname.endsWith('b2_authorize_account'))
      return Response.json({
        accountId: config.accountId,
        authorizationToken: 'fixture',
        apiInfo: {
          storageApi: {
            apiUrl: 'https://api001.backblazeb2.com',
            downloadUrl: 'https://f001.backblazeb2.com',
            allowed: {
              buckets: [{ id: label }],
              namePrefix: config.prefix,
              capabilities,
            },
          },
        },
      });
    const id = url.searchParams.get('fileId') ?? '';
    const record = values.get(id);
    if (!record) return new Response(null, { status: 404 });
    return new Response(record.body, {
      headers: {
        'x-bz-file-id': id,
        'x-bz-file-name': encodeURIComponent(record.name),
        'x-bz-content-sha1': createHash('sha1')
          .update(record.body)
          .digest('hex'),
        'x-bz-file-retention-mode': 'compliance',
        'x-bz-file-retention-retain-until-timestamp': String(horizon + 1),
      },
    });
  };
  return {
    reader: new B2RetainedEvidenceReader(config, request),
    writer: {
      async append(name: string, body: string) {
        const version = randomUUID();
        values.set(version, { name: `${config.prefix}${name}`, body });
        return version;
      },
    },
  };
}

describe('custody provider connectors', () => {
  it('fails before downloading with B2 credentials that can write', async () => {
    const store = b2('excess', [
      'readFiles',
      'readFileRetentions',
      'writeFiles',
    ]);
    const version = await store.writer.append('fixture', '{}');
    await expect(store.reader.read(version)).rejects.toThrow(
      'exceed the recovery scope',
    );
  });

  it('publishes an independent retained pin and rejects a restored older K pointer', async () => {
    const logKey = keys();
    const pinKey = keys();
    const fenceKey = keys();
    const f = authority('fence', fenceKey.publicKey);
    const k = authority('pin', pinKey.publicKey);
    const log = b2('j');
    const pin = b2('k');
    const keyId = keyIdFor(logKey.publicKey);
    const genesisBody = {
      ...source,
      eventId: randomUUID(),
      eventType: 'COVERAGE_SEAL',
      occurredAt: new Date().toISOString(),
      evidenceVersion: 1,
      environmentId,
      sequence: 1,
      previousDigest: '0'.repeat(64),
      keyId,
    };
    const digest = digestDocument(genesisBody);
    const genesis = await log.writer.append(
      'record',
      JSON.stringify({
        ...genesisBody,
        digest,
        signature: sign(
          null,
          Buffer.from(digest, 'hex'),
          logKey.privateKey,
        ).toString('base64'),
      }),
    );
    const anchor = await log.writer.append(
      'anchor',
      JSON.stringify(
        signDocument(
          {
            ...source,
            eventId: genesisBody.eventId,
            evidenceVersion: 1,
            environmentId,
            sequence: 1,
            digest,
            keyId,
          },
          logKey.privateKey,
        ),
      ),
    );
    let dropInitialIndexCommit = true;
    const indexWriter = new RecoveryAuthorityClient(
      k.admin.origin,
      'a'.repeat(43),
      async (url, init) => {
        if (dropInitialIndexCommit) {
          dropInitialIndexCommit = false;
          return new Response(null, { status: 503 });
        }
        const replay = new Request(url, init);
        return Response.json(
          await k.admin.post(new URL(replay.url).pathname, await replay.json()),
        );
      },
    );
    const publisher = new RetainedRecoveryPinPublisher(
      environmentId,
      logKey.publicKey,
      pinKey.privateKey,
      horizon,
      log.reader,
      pin.reader,
      pin.writer,
      {
        indexRead: k.reader,
        indexWrite: indexWriter,
        floorRead: f.reader,
        floorWrite: f.floorWriter,
      },
    );
    const retained = await publisher.retain(null, {
      recordVersions: [genesis],
      anchorVersion: anchor,
    });
    await expect(publisher.commit(null, retained)).rejects.toThrow(
      'did not confirm',
    );
    await expect(
      f.reader.post('/v1/pin-floor/current', { environmentId }),
    ).resolves.toMatchObject({ pinVersion: retained.pinVersion });
    await expect(
      k.reader.post('/v1/checkpoint/current', { environmentId }),
    ).rejects.toThrow('did not confirm');
    await publisher.commit(null, retained);
    const prior = k.snapshot();
    const fences = new RemoteRecoveryFence(environmentId, f.reader);
    const grant = signDocument(
      {
        kind: 'lenver-recovery-fence-v1',
        keyId: keyIdFor(fenceKey.publicKey),
        environmentId,
        revision: '1',
        epoch: '1',
        state: 'ACTIVE',
        destination: source,
      },
      fenceKey.privateKey,
    );
    await f.admin.post('/v1/grants/install', {
      environmentId,
      expectedRevision: null,
      grant,
    });
    await f.admin.post('/v1/admit', { environmentId, revision: '1' });

    const remote = new RemoteRecoveryCustody(
      environmentId,
      k.reader,
      k.reader,
      f.reader,
      log.reader,
      pin.reader,
    );
    const reader = new VerifiedRecoveryCustody(remote, remote, {
      environmentId,
      logPublicKey: logKey.publicKey,
      pinPublicKey: pinKey.publicKey,
      maxPinAgeMs: 60_000,
      minimumRetentionUntil: () => horizon,
    });
    const input = {
      ...source,
      eventId: randomUUID(),
      eventType: 'INTENT_RESERVED',
      occurredAt: new Date().toISOString(),
      holderRef: `hmac-sha256:v1:${'a'.repeat(64)}`,
      requestDigest: `hmac-sha256:v1:${'b'.repeat(64)}`,
      operationRef: `transactions.create:${'c'.repeat(64)}`,
      authorityEpoch: '1',
    };
    const jDb = new DatabaseSync(':memory:');
    const kDb = new DatabaseSync(':memory:');
    try {
      const logWriter = new B2RecoveryLogWriter({
        environmentId,
        journal: jDb,
        checkpoint: () => reader.readCheckpoint(),
        writer: log.writer,
        reader: log.reader,
        signingKey: logKey.privateKey,
        minimumRetentionUntil: horizon,
      });
      const coordinator = new IndependentPinCoordinator({
        environmentId,
        journal: kDb,
        index: k.reader,
        logObjects: log.reader,
        publisher,
      });
      const kToken = 'k'.repeat(43);
      const kEndpoint = kConfirmationEndpoint(kToken, coordinator);
      const kClient = new RecoveryAuthorityClient(
        'https://confirmation.k.workers.dev',
        kToken,
        (url, init) => kEndpoint(new Request(url, init)),
      );
      const producer = new RecoveryCustodyProducer(
        new FencedRecoveryPublication({
          environmentId,
          fence: f.publisher,
          fencePublicKey: fenceKey.publicKey,
          verifyOperation: async (operation) =>
            operation.input.eventId === input.eventId,
        }),
        logWriter,
        new JournaledPinConfirmation(
          new RemotePinConfirmation(kClient),
          logWriter,
        ),
      );
      const jToken = 'j'.repeat(43);
      const jEndpoint = jPublicationEndpoint(jToken, producer);
      const jClient = new RecoveryAuthorityClient(
        'https://publication.j.workers.dev',
        jToken,
        (url, init) => jEndpoint(new Request(url, init)),
      );
      await expect(
        fences.withLease(environmentId, (_grant, leaseId) =>
          jClient.post('/v1/publications', {
            environmentId,
            leaseId,
            fenceRevision: '1',
            expectedPinVersion: retained.pinVersion,
            expectedHeadDigest: retained.headDigest,
            input,
          }),
        ),
      ).resolves.toEqual({ outcome: 'accepted' });
      await expect(reader.verify()).resolves.toMatchObject({
        sequence: 2,
        eventId: input.eventId,
      });
      const uncertain = await reader.readCheckpoint();
      const attempts: string[] = [];
      const uncertainWriter = new B2RecoveryLogWriter({
        environmentId,
        journal: jDb,
        checkpoint: () => reader.readCheckpoint(),
        writer: {
          async append(name) {
            attempts.push(name);
            throw new Error('Simulated timeout after upload dispatch');
          },
        },
        reader: log.reader,
        signingKey: logKey.privateKey,
        minimumRetentionUntil: horizon,
      });
      const request = {
        environmentId,
        leaseId: randomUUID(),
        fenceRevision: '1',
        expectedPinVersion: uncertain.pinVersion,
        expectedHeadDigest: uncertain.head.digest,
        input: { ...input, eventId: randomUUID() },
      };
      await expect(uncertainWriter.append(request)).rejects.toThrow('timeout');
      await expect(uncertainWriter.append(request)).rejects.toThrow(
        'requires reconciliation',
      );
      expect(attempts).toHaveLength(1);
      const staleRequest = {
        environmentId,
        expected: retained,
        next: { ...retained, sequence: 2, pinVersion: randomUUID() },
      };
      await expect(
        f.floorWriter.post('/v1/pin-floor/advance', staleRequest),
      ).rejects.toThrow('did not confirm');
      k.restore(prior);
      await expect(
        new VerifiedRecoveryCustody(remote, remote, {
          environmentId,
          logPublicKey: logKey.publicKey,
          pinPublicKey: pinKey.publicKey,
          maxPinAgeMs: 60_000,
          minimumRetentionUntil: () => horizon,
        }).verify(),
      ).rejects.toThrow('independent floor');
    } finally {
      jDb.close();
      kDb.close();
    }
  });

  it('holds a fence closed until both the runtime and publication leases drain', async () => {
    const key = keys();
    const f = authority('fence', key.publicKey);
    const grant = (revision: string, state: string) =>
      signDocument(
        {
          kind: 'lenver-recovery-fence-v1',
          keyId: keyIdFor(key.publicKey),
          environmentId,
          revision,
          epoch: '1',
          state,
        },
        key.privateKey,
      );
    await f.admin.post('/v1/grants/install', {
      environmentId,
      expectedRevision: null,
      grant: grant('1', 'ACTIVE'),
    });
    await f.floorWriter.post('/v1/pin-floor/advance', {
      environmentId,
      expected: null,
      next: {
        sequence: 1,
        headDigest: 'a'.repeat(64),
        pinVersion: randomUUID(),
      },
    });
    await f.admin.post('/v1/admit', { environmentId, revision: '1' });
    const leaseId = randomUUID();
    const publicationId = randomUUID();
    await f.reader.post('/v1/leases/acquire', { environmentId, leaseId });
    await f.publisher.post('/v1/publication-leases/acquire', {
      environmentId,
      leaseId,
      publicationId,
      fenceRevision: '1',
    });
    await expect(f.admin.post('/v1/drain', { environmentId })).resolves.toEqual(
      { closed: true, active: 1, pending: 1 },
    );
    await f.reader.post('/v1/leases/release', { environmentId, leaseId });
    const transition = {
      environmentId,
      expectedRevision: '1',
      grant: grant('2', 'FENCED'),
    };
    await expect(
      f.admin.post('/v1/grants/install', transition),
    ).rejects.toThrow('did not confirm');
    await expect(
      f.reader.post('/v1/leases/acquire', {
        environmentId,
        leaseId: randomUUID(),
      }),
    ).rejects.toThrow('did not confirm');
    await expect(
      f.reader.post('/v1/publication-leases/release', {
        environmentId,
        publicationId,
      }),
    ).rejects.toThrow('did not confirm');
    await f.publisher.post('/v1/publication-leases/release', {
      environmentId,
      publicationId,
    });
    await expect(
      f.admin.post('/v1/grants/install', transition),
    ).resolves.toMatchObject({
      grant: { state: 'FENCED' },
    });
  });
});
