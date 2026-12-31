import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtemp, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { composeRecoveryHost } from './host-composition';

describe('recovery host composition with synthetic credentials', () => {
  let directory: string;
  const token = () => randomBytes(32).toString('base64url');

  beforeEach(async () => {
    directory = await realpath(
      await mkdtemp(join(tmpdir(), 'lenver-host-test-')),
    );
  });

  afterEach(async () => {
    await rm(directory, { recursive: true, force: true });
  });

  async function file(name: string, contents: string, mode = 0o600) {
    const path = join(directory, name);
    await writeFile(path, contents, { mode });
    return path;
  }

  function bucket(accountId: string, keyId: string) {
    return {
      accountId,
      bucketId: accountId + '-bucket',
      prefix: 'staging/',
      applicationKeyId: keyId,
      applicationKey: token(),
    };
  }

  async function configuration(role: 'J' | 'K') {
    const signing = generateKeyPairSync('ed25519');
    const other = generateKeyPairSync('ed25519');
    const fence = generateKeyPairSync('ed25519');
    const verifier = generateKeyPairSync('ed25519');
    const privatePem = (key: typeof signing.privateKey) =>
      key.export({ format: 'pem', type: 'pkcs8' }).toString();
    const publicPem = (key: typeof signing.publicKey) =>
      key.export({ format: 'pem', type: 'spki' }).toString();
    const base = {
      role,
      environmentId: 'staging',
      port: 18443,
      relayToken: token(),
      journalPath: join(directory, role + '.sqlite'),
      tlsCertificatePath: await file('cert', 'synthetic certificate'),
      tlsPrivateKeyPath: await file('tls', privatePem(signing.privateKey)),
      signingKeyPath: await file('signing', privatePem(signing.privateKey)),
      minimumRetainUntil: new Date(Date.now() + 86400000).toISOString(),
      indexOrigin: 'https://index.accountk.workers.dev',
      fenceOrigin: 'https://fence.accountf.workers.dev',
      indexReadToken: token(),
    };
    const config =
      role === 'J'
        ? {
            ...base,
            runtimeToken: token(),
            fenceReadToken: token(),
            fencePublisherToken: token(),
            confirmationOrigin: 'https://index.accountk.workers.dev',
            confirmationToken: token(),
            pinPublicKeyPath: await file(
              'pin-public',
              publicPem(other.publicKey),
            ),
            fencePublicKeyPath: await file(
              'fence-public',
              publicPem(fence.publicKey),
            ),
            verifier: {
              origin: 'https://verifier.example',
              token: token(),
              publicKeyPath: await file(
                'verifier-public',
                publicPem(verifier.publicKey),
              ),
            },
            logReader: bucket('j', 'j-read'),
            logWriter: bucket('j', 'j-write'),
            pinReader: bucket('k', 'k-read'),
          }
        : {
            ...base,
            confirmationToken: token(),
            indexWriteToken: token(),
            floorReadToken: token(),
            floorWriteToken: token(),
            logPublicKeyPath: await file(
              'log-public',
              publicPem(other.publicKey),
            ),
            logReader: bucket('j', 'j-read'),
            pinReader: bucket('k', 'k-read'),
            pinWriter: bucket('k', 'k-write'),
          };
    return { config, path: await file('config.json', JSON.stringify(config)) };
  }

  it.each(['J', 'K'] as const)(
    'composes %s with a private persistent journal',
    async (role) => {
      const { path, config } = await configuration(role);
      const host = await composeRecoveryHost(path);
      try {
        expect((await stat(config.journalPath)).mode & 0o077).toBe(0);
        const denied = await host.handler(
          new Request('https://localhost/v1/publications', { method: 'POST' }),
        );
        expect(denied.status).not.toBe(200);
      } finally {
        host.journal.close();
      }
    },
  );

  it('rejects a configuration readable by other users', async () => {
    const { config } = await configuration('J');
    const path = await file(
      'public-config.json',
      JSON.stringify(config),
      0o644,
    );
    await expect(composeRecoveryHost(path)).rejects.toThrow('private');
  });
});
