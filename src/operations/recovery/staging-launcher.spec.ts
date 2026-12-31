import {
  mkdtemp,
  readdir,
  readFile,
  rm,
  stat,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { documentSources, refresh, requireBinding } from './staging-launcher';

describe('staging launcher with synthetic sources', () => {
  const config = {
    environmentId: 'staging',
    serviceId: 'srv-staging',
    backendCommit: 'a'.repeat(40),
    destinationId: 'neon-staging',
    productionServiceId: 'srv-production',
    legacyServiceId: 'srv-legacy',
    productionDestinationId: 'neon-production',
  };
  const environment = {
    LENVER_RECOVERY_ENVIRONMENT_ID: config.environmentId,
    RENDER_SERVICE_ID: config.serviceId,
    RENDER_GIT_COMMIT: config.backendCommit,
    LENVER_RECOVERY_DATABASE_TARGET_ID: config.destinationId,
    LENVER_APPLE_ENVIRONMENT: 'staging',
  };
  const documents = {
    observation: {
      url: 'https://observer.example/observation',
      token: 'a'.repeat(43),
    },
    reconciliation: {
      url: 'https://operator.example/reconciliation',
      token: 'b'.repeat(43),
    },
    authorization: {
      url: 'https://operator.example/authorization',
      token: 'c'.repeat(43),
    },
    writerDisposition: {
      url: 'https://observer.example/disposition',
      token: 'd'.repeat(43),
    },
  };
  let directory: string;
  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), 'lenver-launcher-test-'));
    jest.replaceProperty(process, 'env', { ...environment });
  });
  afterEach(async () => {
    jest.restoreAllMocks();
    await rm(directory, { recursive: true, force: true });
  });

  it('rejects a different revision or production destination', () => {
    expect(() => requireBinding(config)).not.toThrow();
    expect(() =>
      requireBinding({ ...config, backendCommit: 'b'.repeat(40) }),
    ).toThrow();
    expect(() =>
      requireBinding({
        ...config,
        productionDestinationId: config.destinationId,
      }),
    ).toThrow();
  });

  it('rejects insecure or shared observation and authorization sources', () => {
    expect(() => documentSources({ documents })).not.toThrow();
    expect(() =>
      documentSources({
        documents: {
          ...documents,
          observation: {
            ...documents.observation,
            url: 'http://observer.example',
          },
        },
      }),
    ).toThrow();
    expect(() =>
      documentSources({
        documents: {
          ...documents,
          observation: {
            ...documents.observation,
            url: 'https://operator.example/observation',
          },
        },
      }),
    ).toThrow();
  });

  it('writes only private documents after all sources respond', async () => {
    jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(() =>
        Promise.resolve(Response.json({ synthetic: true })),
      );
    await refresh(documentSources({ documents }), directory);
    expect((await readdir(directory)).sort()).toEqual([
      'authorization.json',
      'observation.json',
      'reconciliation.json',
      'writerDisposition.json',
    ]);
    const path = join(directory, 'observation.json');
    expect((await stat(path)).mode & 0o077).toBe(0);
    expect(JSON.parse(await readFile(path, 'utf8'))).toEqual({
      synthetic: true,
    });
  });

  it('preserves the previous files if any source is unavailable', async () => {
    await writeFile(join(directory, 'observation.json'), 'previous', {
      mode: 0o600,
    });
    jest
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(null, { status: 503 }));
    await expect(
      refresh(documentSources({ documents }), directory),
    ).rejects.toThrow();
    expect(await readdir(directory)).toEqual(['observation.json']);
    expect(await readFile(join(directory, 'observation.json'), 'utf8')).toBe(
      'previous',
    );
  });
});
