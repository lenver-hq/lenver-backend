import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { mkdtemp, open, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import {
  object,
  readJson,
} from '../../modules/recovery/recovery-remote-protocol';

const DOCUMENTS = [
  'observation',
  'reconciliation',
  'authorization',
  'writerDisposition',
] as const;
const TOKEN = /^[A-Za-z0-9_-]{43,128}$/;

async function privateConfiguration(
  path: string,
): Promise<Record<string, unknown>> {
  if (!isAbsolute(path))
    throw new Error('Invalid launcher configuration reference');
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await file.stat();
    if (
      !stat.isFile() ||
      (stat.mode & 0o077) !== 0 ||
      stat.size > 64 * 1024 ||
      (process.getuid && stat.uid !== process.getuid())
    )
      throw new Error('Launcher configuration must be private');
    return object(JSON.parse(await file.readFile('utf8')));
  } finally {
    await file.close();
  }
}

export function requireBinding(config: Record<string, unknown>) {
  const pairs = [
    ['environmentId', 'LENVER_RECOVERY_ENVIRONMENT_ID'],
    ['serviceId', 'RENDER_SERVICE_ID'],
    ['backendCommit', 'RENDER_GIT_COMMIT'],
    ['destinationId', 'LENVER_RECOVERY_DATABASE_TARGET_ID'],
  ];
  if (
    pairs.some(
      ([key, variable]) =>
        typeof config[key] !== 'string' ||
        !config[key] ||
        config[key] !== process.env[variable],
    ) ||
    !/^[a-f0-9]{40}$/.test(String(config.backendCommit)) ||
    typeof config.productionServiceId !== 'string' ||
    !config.productionServiceId ||
    typeof config.legacyServiceId !== 'string' ||
    !config.legacyServiceId ||
    typeof config.productionDestinationId !== 'string' ||
    !config.productionDestinationId ||
    config.serviceId === config.productionServiceId ||
    config.serviceId === config.legacyServiceId ||
    config.destinationId === config.productionDestinationId ||
    process.env.LENVER_APPLE_ENVIRONMENT !== 'staging' ||
    process.env.LENVER_SYNTHETIC_STAGING !== undefined ||
    process.env.LENVER_DEVICE_DEVELOPMENT !== undefined
  )
    throw new Error('Launcher is not bound to the approved Staging target');
}

export function documentSources(config: Record<string, unknown>) {
  const documents = object(config.documents);
  const sources = DOCUMENTS.map((name) => {
    const source = object(documents[name]);
    if (
      typeof source.url !== 'string' ||
      typeof source.token !== 'string' ||
      !TOKEN.test(source.token)
    )
      throw new Error('Invalid evidence source');
    const url = new URL(source.url);
    if (
      url.protocol !== 'https:' ||
      url.username ||
      url.password ||
      url.hash ||
      url.search
    )
      throw new Error('Evidence sources require pinned HTTPS URLs');
    return { name, url, token: source.token };
  });
  if (
    sources[0].url.origin === sources[2].url.origin ||
    new Set(sources.map(({ token }) => token)).size !== sources.length
  )
    throw new Error('Observation and authorization sources must be separated');
  return sources;
}

export async function refresh(
  sources: ReturnType<typeof documentSources>,
  directory: string,
) {
  // The runtime verifies signatures, freshness and cross-document bindings.
  const documents = await Promise.all(
    sources.map(async ({ name, url, token }) => {
      const response = await fetch(url, {
        headers: {
          authorization: 'Bearer ' + token,
          'cache-control': 'no-store',
        },
        redirect: 'error',
        signal: AbortSignal.timeout(5_000),
      });
      if (response.status !== 200) {
        await response.body?.cancel();
        throw new Error('Evidence source unavailable');
      }
      return {
        name,
        body: JSON.stringify(object(await readJson(response, 4 * 1024 * 1024))),
      };
    }),
  );
  for (const { name, body } of documents) {
    const temporary = join(directory, name + '.' + randomUUID());
    await writeFile(temporary, body, { flag: 'wx', mode: 0o600 });
    await rename(temporary, join(directory, name + '.json'));
  }
}

function exited(child: ChildProcess): Promise<void> {
  return new Promise((resolveExit) => {
    child.once('exit', () => resolveExit());
    child.once('error', () => resolveExit());
  });
}

async function main() {
  const path = process.env.LENVER_RECOVERY_LAUNCHER_CONFIG_PATH;
  if (!path) throw new Error('Launcher configuration is required');
  const config = await privateConfiguration(path);
  requireBinding(config);
  const connectors = object(config.connectors);
  if (connectors.environmentId !== config.environmentId)
    throw new Error('Connector environment does not match');
  const sources = documentSources(config);
  const directory = await mkdtemp(join(tmpdir(), 'lenver-staging-'));
  let child: ChildProcess | undefined;
  let childExit: Promise<void> | undefined;
  let stopping = false;
  const stop = () => {
    stopping = true;
    child?.kill('SIGTERM');
  };
  process.once('SIGTERM', stop);
  process.once('SIGINT', stop);
  try {
    await writeFile(
      join(directory, 'connectors.json'),
      JSON.stringify(connectors),
      { flag: 'wx', mode: 0o600 },
    );
    await refresh(sources, directory);
    if (stopping) return;
    const environment: NodeJS.ProcessEnv = {
      ...process.env,
      LENVER_RECOVERY_CONNECTORS_PATH: join(directory, 'connectors.json'),
      LENVER_RECOVERY_OBSERVATION_PATH: join(directory, 'observation.json'),
      LENVER_RECOVERY_RECONCILIATION_PATH: join(
        directory,
        'reconciliation.json',
      ),
      LENVER_RECOVERY_AUTHORIZATION_PATH: join(directory, 'authorization.json'),
      LENVER_RECOVERY_WRITER_DISPOSITION_PATH: join(
        directory,
        'writerDisposition.json',
      ),
    };
    delete environment.LENVER_RECOVERY_LAUNCHER_CONFIG_PATH;
    child = spawn(
      process.execPath,
      [resolve(__dirname, 'staging-runtime.js')],
      {
        env: environment,
        stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
      },
    );
    let ended = false;
    childExit = exited(child).then(() => {
      ended = true;
    });
    while (!stopping && !ended) {
      await Promise.race([childExit, delay(15_000, undefined, { ref: false })]);
      if (!stopping && !ended) await refresh(sources, directory);
    }
    if (!stopping) throw new Error('Staging runtime stopped');
  } finally {
    child?.kill('SIGTERM');
    if (childExit) {
      await Promise.race([childExit, delay(10_000, undefined, { ref: false })]);
      if (child?.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL');
        await childExit;
      }
    }
    process.removeListener('SIGTERM', stop);
    process.removeListener('SIGINT', stop);
    await rm(directory, { recursive: true, force: true });
  }
}

if (require.main === module)
  void main().catch(() => {
    process.stderr.write(
      'Staging launcher unavailable; admission remains closed\n',
    );
    process.exitCode = 1;
  });
