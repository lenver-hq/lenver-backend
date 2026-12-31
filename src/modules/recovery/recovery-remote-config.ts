import { createPublicKey } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import {
  B2RetainedEvidenceReader,
  type B2RecoveryConfiguration,
} from './recovery-b2-reader';
import { VerifiedRecoveryCustody } from './recovery-custody';
import {
  RecoveryAuthorityClient,
  RemoteRecoveryCustody,
  RemoteRecoveryFence,
} from './recovery-remote-connectors';
import { object } from './recovery-remote-protocol';

export const RECOVERY_REMOTE_PROVIDERS = Symbol('RECOVERY_REMOTE_PROVIDERS');

function field(config: Record<string, unknown>, key: string): string {
  const value = config[key];
  if (typeof value !== 'string' || !value || value.length > 4096)
    throw new Error('Recovery connector configuration is incomplete');
  return value;
}

function b2Config(input: unknown): B2RecoveryConfiguration {
  const config = object(input);
  const prefix = field(config, 'prefix');
  if (!/^[a-zA-Z0-9/_-]+\/$/.test(prefix))
    throw new Error('B2 recovery prefix must name a scoped directory');
  return {
    prefix,
    accountId: field(config, 'accountId'),
    bucketId: field(config, 'bucketId'),
    applicationKeyId: field(config, 'applicationKeyId'),
    applicationKey: field(config, 'applicationKey'),
  };
}

export async function createRemoteRecoveryProviders() {
  const path = process.env.LENVER_RECOVERY_CONNECTORS_PATH;
  if (path === undefined) return null;
  const environmentId = process.env.LENVER_RECOVERY_ENVIRONMENT_ID;
  if (
    !isAbsolute(path) ||
    !environmentId ||
    process.env.LENVER_APPLE_ENVIRONMENT !== 'staging' ||
    process.env.LENVER_SYNTHETIC_STAGING !== undefined ||
    process.env.LENVER_DEVICE_DEVELOPMENT !== undefined
  )
    throw new Error('Remote recovery is scoped to regular Staging');
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  let config: Record<string, unknown>;
  try {
    const info = await file.stat();
    if (!info.isFile() || (info.mode & 0o077) !== 0 || info.size > 16 * 1024)
      throw new Error('Recovery configuration file must be private');
    try {
      config = object(JSON.parse(await file.readFile('utf8')));
    } catch {
      throw new Error('Recovery configuration file is invalid');
    }
  } finally {
    await file.close();
  }
  const j = object(config.j);
  const k = object(config.k);
  const fenceConfig = object(config.fence);
  const tokens = [
    field(j, 'token'),
    field(k, 'token'),
    field(fenceConfig, 'token'),
  ];
  const producer = new RecoveryAuthorityClient(
    field(j, 'origin'),
    tokens[0],
    fetch,
    30_000,
  );
  const index = new RecoveryAuthorityClient(field(k, 'origin'), tokens[1]);
  const fence = new RecoveryAuthorityClient(
    field(fenceConfig, 'origin'),
    tokens[2],
  );
  const workerAccounts = [producer, index, fence].map((authority) => {
    const labels = new URL(authority.origin).hostname.split('.');
    if (labels.length !== 4)
      throw new Error('Recovery Worker must have a scoped account hostname');
    return labels[1];
  });
  const logBucket = b2Config(j.b2Read);
  const pinBucket = b2Config(k.b2Read);
  const pinAgeMs = config.pinAgeMs;
  const retainUntil = Date.parse(field(config, 'minimumRetainUntil'));
  if (
    config.environmentId !== environmentId ||
    new Set(workerAccounts).size !== 3 ||
    new Set(tokens).size !== 3 ||
    logBucket.accountId === pinBucket.accountId ||
    logBucket.bucketId === pinBucket.bucketId ||
    logBucket.applicationKeyId === pinBucket.applicationKeyId ||
    !Number.isFinite(retainUntil) ||
    retainUntil <= Date.now() ||
    typeof pinAgeMs !== 'number' ||
    !Number.isSafeInteger(pinAgeMs) ||
    pinAgeMs < 1 ||
    pinAgeMs > 25 * 60_000
  )
    throw new Error('Recovery domains or policy are not isolated');
  const remote = new RemoteRecoveryCustody(
    environmentId,
    producer,
    index,
    fence,
    new B2RetainedEvidenceReader(logBucket),
    new B2RetainedEvidenceReader(pinBucket),
  );
  return {
    custody: new VerifiedRecoveryCustody(remote, remote, {
      environmentId,
      logPublicKey: createPublicKey(field(j, 'publicKey')),
      pinPublicKey: createPublicKey(field(k, 'publicKey')),
      maxPinAgeMs: pinAgeMs,
      minimumRetentionUntil: () => retainUntil,
    }),
    fence: new RemoteRecoveryFence(environmentId, fence),
  };
}
