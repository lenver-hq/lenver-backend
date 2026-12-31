import { createPrivateKey, createPublicKey } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, readFile, realpath } from 'node:fs/promises';
import { dirname, isAbsolute } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  B2RetainedEvidenceReader,
  B2RetainedEvidenceWriter,
  type B2RecoveryConfiguration,
} from '../../modules/recovery/recovery-b2-reader';
import { VerifiedRecoveryCustody } from '../../modules/recovery/recovery-custody';
import { RecoveryCustodyProducer } from '../../modules/recovery/recovery-custody-publisher';
import {
  B2RecoveryLogWriter,
  FencedRecoveryPublication,
  JournaledPinConfirmation,
} from '../../modules/recovery/recovery-j-publisher';
import { IndependentPinCoordinator } from '../../modules/recovery/recovery-pin-coordinator';
import { RetainedRecoveryPinPublisher } from '../../modules/recovery/recovery-pin-publisher';
import {
  jPublicationEndpoint,
  kConfirmationEndpoint,
  RemotePinConfirmation,
} from '../../modules/recovery/recovery-publication-http';
import {
  RecoveryAuthorityClient,
  RemoteRecoveryCustody,
} from '../../modules/recovery/recovery-remote-connectors';
import { keyIdFor } from '../../modules/recovery/recovery-signed-document';
import { object } from '../../modules/recovery/recovery-remote-protocol';
import { RecoveryOperationVerifier } from './operation-verifier';

const TOKEN = /^[A-Za-z0-9_-]{43,128}$/;

function field(config: Record<string, unknown>, name: string): string {
  const value = config[name];
  if (typeof value !== 'string' || !value || value.length > 8192)
    throw new Error('Recovery host configuration is incomplete');
  return value;
}

function token(config: Record<string, unknown>, name: string): string {
  const value = field(config, name);
  if (!TOKEN.test(value)) throw new Error('Invalid recovery host credential');
  return value;
}

function b2(config: Record<string, unknown>): B2RecoveryConfiguration {
  const value = {
    accountId: field(config, 'accountId'),
    bucketId: field(config, 'bucketId'),
    prefix: field(config, 'prefix'),
    applicationKeyId: field(config, 'applicationKeyId'),
    applicationKey: field(config, 'applicationKey'),
  };
  if (!/^[a-zA-Z0-9/_-]+\/$/.test(value.prefix))
    throw new Error('Invalid recovery bucket prefix');
  return value;
}

async function privateFile(path: string): Promise<string> {
  if (!isAbsolute(path))
    throw new Error('Recovery host requires absolute paths');
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await file.stat();
    if (
      !stat.isFile() ||
      (stat.mode & 0o077) !== 0 ||
      stat.size > 64 * 1024 ||
      (process.getuid && stat.uid !== process.getuid())
    )
      throw new Error('Recovery host configuration must be private');
    return await file.readFile('utf8');
  } finally {
    await file.close();
  }
}

async function journalAt(path: string): Promise<DatabaseSync> {
  if (!isAbsolute(path) || (await realpath(dirname(path))) !== dirname(path))
    throw new Error('Recovery journal requires a private absolute directory');
  const parent = await lstat(dirname(path));
  if (
    !parent.isDirectory() ||
    (parent.mode & 0o077) !== 0 ||
    (process.getuid && parent.uid !== process.getuid())
  )
    throw new Error('Recovery journal directory must be private');
  try {
    const file = await open(path, 'wx', 0o600);
    await file.close();
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
  }
  const stat = await lstat(path);
  if (
    !stat.isFile() ||
    (stat.mode & 0o077) !== 0 ||
    (process.getuid && stat.uid !== process.getuid())
  )
    throw new Error('Recovery journal must be a private regular file');
  return new DatabaseSync(path);
}

function distinct(values: string[]) {
  if (new Set(values).size !== values.length)
    throw new Error('Recovery host credentials must be distinct');
}

export async function composeRecoveryHost(configPath: string) {
  const config = object(JSON.parse(await privateFile(configPath)));
  const role = field(config, 'role');
  const environmentId = field(config, 'environmentId');
  if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(environmentId))
    throw new Error('Invalid recovery environment');
  const relayToken = token(config, 'relayToken');
  const port = config.port;
  if (
    typeof port !== 'number' ||
    !Number.isInteger(port) ||
    port < 1024 ||
    port > 65535
  )
    throw new Error('Invalid recovery host port');
  const tls = {
    cert: await readFile(field(config, 'tlsCertificatePath')),
    key: await privateFile(field(config, 'tlsPrivateKeyPath')),
    minVersion: 'TLSv1.2' as const,
  };
  const signingKey = createPrivateKey(
    await privateFile(field(config, 'signingKeyPath')),
  );
  keyIdFor(createPublicKey(signingKey));
  const retainUntil = Date.parse(field(config, 'minimumRetainUntil'));
  if (!Number.isFinite(retainUntil) || retainUntil <= Date.now())
    throw new Error('Invalid recovery retention horizon');
  const journal = await journalAt(field(config, 'journalPath'));
  try {
    if (role === 'J') {
      const runtimeToken = token(config, 'runtimeToken');
      const index = new RecoveryAuthorityClient(
        field(config, 'indexOrigin'),
        token(config, 'indexReadToken'),
      );
      const floor = new RecoveryAuthorityClient(
        field(config, 'fenceOrigin'),
        token(config, 'fenceReadToken'),
      );
      const publisher = new RecoveryAuthorityClient(
        field(config, 'fenceOrigin'),
        token(config, 'fencePublisherToken'),
      );
      const confirmation = new RecoveryAuthorityClient(
        field(config, 'confirmationOrigin'),
        token(config, 'confirmationToken'),
        fetch,
        30_000,
      );
      const verifierConfig = object(config.verifier);
      const verifier = new RecoveryOperationVerifier(
        field(verifierConfig, 'origin'),
        token(verifierConfig, 'token'),
        await privateFile(field(verifierConfig, 'publicKeyPath')),
        environmentId,
      );
      distinct([
        relayToken,
        runtimeToken,
        token(config, 'indexReadToken'),
        token(config, 'fenceReadToken'),
        token(config, 'fencePublisherToken'),
        token(config, 'confirmationToken'),
        token(verifierConfig, 'token'),
      ]);
      const readerConfig = b2(object(config.logReader));
      const writerConfig = b2(object(config.logWriter));
      const pinConfig = b2(object(config.pinReader));
      if (
        readerConfig.accountId !== writerConfig.accountId ||
        readerConfig.bucketId !== writerConfig.bucketId ||
        readerConfig.prefix !== writerConfig.prefix ||
        readerConfig.applicationKeyId === writerConfig.applicationKeyId ||
        readerConfig.accountId === pinConfig.accountId
      )
        throw new Error('Recovery J storage scope is not separated');
      const logReader = new B2RetainedEvidenceReader(readerConfig);
      const pinReader = new B2RetainedEvidenceReader(pinConfig);
      const remote = new RemoteRecoveryCustody(
        environmentId,
        index,
        index,
        floor,
        logReader,
        pinReader,
      );
      const pinPublicKey = createPublicKey(
        await privateFile(field(config, 'pinPublicKeyPath')),
      );
      const fencePublicKey = createPublicKey(
        await privateFile(field(config, 'fencePublicKeyPath')),
      );
      distinct([
        keyIdFor(pinPublicKey),
        keyIdFor(createPublicKey(signingKey)),
        keyIdFor(fencePublicKey),
        verifier.keyId,
      ]);
      const custody = new VerifiedRecoveryCustody(remote, remote, {
        environmentId,
        logPublicKey: createPublicKey(signingKey),
        pinPublicKey,
        maxPinAgeMs: 25 * 60_000,
        minimumRetentionUntil: () => retainUntil,
      });
      const log = new B2RecoveryLogWriter({
        environmentId,
        journal,
        checkpoint: () => custody.readCheckpoint(),
        writer: new B2RetainedEvidenceWriter(writerConfig),
        reader: logReader,
        signingKey,
        minimumRetentionUntil: retainUntil,
      });
      const producer = new RecoveryCustodyProducer(
        new FencedRecoveryPublication({
          environmentId,
          fence: publisher,
          fencePublicKey,
          verifyOperation: (operation, grant) =>
            verifier.verify(operation, grant),
        }),
        log,
        new JournaledPinConfirmation(
          new RemotePinConfirmation(confirmation),
          log,
        ),
      );
      return {
        port,
        tls,
        relayToken,
        handler: jPublicationEndpoint(runtimeToken, producer),
        journal,
      };
    }
    if (role === 'K') {
      const confirmationToken = token(config, 'confirmationToken');
      const indexRead = new RecoveryAuthorityClient(
        field(config, 'indexOrigin'),
        token(config, 'indexReadToken'),
      );
      const indexWrite = new RecoveryAuthorityClient(
        field(config, 'indexOrigin'),
        token(config, 'indexWriteToken'),
      );
      const floorRead = new RecoveryAuthorityClient(
        field(config, 'fenceOrigin'),
        token(config, 'floorReadToken'),
      );
      const floorWrite = new RecoveryAuthorityClient(
        field(config, 'fenceOrigin'),
        token(config, 'floorWriteToken'),
      );
      distinct([
        relayToken,
        confirmationToken,
        token(config, 'indexReadToken'),
        token(config, 'indexWriteToken'),
        token(config, 'floorReadToken'),
        token(config, 'floorWriteToken'),
      ]);
      const logConfig = b2(object(config.logReader));
      const readerConfig = b2(object(config.pinReader));
      const writerConfig = b2(object(config.pinWriter));
      if (
        readerConfig.accountId !== writerConfig.accountId ||
        readerConfig.bucketId !== writerConfig.bucketId ||
        readerConfig.prefix !== writerConfig.prefix ||
        readerConfig.applicationKeyId === writerConfig.applicationKeyId ||
        logConfig.accountId === readerConfig.accountId
      )
        throw new Error('Recovery K storage scope is not separated');
      const logPublicKey = createPublicKey(
        await privateFile(field(config, 'logPublicKeyPath')),
      );
      const logReader = new B2RetainedEvidenceReader(logConfig);
      const pinReader = new B2RetainedEvidenceReader(readerConfig);
      const pins = new RetainedRecoveryPinPublisher(
        environmentId,
        logPublicKey,
        signingKey,
        retainUntil,
        logReader,
        pinReader,
        new B2RetainedEvidenceWriter(writerConfig),
        { indexRead, indexWrite, floorRead, floorWrite },
      );
      const coordinator = new IndependentPinCoordinator({
        environmentId,
        journal,
        logObjects: logReader,
        index: indexRead,
        publisher: pins,
      });
      return {
        port,
        tls,
        relayToken,
        handler: kConfirmationEndpoint(confirmationToken, coordinator),
        journal,
      };
    }
    throw new Error('Recovery host role must be J or K');
  } catch (error) {
    journal.close();
    throw error;
  }
}
