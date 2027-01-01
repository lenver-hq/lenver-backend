import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readlinkSync,
  readSync,
  type BigIntStats,
} from 'node:fs';
import { AppleSigningStartupError } from './apple-auth.errors';

export const RENDER_APPLE_SECRET = '/etc/secrets/lenver-apple-staging.p8';
const SECRET_NAME = 'lenver-apple-staging.p8';
const GENERATION = /^\.\.\d{4}_\d{2}_\d{2}_\d{2}_\d{2}_\d{2}\.(0|[1-9]\d{0,9})$/;
const MAX_BYTES = 16_384;

export function isAuthorizedRenderAppleSecret(
  file: string,
  env: NodeJS.ProcessEnv,
): boolean {
  return file === RENDER_APPLE_SECRET &&
    env.RENDER_SERVICE_ID === 'srv-dcqun208v5cc73afhn3g' &&
    env.LENVER_PORTFOLIO_MODE === 'postgres-v1' &&
    env.NODE_ENV === 'production' &&
    env.LENVER_APPLE_ENVIRONMENT === 'staging' &&
    env.APPLE_CLIENT_ID === 'com.ferrari.lenver.staging' &&
    env.APPLE_PRIVATE_KEY_P8 === undefined;
}

/**
 * Read the Render projected secret through pinned Linux directory descriptors.
 * The optional directory permits isolated fixtures. The caller always uses the
 * fixed platform directory.
 */
export function readRenderAppleSecretFile(directory = '/etc/secrets'): string {
  if (process.platform !== 'linux' ||
      !/^\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+$/.test(directory))
    throw new AppleSigningStartupError('open', 'Invalid secret directory');

  const descriptors: number[] = [];
  const checks: Array<() => void> = [];
  const parts = directory.slice(1).split('/');
  const directoryFlags = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;

  try {
    const root = openSync('/', directoryFlags);
    descriptors.push(root);
    assertDirectory(fstatSync(root, { bigint: true }), false);
    let parent = root;

    for (const [index, part] of parts.entries()) {
      const entry = descriptorPath(parent, part);
      const isSecretDirectory = index === parts.length - 1;
      parent = openDirectory(entry, isSecretDirectory, descriptors, checks);
    }

    const reference = descriptorPath(parent, SECRET_NAME);
    let leaf = reference;
    const referenceInfo = lstatSync(reference, { bigint: true });
    if (referenceInfo.isSymbolicLink()) {
      const destination = readOwnedLink(reference, checks, referenceInfo);
      let generation: string;
      if (destination === '..data/' + SECRET_NAME) {
        generation = readOwnedLink(descriptorPath(parent, '..data'), checks);
      } else {
        const suffix = '/' + SECRET_NAME;
        if (!destination.endsWith(suffix)) throw new AppleSigningStartupError('generation', 'Invalid secret link');
        generation = destination.slice(0, -suffix.length);
      }
      // AtomicWriter appends an unpadded decimal uint32 to the timestamp.
      const generationName = GENERATION.exec(generation);
      if (!generationName || Number(generationName[1]) > 0xffff_ffff)
        throw new AppleSigningStartupError('generation', 'Invalid secret generation');
      const generationFd = openDirectory(
        descriptorPath(parent, generation), false, descriptors, checks,
      );
      leaf = descriptorPath(generationFd, SECRET_NAME);
    } else {
      assertSecret(referenceInfo);
    }
    const before = lstatSync(leaf, { bigint: true });
    assertSecret(before);
    if (leaf === reference && !sameFile(referenceInfo, before))
      throw new AppleSigningStartupError('metadata', 'Secret changed');
    const fd = openSync(leaf, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    descriptors.push(fd);
    const opened = fstatSync(fd, { bigint: true });
    assertSecret(opened);
    if (!sameFile(before, opened)) throw new AppleSigningStartupError('metadata', 'Secret changed');

    // Bound the read even if the file grows after fstat.
    const bytes = Buffer.alloc(MAX_BYTES + 1);
    let length = 0;
    while (length < bytes.length) {
      const count = readSync(fd, bytes, length, bytes.length - length, null);
      if (count === 0) break;
      length += count;
    }
    const after = fstatSync(fd, { bigint: true });
    if (BigInt(length) !== opened.size || !sameFile(opened, after) ||
        !sameFile(after, lstatSync(leaf, { bigint: true })))
      throw new AppleSigningStartupError('metadata', 'Secret changed');
    for (const check of checks.reverse()) check();

    const pem = bytes.subarray(0, length).toString('utf8').replace(/\\n/g, '\n');
    if (!/^-----BEGIN PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END PRIVATE KEY-----\r?\n?$/.test(pem))
      throw new AppleSigningStartupError('pem', 'Invalid private key format');
    return pem;
  } catch (error) {
    if (error instanceof AppleSigningStartupError) throw error;
    throw new AppleSigningStartupError('open', 'Could not read protected secret');
  } finally {
    for (const fd of descriptors.reverse()) closeSync(fd);
  }
}

function descriptorPath(fd: number, name: string): string {
  // Linux procfs resolves this prefix to the already-open directory.
  return '/proc/self/fd/' + fd + '/' + name;
}

function openDirectory(
  entry: string,
  secretDirectory: boolean,
  descriptors: number[],
  checks: Array<() => void>,
): number {
  const before = lstatSync(entry, { bigint: true });
  assertDirectory(before, secretDirectory);
  const fd = openSync(
    entry, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
  );
  descriptors.push(fd);
  const opened = fstatSync(fd, { bigint: true });
  assertDirectory(opened, secretDirectory);
  if (!sameIdentity(before, opened)) throw new AppleSigningStartupError('metadata', 'Directory changed');
  checks.push(() => {
    const current = lstatSync(entry, { bigint: true });
    assertDirectory(current, secretDirectory);
    if (!sameIdentity(opened, current)) throw new AppleSigningStartupError('metadata', 'Directory changed');
  });
  return fd;
}

function assertDirectory(info: BigIntStats, secretDirectory: boolean): void {
  const permissions = info.mode & 0o7777n;
  // Render's /etc/secrets is root-owned and sticky. The sticky bit protects
  // its root-owned entries from replacement by an unprivileged user.
  const protectedMode = (permissions & 0o022n) === 0n ||
    (secretDirectory && permissions === 0o3777n);
  if (!info.isDirectory() || info.uid !== 0n || !protectedMode)
    throw new AppleSigningStartupError('metadata', 'Unsafe secret directory');
}

function readOwnedLink(
  entry: string,
  checks: Array<() => void>,
  before: BigIntStats = lstatSync(entry, { bigint: true }),
): string {
  if (!before.isSymbolicLink() || before.uid !== 0n) throw new AppleSigningStartupError('metadata', 'Unsafe secret link');
  const destination = readlinkSync(entry);
  const check = () => {
    const current = lstatSync(entry, { bigint: true });
    if (!sameFile(before, current) || readlinkSync(entry) !== destination)
      throw new AppleSigningStartupError('metadata', 'Secret link changed');
  };
  check();
  checks.push(check);
  return destination;
}

function assertSecret(info: BigIntStats): void {
  if (!info.isFile() || info.uid !== 0n || info.nlink !== 1n ||
      (info.mode & 0o7022n) !== 0n || info.size < 1n || info.size > BigInt(MAX_BYTES))
    throw new AppleSigningStartupError('metadata', 'Unsafe secret file');
}

function sameIdentity(a: BigIntStats, b: BigIntStats): boolean {
  return a.dev === b.dev && a.ino === b.ino && a.uid === b.uid &&
    a.gid === b.gid && a.mode === b.mode;
}

function sameFile(a: BigIntStats, b: BigIntStats): boolean {
  return sameIdentity(a, b) && a.nlink === b.nlink && a.size === b.size &&
    a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
}
