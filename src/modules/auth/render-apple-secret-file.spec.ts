import fs from 'node:fs';
import { generateKeyPairSync, verify } from 'node:crypto';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { AppleClientSecretService } from './apple-client-secret.service';
import { AppleAuthError } from './apple-auth.errors';
import { AuthConfig } from './auth.config';
import * as secretFiles from './render-apple-secret-file';
import {
  isAuthorizedRenderAppleSecret,
  readRenderAppleSecretFile,
  RENDER_APPLE_SECRET,
} from './render-apple-secret-file';

const authorized = {
  RENDER_SERVICE_ID: 'srv-dcqun208v5cc73afhn3g',
  LENVER_PORTFOLIO_MODE: 'postgres-v1',
  NODE_ENV: 'production',
  LENVER_APPLE_ENVIRONMENT: 'staging',
  APPLE_CLIENT_ID: 'com.ferrari.lenver.staging',
};

describe('Render Apple reference scope', () => {
  const originalEnv = process.env;

  afterEach(() => {
    process.env = originalEnv;
    jest.restoreAllMocks();
  });

  it('allows only the exact reference in the authorized service and environment', () => {
    expect(isAuthorizedRenderAppleSecret(RENDER_APPLE_SECRET, authorized)).toBe(true);
    for (const name of Object.keys(authorized)) {
      expect(isAuthorizedRenderAppleSecret(RENDER_APPLE_SECRET, {
        ...authorized, [name]: 'different',
      })).toBe(false);
    }
    expect(isAuthorizedRenderAppleSecret('/etc/secrets/other.p8', authorized)).toBe(false);
    expect(isAuthorizedRenderAppleSecret(RENDER_APPLE_SECRET, {
      ...authorized, APPLE_PRIVATE_KEY_P8: '',
    })).toBe(false);
  });

  it('uses the projection reader only in the authorized runtime', () => {
    process.env = {
      ...authorized,
      JWT_ACCESS_SECRET: 'x'.repeat(32),
      JWT_ISSUER: 'test',
      JWT_AUDIENCE: 'test',
      APPLE_PRIVATE_KEY_P8_FILE: RENDER_APPLE_SECRET,
    };
    const reader = jest.spyOn(secretFiles, 'readRenderAppleSecretFile')
      .mockReturnValue('synthetic');
    expect(new AuthConfig().applePrivateKeyP8).toBe('synthetic');
    expect(reader).toHaveBeenCalledTimes(1);
    process.env.RENDER_SERVICE_ID = 'different';
    // A symlink at the platform reference cannot be resolved by the generic path.
    expect(secretFiles.isAuthorizedRenderAppleSecret(RENDER_APPLE_SECRET, process.env)).toBe(false);
  });

  it('keeps generic file references no-follow and rejects inline conflicts', () => {
    const root = fs.mkdtempSync(path.join(tmpdir(), 'apple-reference-'));
    try {
      const file = path.join(root, 'key');
      const link = path.join(root, 'link');
      fs.writeFileSync(file, 'synthetic', { mode: 0o600 });
      fs.symlinkSync(file, link);
      process.env = {
        JWT_ACCESS_SECRET: 'x'.repeat(32), JWT_ISSUER: 'test', JWT_AUDIENCE: 'test',
        APPLE_PRIVATE_KEY_P8_FILE: file,
      };
      const config = new AuthConfig();
      expect(config.applePrivateKeyP8).toBe('synthetic');
      process.env.APPLE_PRIVATE_KEY_P8_FILE = link;
      expect(() => config.applePrivateKeyP8).toThrow(AppleAuthError);
      process.env.APPLE_PRIVATE_KEY_P8_FILE = file;
      process.env.APPLE_PRIVATE_KEY_P8 = '';
      expect(() => config.applePrivateKeyP8).toThrow(AppleAuthError);
      delete process.env.APPLE_PRIVATE_KEY_P8;
      fs.chmodSync(file, 0o620);
      expect(() => config.applePrivateKeyP8).toThrow(AppleAuthError);
      fs.chmodSync(file, 0o600);
      fs.writeFileSync(file, Buffer.alloc(16_385));
      expect(() => config.applePrivateKeyP8).toThrow(AppleAuthError);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

// Run only in the disposable Linux container described in the handoff.
const projectionSuite = process.platform === 'linux' &&
  process.getuid?.() === 0 && process.env.LENVER_TEST_RENDER_PROJECTION === '1'
  ? describe : describe.skip;

projectionSuite('Render projected Apple secret', () => {
  const originalEnv = process.env;
  const generation = '..2027_01_01_03_13_43.2920365913';
  const name = 'lenver-apple-staging.p8';
  let root: string;
  let directory: string;
  let leaf: string;
  let reference: string;
  let pem: string;
  let publicKey: ReturnType<typeof generateKeyPairSync>['publicKey'];

  beforeEach(() => {
    const keys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    publicKey = keys.publicKey;
    pem = keys.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
    root = fs.mkdtempSync(path.join(tmpdir(), 'render-apple-'));
    directory = path.join(root, 'secrets');
    fs.mkdirSync(directory);
    fs.chmodSync(directory, 0o3777);
    fs.mkdirSync(path.join(directory, generation));
    fs.chmodSync(path.join(directory, generation), 0o2755);
    leaf = path.join(directory, generation, name);
    fs.writeFileSync(leaf, pem, { mode: 0o640 });
    fs.symlinkSync(generation, path.join(directory, '..data'));
    reference = path.join(directory, name);
    fs.symlinkSync('..data/' + name, reference);
  });

  afterEach(() => {
    jest.restoreAllMocks();
    process.env = originalEnv;
    if (root) fs.rmSync(root, { recursive: true, force: true });
  });

  it('reads the projected key and produces a verifiable ES256 signature', () => {
    process.env = {
      ...authorized, JWT_ACCESS_SECRET: 'x'.repeat(32), JWT_ISSUER: 'test',
      JWT_AUDIENCE: 'test', APPLE_PRIVATE_KEY_P8_FILE: RENDER_APPLE_SECRET,
      APPLE_KEY_ID: 'KEYID12345', APPLE_TEAM_ID: 'TEAMID1234',
    };
    const readProjection = secretFiles.readRenderAppleSecretFile;
    jest.spyOn(secretFiles, 'readRenderAppleSecretFile')
      .mockImplementation(() => readProjection(directory));
    const [header, payload, signature] = new AppleClientSecretService(new AuthConfig())
      .generate().split('.');
    expect(verify('sha256', Buffer.from(header + '.' + payload, 'ascii'),
      { key: publicKey, dsaEncoding: 'ieee-p1363' },
      Buffer.from(signature, 'base64url'))).toBe(true);
  });

  it('also accepts a direct generation reference and a regular protected file', () => {
    fs.unlinkSync(reference);
    fs.symlinkSync(generation + '/' + name, reference);
    expect(readRenderAppleSecretFile(directory)).toBe(pem);
    fs.unlinkSync(reference);
    fs.writeFileSync(reference, pem, { mode: 0o640 });
    expect(readRenderAppleSecretFile(directory)).toBe(pem);
  });

  it.each(['/etc/passwd', '../outside', '..data/other.p8',
    '../' + name, '..data/../' + name, 'arbitrary/' + name])(
    'rejects an unauthorized link %s', (destination) => {
      fs.unlinkSync(reference);
      fs.symlinkSync(destination, reference);
      expect(() => readRenderAppleSecretFile(directory)).toThrow();
    },
  );

  it.each(['0', '920365913', '4294967295'])(
    'accepts the canonical uint32 generation suffix %s', (suffix) => {
      const alternateGeneration = generation.replace(/\.\d+$/, '.' + suffix);
      fs.renameSync(path.dirname(leaf), path.join(directory, alternateGeneration));
      fs.unlinkSync(path.join(directory, '..data'));
      fs.symlinkSync(alternateGeneration, path.join(directory, '..data'));
      expect(readRenderAppleSecretFile(directory)).toBe(pem);

      fs.unlinkSync(reference);
      fs.symlinkSync(alternateGeneration + '/' + name, reference);
      expect(readRenderAppleSecretFile(directory)).toBe(pem);
    },
  );

  it.each(['0123456789', '4294967296', '12345678901'])(
    'rejects an out-of-format generation suffix %s', (suffix) => {
      const alternateGeneration = generation.replace(/\.\d+$/, '.' + suffix);
      fs.renameSync(path.dirname(leaf), path.join(directory, alternateGeneration));
      fs.unlinkSync(path.join(directory, '..data'));
      fs.symlinkSync(alternateGeneration, path.join(directory, '..data'));
      expect(() => readRenderAppleSecretFile(directory)).toThrow('Invalid secret generation');
    },
  );

  it('rejects a data link outside the generation format', () => {
    fs.unlinkSync(path.join(directory, '..data'));
    fs.symlinkSync('/etc', path.join(directory, '..data'));
    expect(() => readRenderAppleSecretFile(directory)).toThrow();
  });

  it('rejects a generation directory replaced with a symlink', () => {
    const generationPath = path.dirname(leaf);
    fs.renameSync(generationPath, generationPath + '-old');
    fs.symlinkSync(generationPath + '-old', generationPath);
    expect(() => readRenderAppleSecretFile(directory)).toThrow();
  });

  it.each(['file', 'generation', 'ancestor'])(
    'rejects a writable %s', (entry) => {
      if (entry === 'file') fs.chmodSync(leaf, 0o660);
      if (entry === 'generation') fs.chmodSync(path.dirname(leaf), 0o2775);
      if (entry === 'ancestor') fs.chmodSync(root, 0o777);
      expect(() => readRenderAppleSecretFile(directory)).toThrow();
    },
  );

  it('rejects a writable secret directory without the expected sticky mode', () => {
    fs.chmodSync(directory, 0o777);
    expect(() => readRenderAppleSecretFile(directory)).toThrow();
  });

  it.each(['file', 'generation', 'link'])('rejects an unowned %s', (entry) => {
    const target = entry === 'file' ? leaf :
      entry === 'generation' ? path.dirname(leaf) : reference;
    if (entry === 'link') fs.lchownSync(target, 1000, 1000);
    else fs.chownSync(target, 1000, 1000);
    try {
      expect(() => readRenderAppleSecretFile(directory)).toThrow();
    } finally {
      if (entry === 'link') fs.lchownSync(target, 0, 0);
      else fs.chownSync(target, 0, 0);
    }
  });

  it.each(['empty', 'oversized', 'malformed', 'symlink', 'directory'])(
    'rejects an unsafe %s destination', (kind) => {
      if (kind === 'empty') fs.writeFileSync(leaf, '');
      if (kind === 'oversized') fs.writeFileSync(leaf, Buffer.alloc(16_385));
      if (kind === 'malformed') fs.writeFileSync(leaf, 'invalid PEM');
      if (kind === 'symlink') {
        fs.unlinkSync(leaf);
        fs.symlinkSync(reference, leaf);
      }
      if (kind === 'directory') {
        fs.unlinkSync(leaf);
        fs.mkdirSync(leaf);
      }
      expect(() => readRenderAppleSecretFile(directory)).toThrow();
    },
  );

  it.each(['reference', 'data', 'file'])(
    'detects replacement of the %s while the descriptor is open', (entry) => {
      const originalOpen = fs.openSync;
      jest.spyOn(fs, 'openSync').mockImplementation(((file, flags, mode) => {
        const fd = originalOpen(file, flags, mode);
        if (String(file).startsWith('/proc/self/fd/') && String(file).endsWith('/' + name)) {
          const replaced = entry === 'reference' ? reference :
            entry === 'data' ? path.join(directory, '..data') : leaf;
          fs.renameSync(replaced, replaced + '-old');
          if (entry === 'reference') fs.symlinkSync('..data/' + name, replaced);
          else if (entry === 'data') fs.symlinkSync(generation, replaced);
          else fs.writeFileSync(replaced, pem, { mode: 0o640 });
        }
        return fd;
      }) as typeof fs.openSync);
      expect(() => readRenderAppleSecretFile(directory)).toThrow();
    },
  );

  it.each(['link', 'regular'])(
    'detects a %s reference replaced immediately after its first inspection', (kind) => {
      if (kind === 'regular') {
        fs.unlinkSync(reference);
        fs.writeFileSync(reference, pem, { mode: 0o640 });
      }
      const originalLstat = fs.lstatSync;
      let replaced = false;
      jest.spyOn(fs, 'lstatSync').mockImplementation(((...args: Parameters<typeof fs.lstatSync>) => {
        const info = originalLstat(...args);
        if (!replaced && String(args[0]).startsWith('/proc/self/fd/') &&
            String(args[0]).endsWith('/' + name)) {
          replaced = true;
          fs.renameSync(reference, reference + '-old');
          if (kind === 'link') fs.symlinkSync('..data/' + name, reference);
          else fs.writeFileSync(reference, pem, { mode: 0o640 });
        }
        return info;
      }) as typeof fs.lstatSync);
      expect(() => readRenderAppleSecretFile(directory)).toThrow();
    },
  );

  it('detects a file growing during the bounded read', () => {
    const originalRead = fs.readSync;
    let changed = false;
    jest.spyOn(fs, 'readSync').mockImplementation(((...args: Parameters<typeof fs.readSync>) => {
      const count = originalRead(...args);
      if (!changed) {
        changed = true;
        fs.appendFileSync(leaf, 'x');
      }
      return count;
    }) as typeof fs.readSync);
    expect(() => readRenderAppleSecretFile(directory)).toThrow();
  });
});
