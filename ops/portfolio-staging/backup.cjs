// Encrypted, operator-initiated logical exports. No credentials are printed.
const fs = require('node:fs');
const fsp = fs.promises;
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { pipeline } = require('node:stream/promises');
const { Writable } = require('node:stream');
const { databaseFingerprint } = require('../../dist/modules/recovery/portfolio-staging-config.js');

const magic = Buffer.from('LVPG0001');
const headerSize = magic.length + 12;
const tagSize = 16;

function requireValue(name, pattern) {
  const value = process.env[name];
  if (!value || (pattern && !pattern.test(value))) throw new Error('configuration');
  return value;
}

function encryptionKey() {
  const value = requireValue('LENVER_PORTFOLIO_BACKUP_KEY', /^[A-Za-z0-9_-]{43}$/);
  const key = Buffer.from(value, 'base64url');
  if (key.length !== 32 || key.toString('base64url') !== value) throw new Error('key');
  return key;
}

async function temporary(destination, operation) {
  const temporaryPath = path.join(path.dirname(destination),
    '.' + path.basename(destination) + '.' + crypto.randomBytes(12).toString('hex') + '.tmp');
  const handle = await fsp.open(temporaryPath, 'wx', 0o600);
  await handle.close();
  try {
    await operation(temporaryPath);
    // A hard link publishes the completed file without replacing an existing file.
    await fsp.link(temporaryPath, destination);
  } finally {
    await fsp.unlink(temporaryPath).catch(() => undefined);
  }
}

function dumpEnvironment() {
  const url = new URL(requireValue('LENVER_PORTFOLIO_BACKUP_URL'));
  const target = requireValue('LENVER_PORTFOLIO_TARGET_FINGERPRINT', /^[a-f0-9]{64}$/);
  const production = requireValue('LENVER_PORTFOLIO_PRODUCTION_TARGET_FINGERPRINT', /^[a-f0-9]{64}$/);
  const database = requireValue('LENVER_PORTFOLIO_DATABASE_NAME', /^[A-Za-z0-9_]+$/);
  const params = [...url.searchParams.keys()];
  if (!['postgres:', 'postgresql:'].includes(url.protocol) ||
      url.searchParams.get('sslmode') !== 'verify-full' || url.hash ||
      params.some(k => !['sslmode', 'channel_binding'].includes(k)) ||
      new Set(params).size !== params.length || !url.username || !url.password ||
      decodeURIComponent(url.pathname.slice(1)) !== database ||
      databaseFingerprint(url.toString()) !== target || target === production)
    throw new Error('destination');
  const env = {
    PATH: process.env.PATH, HOME: process.env.HOME,
    PGHOST: url.hostname, PGPORT: url.port || '5432', PGDATABASE: database,
    PGUSER: decodeURIComponent(url.username), PGPASSWORD: decodeURIComponent(url.password),
    PGSSLMODE: 'verify-full', PGSSLROOTCERT: process.env.PGSSLROOTCERT || 'system',
    PGCHANNELBINDING: 'require', PGCONNECT_TIMEOUT: '15',
  };
  return env;
}

async function backup(destination, key) {
  const env = dumpEnvironment();
  await temporary(destination, async file => {
    const nonce = crypto.randomBytes(12);
    const header = Buffer.concat([magic, nonce]);
    await fsp.writeFile(file, header);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
    cipher.setAAD(header);
    const child = spawn('pg_dump', ['--format=custom', '--no-password'], {
      env, stdio: ['ignore', 'pipe', 'ignore'],
    });
    const exited = new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('close', code => code === 0 ? resolve() : reject(new Error('dump')));
    });
    try {
      await Promise.all([
        pipeline(child.stdout, cipher, fs.createWriteStream(file, { flags: 'a' })),
        exited,
      ]);
      await fsp.appendFile(file, cipher.getAuthTag());
    } catch (error) {
      child.kill();
      throw error;
    }
  });
}

async function decrypt(source, key, destination) {
  const handle = await fsp.open(source, 'r');
  let size, header, tag;
  try {
    size = (await handle.stat()).size;
    if (size <= headerSize + tagSize) throw new Error('format');
    header = Buffer.alloc(headerSize);
    tag = Buffer.alloc(tagSize);
    await handle.read(header, 0, headerSize, 0);
    await handle.read(tag, 0, tagSize, size - tagSize);
  } finally {
    await handle.close();
  }
  if (!header.subarray(0, magic.length).equals(magic)) throw new Error('format');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, header.subarray(magic.length));
  decipher.setAAD(header);
  decipher.setAuthTag(tag);
  const input = fs.createReadStream(source, { start: headerSize, end: size - tagSize - 1 });
  if (destination) {
    await temporary(destination, file =>
      pipeline(input, decipher, fs.createWriteStream(file, { flags: 'w' })));
  } else {
    const discard = new Writable({ write(_chunk, _encoding, callback) { callback(); } });
    await pipeline(input, decipher, discard);
  }
}

async function main() {
  const [action, source, destination] = process.argv.slice(2);
  const key = encryptionKey();
  if (action === 'backup' && source && !destination) await backup(source, key);
  else if (action === 'verify' && source && !destination) await decrypt(source, key);
  else if (action === 'unseal' && source && destination) await decrypt(source, key, destination);
  else throw new Error('action');
  console.log('Portfolio backup operation completed.');
}
main().catch(() => {
  console.error('Portfolio backup operation failed. No output was published.');
  process.exitCode = 1;
});
