import { createHash } from 'node:crypto';
import { isAbsolute } from 'node:path';
import { digestDocument } from './recovery-signed-document';

const DATABASE_URLS = [
  'DATABASE_URL',
  'IDENTITY_DATABASE_URL',
  'PROOF_ISSUER_DATABASE_URL',
  'DELETION_WORKER_DATABASE_URL',
] as const;

export function portfolioStagingRequested(env: NodeJS.ProcessEnv = process.env) {
  return env.LENVER_PORTFOLIO_MODE !== undefined;
}

// The fingerprint contains no credentials. All four authorities must use the
// same direct endpoint and database with separate logins and passwords.
export function databaseFingerprint(value: string): string {
  const url = new URL(value);
  return createHash('sha256')
    .update(JSON.stringify([url.hostname.toLowerCase(), url.port || '5432', url.pathname]))
    .digest('hex');
}

export function portfolioReleaseDigest(input: {
  serviceId: string;
  commit: string;
  environmentId: string;
  targetFingerprint: string;
}) {
  return digestDocument({ kind: 'lenver-portfolio-staging-release-v1', ...input });
}

export function assertPortfolioConfiguration(env: NodeJS.ProcessEnv = process.env) {
  if (!portfolioStagingRequested(env)) return;
  const service = env.RENDER_SERVICE_ID;
  const commit = env.RENDER_GIT_COMMIT;
  const environment = env.LENVER_PORTFOLIO_ENVIRONMENT_ID;
  const target = env.LENVER_PORTFOLIO_TARGET_FINGERPRINT;
  const productionTarget = env.LENVER_PORTFOLIO_PRODUCTION_TARGET_FINGERPRINT;
  if (
    env.LENVER_PORTFOLIO_MODE !== 'postgres-v1' ||
    env.LENVER_APPLE_ENVIRONMENT !== 'staging' ||
    env.NODE_ENV !== 'production' ||
    !service || !/^srv-[a-z0-9]+$/.test(service) ||
    !commit || !/^[a-f0-9]{40}$/.test(commit) ||
    !environment || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(environment) ||
    !env.LENVER_PORTFOLIO_PRODUCTION_SERVICE_ID ||
    !env.LENVER_PORTFOLIO_LEGACY_SERVICE_ID ||
    service === env.LENVER_PORTFOLIO_PRODUCTION_SERVICE_ID ||
    service === env.LENVER_PORTFOLIO_LEGACY_SERVICE_ID ||
    !target || !/^[a-f0-9]{64}$/.test(target) ||
    !productionTarget || !/^[a-f0-9]{64}$/.test(productionTarget) ||
    target === productionTarget ||
    env.LENVER_SYNTHETIC_STAGING !== undefined ||
    env.LENVER_DEVICE_DEVELOPMENT !== undefined ||
    env.LENVER_RECOVERY_CONNECTORS_PATH !== undefined ||
    env.LENVER_RECOVERY_LAUNCHER_CONFIG_PATH !== undefined ||
    !env.APPLE_PRIVATE_KEY_P8_FILE || !isAbsolute(env.APPLE_PRIVATE_KEY_P8_FILE) ||
    env.APPLE_PRIVATE_KEY_P8 !== undefined ||
    env.LENVER_APPLE_DELETION_REVOCATION !== '1'
  ) throw new Error('Invalid portfolio staging configuration');

  const usernames = new Set<string>();
  const passwords = new Set<string>();
  for (const name of DATABASE_URLS) {
    let url: URL;
    try {
      url = new URL(env[name] ?? '');
    } catch {
      throw new Error('Invalid portfolio database configuration');
    }
    const parameters = [...url.searchParams.keys()];
    const username = decodeURIComponent(url.username);
    const password = decodeURIComponent(url.password);
    if (
      !['postgres:', 'postgresql:'].includes(url.protocol) ||
      !url.hostname || url.pathname.length < 2 || !username || !password ||
      /-pooler\./i.test(url.hostname) ||
      url.hash || url.searchParams.get('sslmode') !== 'verify-full' ||
      parameters.some((key) => !['sslmode', 'channel_binding'].includes(key)) ||
      new Set(parameters).size !== parameters.length ||
      databaseFingerprint(url.toString()) !== target ||
      usernames.has(username) || passwords.has(password)
    ) throw new Error('Portfolio database authorities must be separate and TLS verified');
    usernames.add(username);
    passwords.add(password);
  }
  const keys = [
    env.LENVER_PORTFOLIO_JOURNAL_KEY,
    env.LENVER_PORTFOLIO_REFERENCE_KEY,
    env.LENVER_PORTFOLIO_FINANCIAL_KEY,
    env.LENVER_PORTFOLIO_DELETION_KEY,
  ];
  if (keys.some((key) => !key || !/^[A-Za-z0-9_-]{43}$/.test(key) ||
      Buffer.from(key, 'base64url').length !== 32 ||
      Buffer.from(key, 'base64url').toString('base64url') !== key) ||
      new Set(keys).size !== keys.length)
    throw new Error('Distinct protected portfolio keys are required');
}
