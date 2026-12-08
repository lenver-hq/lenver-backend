import { BadRequestException, ForbiddenException } from '@nestjs/common';

const STAGING_FLAG = 'LENVER_SYNTHETIC_STAGING';
const DATABASE_TARGET = 'LENVER_SYNTHETIC_STAGING_DATABASE_TARGET';
const ALLOWED_EMAILS = 'LENVER_SYNTHETIC_STAGING_EMAILS';
const PRODUCTION_DATABASE_TARGET =
  'LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_TARGET';
const PRODUCTION_DATABASE_ID = 'LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_ID';
const STAGING_DATABASE_ID = 'LENVER_SYNTHETIC_STAGING_DATABASE_ID';
const PRODUCTION_HOST = 'LENVER_SYNTHETIC_STAGING_PRODUCTION_HOST';
const PRODUCTION_SERVICE_ID = 'LENVER_SYNTHETIC_STAGING_PRODUCTION_SERVICE_ID';
const REQUIRED_DATABASE_URLS = [
  'DATABASE_URL',
  'IDENTITY_DATABASE_URL',
  'PROOF_ISSUER_DATABASE_URL',
] as const;

export function syntheticStagingRequested(
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  return env[STAGING_FLAG] !== undefined;
}

export function syntheticStagingEnabled(
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  return env[STAGING_FLAG] === '1';
}

export function isAuthorizedSyntheticEmail(
  email: string | null | undefined,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  if (!email) return false;
  if (syntheticStagingRequested(env)) {
    return (
      syntheticStagingEnabled(env) &&
      configuredSyntheticEmails(env).has(email.trim().toLowerCase())
    );
  }
  return (
    env.LENVER_DEVICE_DEVELOPMENT !== '1' ||
    /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@example\.test$/i.test(email.trim())
  );
}

export function assertSyntheticIdentityEmail(email: string): void {
  if (
    (syntheticStagingRequested() ||
      process.env.LENVER_DEVICE_DEVELOPMENT === '1') &&
    !isAuthorizedSyntheticEmail(email)
  ) {
    throw new BadRequestException(
      'Only authorized synthetic @example.test identities are accepted',
    );
  }
}

export function assertAppleAuthenticationAllowed(): void {
  if (syntheticStagingRequested()) {
    throw new ForbiddenException(
      'Apple authentication is disabled in synthetic staging',
    );
  }
}

export function assertSyntheticStagingConfiguration(
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  if (!syntheticStagingRequested(env)) return false;
  if (!syntheticStagingEnabled(env))
    throw new Error(`${STAGING_FLAG} must be exactly 1`);

  const emails = configuredSyntheticEmails(env);
  if (emails.size === 0) throw new Error(`${ALLOWED_EMAILS} is required`);

  const targetValue = env[DATABASE_TARGET];
  if (!targetValue) throw new Error(`${DATABASE_TARGET} is required`);
  const target = parsePostgresUrl(DATABASE_TARGET, targetValue, false);
  const productionTargetValue = env[PRODUCTION_DATABASE_TARGET];
  if (!productionTargetValue)
    throw new Error(`${PRODUCTION_DATABASE_TARGET} is required`);
  const productionTarget = parsePostgresUrl(
    PRODUCTION_DATABASE_TARGET,
    productionTargetValue,
    false,
  );
  const databaseId = env[STAGING_DATABASE_ID];
  const productionDatabaseId = env[PRODUCTION_DATABASE_ID];
  if (!databaseId || !productionDatabaseId)
    throw new Error('Synthetic and production database IDs are required');
  if (
    databaseId === productionDatabaseId ||
    sameDatabase(target, productionTarget)
  ) {
    throw new Error('Synthetic staging database must be separate from production');
  }
  if (env.NODE_ENV === 'production') {
    const serviceId = env.RENDER_SERVICE_ID;
    const serviceHostname = env.RENDER_EXTERNAL_HOSTNAME?.toLowerCase();
    const productionServiceId = env[PRODUCTION_SERVICE_ID];
    const productionHostname = env[PRODUCTION_HOST]?.toLowerCase();
    if (
      !serviceId ||
      !serviceHostname ||
      !productionServiceId ||
      !productionHostname ||
      serviceId === productionServiceId ||
      serviceHostname === productionHostname
    ) {
      throw new Error('Synthetic staging service must be separate from production');
    }
  }
  const usernames = new Set<string>();
  const passwords = new Set<string>();

  for (const name of REQUIRED_DATABASE_URLS) {
    const value = env[name];
    if (!value) throw new Error(`${name} is required`);
    const connection = parsePostgresUrl(name, value, true);
    assertSameDatabase(name, connection, target);
    if (
      usernames.has(connection.username) ||
      passwords.has(connection.password)
    ) {
      throw new Error(
        'Runtime database authorities must use separate roles and secrets',
      );
    }
    usernames.add(connection.username);
    passwords.add(connection.password);
  }

  if (env.DELETION_WORKER_DATABASE_URL) {
    const connection = parsePostgresUrl(
      'DELETION_WORKER_DATABASE_URL',
      env.DELETION_WORKER_DATABASE_URL,
      true,
    );
    assertSameDatabase('DELETION_WORKER_DATABASE_URL', connection, target);
    if (
      usernames.has(connection.username) ||
      passwords.has(connection.password)
    ) {
      throw new Error(
        'Runtime database authorities must use separate roles and secrets',
      );
    }
  }

  return true;
}

export function assertSyntheticStagingDatabaseConnection(
  name: string,
  value: string | undefined,
  env: NodeJS.ProcessEnv = process.env,
): void {
  if (!syntheticStagingRequested(env)) return;
  if (!syntheticStagingEnabled(env))
    throw new Error(`${STAGING_FLAG} must be exactly 1`);
  if (!value) throw new Error(`${name} is required`);
  const targetValue = env[DATABASE_TARGET];
  if (!targetValue) throw new Error(`${DATABASE_TARGET} is required`);
  assertSameDatabase(
    name,
    parsePostgresUrl(name, value, true),
    parsePostgresUrl(DATABASE_TARGET, targetValue, false),
  );
}

type PostgresAddress = {
  protocol: string;
  host: string;
  port: string;
  database: string;
  sslmode: string;
  username: string;
  password: string;
};

function configuredSyntheticEmails(env: NodeJS.ProcessEnv): Set<string> {
  const configured = env[ALLOWED_EMAILS];
  if (!configured) return new Set();
  const emails = configured
    .split(',')
    .map((email) => email.trim().toLowerCase());
  if (
    emails.some(
      (email) => !/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@example\.test$/.test(email),
    ) ||
    new Set(emails).size !== emails.length
  ) {
    throw new Error(
      `${ALLOWED_EMAILS} must contain unique @example.test addresses`,
    );
  }
  return new Set(emails);
}

function parsePostgresUrl(
  name: string,
  value: string,
  credentialsRequired: boolean,
): PostgresAddress {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} must be a valid PostgreSQL URL`);
  }
  const sslmodes = url.searchParams.getAll('sslmode');
  if (
    !['postgres:', 'postgresql:'].includes(url.protocol) ||
    !url.hostname ||
    !url.port ||
    !/^\d+$/.test(url.port) ||
    !url.pathname ||
    url.pathname === '/' ||
    url.hash ||
    (credentialsRequired && (!url.username || !url.password)) ||
    (!credentialsRequired && (url.username || url.password)) ||
    sslmodes.length !== 1 ||
    !['require', 'verify-full'].includes(sslmodes[0]) ||
    [...url.searchParams.keys()].some((key) => key !== 'sslmode')
  ) {
    throw new Error(
      `${name} has an invalid or incomplete PostgreSQL destination`,
    );
  }

  return {
    protocol: url.protocol,
    host: url.hostname.toLowerCase(),
    port: url.port,
    database: url.pathname,
    sslmode: sslmodes[0],
    username: credentialsRequired ? decodeURIComponent(url.username) : '',
    password: credentialsRequired ? decodeURIComponent(url.password) : '',
  };
}

function assertSameDatabase(
  name: string,
  connection: PostgresAddress,
  target: PostgresAddress,
): void {
  if (
    connection.protocol !== target.protocol ||
    connection.host !== target.host ||
    connection.port !== target.port ||
    connection.database !== target.database ||
    connection.sslmode !== target.sslmode
  ) {
    throw new Error(`${name} does not match the authorized staging database`);
  }
}

function sameDatabase(
  left: PostgresAddress,
  right: PostgresAddress,
): boolean {
  return (
    left.host === right.host &&
    left.port === right.port &&
    left.database === right.database
  );
}
