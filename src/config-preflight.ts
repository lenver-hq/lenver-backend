import { AppleClientSecretService } from './modules/auth/apple-client-secret.service';
import { AppleRefreshTokenCipherService } from './modules/auth/apple-refresh-token-cipher.service';
import { AuthConfig } from './modules/auth/auth.config';
import {
  assertSyntheticStagingConfiguration,
  syntheticStagingEnabled,
  syntheticStagingRequested,
} from './common/synthetic-staging';

export type ConfigPreflightResult = {
  databaseConfigured: boolean;
  jwtConfigured: boolean;
  appleConfigured: boolean;
  syntheticStagingEnabled: boolean;
};

export function runConfigPreflight(): ConfigPreflightResult {
  let databaseConfigured = hasValidDatabaseUrl(process.env.DATABASE_URL);
  if (syntheticStagingRequested()) {
    try {
      assertSyntheticStagingConfiguration();
    } catch {
      databaseConfigured = false;
    }
  }
  const stagingEnabled = syntheticStagingEnabled();
  let config: AuthConfig;

  try {
    config = new AuthConfig();
  } catch {
    return {
      databaseConfigured,
      jwtConfigured: false,
      appleConfigured: false,
      syntheticStagingEnabled: stagingEnabled,
    };
  }

  let appleConfigured = false;
  if (!stagingEnabled) {
    try {
      void new AppleClientSecretService(config).generate();
      new AppleRefreshTokenCipherService(config).assertConfigured();
      appleConfigured = true;
    } catch {
      // Keep operational output boolean-only so configuration values never leak.
    }
  }

  return {
    databaseConfigured,
    jwtConfigured: true,
    appleConfigured,
    syntheticStagingEnabled: stagingEnabled,
  };
}

function hasValidDatabaseUrl(value: string | undefined): boolean {
  if (!value) return false;

  try {
    const url = new URL(value);
    return (
      (url.protocol === 'postgres:' || url.protocol === 'postgresql:') &&
      Boolean(url.hostname && url.username && url.password) &&
      url.pathname.length > 1
    );
  } catch {
    return false;
  }
}

if (require.main === module) {
  const result = runConfigPreflight();
  console.log(JSON.stringify(result));
  if (
    !result.databaseConfigured ||
    !result.jwtConfigured ||
    (!result.syntheticStagingEnabled && !result.appleConfigured)
  ) {
    process.exitCode = 1;
  }
}
