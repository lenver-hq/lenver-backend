import {
  AppleDeletionRevocationService,
  appleDeletionRevocationRequested,
} from './modules/deletions/apple-deletion-revocation.service';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import type { NextFunction, Request, Response } from 'express';
import { Logger, ValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';
import {
  DatabaseService,
  IdentityDatabaseService,
  ProofIssuerDatabaseService,
} from './common/database/database.service';
import { AppModule } from './app.module';
import { AppleSigningStartupError } from './modules/auth/apple-auth.errors';
import { AppleClientSecretService } from './modules/auth/apple-client-secret.service';
import {
  assertPortfolioConfiguration, portfolioStagingRequested,
} from './modules/recovery/portfolio-staging-config';
import { RecoveryAdmissionGuard } from './modules/recovery/recovery-admission.guard';
import { RecoveryAdmissionService } from './modules/recovery/recovery-admission';
import {
  assertSyntheticStagingConfiguration,
  syntheticStagingRequested,
} from './common/synthetic-staging';

async function bootstrap() {
  assertPortfolioConfiguration();
  assertSyntheticStagingConfiguration();
  const localEmail = process.env.LENVER_LOCAL_EMAIL_MAILBOX !== undefined;
  if (localEmail && process.env.NODE_ENV === 'production') {
    throw new Error('A local email mailbox requires a non-production runtime');
  }
  const deviceDevelopment = process.env.LENVER_DEVICE_DEVELOPMENT === '1';
  const deviceDevelopmentBindAddress =
    process.env.LENVER_DEVICE_DEVELOPMENT_BIND_ADDRESS;
  if (
    deviceDevelopment &&
    (process.env.NODE_ENV !== 'development' ||
      !process.env.LENVER_LOCAL_EMAIL_MAILBOX ||
      !isPrivateIPv4(deviceDevelopmentBindAddress))
  ) {
    throw new Error(
      'DeviceDevelopment requires local email and a private IPv4 bind address',
    );
  }

  if (
    process.env.LENVER_APPLE_ENVIRONMENT === 'staging' &&
    process.env.LENVER_RECOVERY_ENVIRONMENT_ID !== undefined &&
    !deviceDevelopment &&
    !syntheticStagingRequested() &&
    !appleDeletionRevocationRequested()
  ) {
    throw new Error(
      'Regular Apple Staging requires account deletion revocation',
    );
  }

  const tlsCertificate = process.env.LENVER_DEVICE_DEVELOPMENT_TLS_CERT_FILE;
  const tlsPrivateKey = process.env.LENVER_DEVICE_DEVELOPMENT_TLS_KEY_FILE;
  if (deviceDevelopment && (!tlsCertificate || !tlsPrivateKey)) {
    throw new Error(
      'DeviceDevelopment requires local TLS certificate and key files',
    );
  }
  const httpsOptions = deviceDevelopment
    ? ({
        cert: readFileSync(tlsCertificate!),
        key: readFileSync(tlsPrivateKey!),
        minVersion: 'TLSv1.2',
      } satisfies import('node:tls').TlsOptions)
    : undefined;
  const app = await NestFactory.create<NestExpressApplication>(
    AppModule,
    httpsOptions ? { httpsOptions } : {},
  );
  if (portfolioStagingRequested()) {
    const logger = new Logger('StagingAppleStartup');
    try {
      app.get(AppleClientSecretService).assertStartupSignature();
    } catch (error) {
      const stage = error instanceof AppleSigningStartupError ? error.stage : 'es256';
      logger.error(JSON.stringify({ ok: false, stage }));
      await app.close();
      throw new Error('The protected Staging Apple key is invalid');
    }
    logger.log(JSON.stringify({ ok: true, stage: 'es256' }));
  }
  app.useGlobalGuards(app.get(RecoveryAdmissionGuard));

  if (
    syntheticStagingRequested() &&
    !(await app.get(RecoveryAdmissionService).isOpen())
  ) {
    await app.close();
    throw new Error(
      'Synthetic staging admission evidence is unavailable or invalid',
    );
  }

  const authorities = await Promise.all([
    app.get(DatabaseService).authority('lenver_finance'),
    app.get(IdentityDatabaseService).authority('lenver_identity'),
    app.get(ProofIssuerDatabaseService).authority('lenver_proof_issuer'),
  ]).catch(() => []);
  if (!authorities[0] || new Set(authorities).size !== 1) {
    await app.close();
    throw new Error(
      'Separate runtime database authorities on the same Lenver schema are required',
    );
  }

  if (appleDeletionRevocationRequested()) {
    try {
      const targets = [
        process.env.DATABASE_URL,
        process.env.IDENTITY_DATABASE_URL,
        process.env.PROOF_ISSUER_DATABASE_URL,
        process.env.DELETION_WORKER_DATABASE_URL,
      ].map((value) => new URL(value ?? ''));
      if (
        targets.some(
          (url) => url.searchParams.get('sslmode') !== 'verify-full',
        ) ||
        new Set(targets.map((url) => JSON.stringify([url.host, url.pathname])))
          .size !== 1 ||
        new Set(targets.map((url) => decodeURIComponent(url.username))).size !==
          targets.length
      ) {
        throw new Error(
          'Staging requires four distinct logins, one destination and verified TLS',
        );
      }
      if (
        !(await app
          .get(RecoveryAdmissionService)
          .isWriterCovered('deletions.worker'))
      )
        throw new Error('Regular Staging deletion worker is not admitted');
      await app
        .get(AppleDeletionRevocationService)
        .assertConfigured(authorities[0]);
    } catch {
      await app.close();
      throw new Error(
        'Real Apple deletion requires Staging configuration and a restricted worker on the same schema',
      );
    }
  }

  app.set('trust proxy', localEmail ? false : 1);

  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
      validationError: {
        target: false,
        value: false,
      },
    }),
  );

  // Public association metadata is served only by the admitted Portfolio runtime.
  if (
    portfolioStagingRequested() &&
    process.env.RENDER_SERVICE_ID === 'srv-dcqun208v5cc73afhn3g'
  ) {
    app.use((request: Request, response: Response, next: NextFunction) => {
      if (
        request.method !== 'GET' ||
        request.path !== '/.well-known/apple-app-site-association'
      ) {
        return next();
      }
      response.type('application/json').send({
        webcredentials: { apps: ['4QUZ84UWG2.com.ferrari.lenver.staging'] },
      });
    });
  }

  app.enableShutdownHooks();

  const port = Number(process.env.PORT) || 3000;
  await app.listen(
    port,
    deviceDevelopment
      ? deviceDevelopmentBindAddress!
      : localEmail
        ? '127.0.0.1'
        : '0.0.0.0',
  );
}

void bootstrap();

function isPrivateIPv4(value: string | undefined): boolean {
  if (!value || isIP(value) !== 4) return false;
  const [first, second] = value.split('.').map(Number);
  return (
    first === 10 ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168)
  );
}
