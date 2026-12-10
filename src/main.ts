import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { ValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';
import {
  DatabaseService,
  IdentityDatabaseService,
  ProofIssuerDatabaseService,
} from './common/database/database.service';
import { AppModule } from './app.module';
import { RecoveryAdmissionGuard } from './modules/recovery/recovery-admission.guard';
import { RecoveryAdmissionService } from './modules/recovery/recovery-admission';
import {
  assertSyntheticStagingConfiguration,
  syntheticStagingRequested,
} from './common/synthetic-staging';

async function bootstrap() {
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
