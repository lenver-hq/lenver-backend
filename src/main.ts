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
  const app = await NestFactory.create<NestExpressApplication>(AppModule);
  app.useGlobalGuards(app.get(RecoveryAdmissionGuard));

  if (
    syntheticStagingRequested() &&
    !(await app.get(RecoveryAdmissionService).isOpen())
  ) {
    await app.close();
    throw new Error('Synthetic staging admission evidence is unavailable or invalid');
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

  const localEmail = process.env.LENVER_LOCAL_EMAIL_MAILBOX !== undefined;
  if (localEmail && process.env.NODE_ENV === 'production') {
    throw new Error('A local email mailbox requires a non-production runtime');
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
  await app.listen(port, localEmail ? '127.0.0.1' : '0.0.0.0');
}

void bootstrap();
