import { MiddlewareConsumer, Module, NestModule } from '@nestjs/common';
import { DatabaseModule } from '../../common/database/database.module';
import { RecoveryModule } from '../recovery/recovery.module';
import { AppleApiClient } from './apple-api.client';
import { AppleClientSecretService } from './apple-client-secret.service';
import { AppleIdentityTokenVerifier } from './apple-identity-token.verifier';
import { AppleJwksService } from './apple-jwks.service';
import { AppleRefreshTokenCipherService } from './apple-refresh-token-cipher.service';
import { AppleTokenService } from './apple-token.service';
import { AuthConfig } from './auth.config';
import { AuthController } from './auth.controller';
import {
  AuthGuard,
  DeletionAcceptanceGuard,
  IdentityGuard,
} from './auth.guard';
import { AuthRateLimitMiddleware } from './auth-rate-limit.middleware';
import { IdentityEmailDelivery } from './identity-email-delivery';
import { IdentityService } from './identity.service';
import { AuthService } from './auth.service';

@Module({
  imports: [DatabaseModule, RecoveryModule],
  controllers: [AuthController],
  providers: [
    AuthConfig,
    AuthService,
    AuthGuard,
    DeletionAcceptanceGuard,
    IdentityGuard,
    IdentityEmailDelivery,
    IdentityService,
    AuthRateLimitMiddleware,
    AppleApiClient,
    AppleJwksService,
    AppleIdentityTokenVerifier,
    AppleClientSecretService,
    AppleTokenService,
    AppleRefreshTokenCipherService,
  ],
  exports: [
    AuthConfig,
    AuthGuard,
    DeletionAcceptanceGuard,
    AuthService,
    AppleTokenService,
    AppleRefreshTokenCipherService,
  ],
})
export class AuthModule implements NestModule {
  configure(consumer: MiddlewareConsumer): void {
    consumer.apply(AuthRateLimitMiddleware).forRoutes(AuthController);
  }
}
