import {
  MiddlewareConsumer,
  Module,
  NestModule,
  RequestMethod,
} from '@nestjs/common';
import { DatabaseModule } from '../../common/database/database.module';
import { AuthModule } from '../auth/auth.module';
import { AuthRateLimitMiddleware } from '../auth/auth-rate-limit.middleware';
import { RecoveryModule } from '../recovery/recovery.module';
import { AppleDeletionRevocationService } from './apple-deletion-revocation.service';
import { DeletionsController } from './deletions.controller';
import { DeletionsService } from './deletions.service';

@Module({
  imports: [DatabaseModule, AuthModule, RecoveryModule],
  controllers: [DeletionsController],
  providers: [
    AuthRateLimitMiddleware,
    DeletionsService,
    AppleDeletionRevocationService,
  ],
})
export class DeletionsModule implements NestModule {
  configure(consumer: MiddlewareConsumer): void {
    consumer
      .apply(AuthRateLimitMiddleware)
      .forRoutes(
        { path: 'v1/deletions/reauthentication', method: RequestMethod.POST },
        { path: 'v1/deletions', method: RequestMethod.POST },
      );
  }
}
