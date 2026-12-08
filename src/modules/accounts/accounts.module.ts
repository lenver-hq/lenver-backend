import {
  MiddlewareConsumer,
  Module,
  NestModule,
  RequestMethod,
} from '@nestjs/common';
import { DatabaseModule } from '../../common/database/database.module';
import { AuthRateLimitMiddleware } from '../auth/auth-rate-limit.middleware';
import { AuthModule } from '../auth/auth.module';
import { RecoveryModule } from '../recovery/recovery.module';
import { AccountsController } from './accounts.controller';
import { AccountsService } from './accounts.service';
import { MvpAccountController } from './mvp-account.controller';
import { MvpAccountService } from './mvp-account.service';
import { MvpCheckService } from './mvp-check.service';
import { MvpRecoveryService } from './mvp-recovery.service';

import { MvpAuditService } from './mvp-audit.service';
import { MvpWriteIntentService } from './mvp-write-intent.service';
import { MvpWriteIntentController } from './mvp-write-intent.controller';

@Module({
  imports: [DatabaseModule, AuthModule, RecoveryModule],
  controllers: [
    AccountsController,
    MvpAccountController,
    MvpWriteIntentController,
  ],
  providers: [
    AccountsService,
    MvpAccountService,
    MvpCheckService,
    MvpRecoveryService,
    MvpAuditService,
    MvpWriteIntentService,
  ],
})
export class AccountsModule implements NestModule {
  configure(consumer: MiddlewareConsumer) {
    consumer.apply(AuthRateLimitMiddleware).forRoutes({
      path: 'mvp/audit-authorizations',
      method: RequestMethod.POST,
    });
  }
}
