import { RecoveryEpochInterceptor } from './modules/recovery/recovery-epoch.interceptor';
import { MiddlewareConsumer, Module, NestModule } from '@nestjs/common';
import { APP_INTERCEPTOR } from '@nestjs/core';
import { TransactionsModule } from './modules/transactions/transactions.module';
import { DatabaseModule } from './common/database/database.module';
import { ErrorLoggingInterceptor } from './common/logging/error-logging.interceptor';
import { RequestLoggingMiddleware } from './common/logging/request-logging.middleware';
import { AppController } from './app.controller';
import { AuthModule } from './modules/auth/auth.module';
import { AccountsModule } from './modules/accounts/accounts.module';
import { DeletionsModule } from './modules/deletions/deletions.module';
import { RecoveryModule } from './modules/recovery/recovery.module';

@Module({
  imports: [
    DatabaseModule,
    AuthModule,
    AccountsModule,
    TransactionsModule,
    DeletionsModule,
    RecoveryModule,
  ],
  controllers: [AppController],
  providers: [
    {
      provide: APP_INTERCEPTOR,
      useClass: ErrorLoggingInterceptor,
    },
    { provide: APP_INTERCEPTOR, useClass: RecoveryEpochInterceptor },
  ],
})
export class AppModule implements NestModule {
  configure(consumer: MiddlewareConsumer): void {
    consumer.apply(RequestLoggingMiddleware).forRoutes('*');
  }
}
