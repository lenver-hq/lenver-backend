import { OfxController } from '../ofx/ofx.controller';
import { OfxService } from '../ofx/ofx.service';
import { Module } from '@nestjs/common';
import { DatabaseModule } from '../../common/database/database.module';
import { TransactionsController } from './transactions.controller';
import { TransactionsService } from './transactions.service';
import { AuthModule } from '../auth/auth.module';
import { MvpTransactionsController } from './mvp-transactions.controller';
import { MvpWriteIntentService } from '../accounts/mvp-write-intent.service';
import { RecoveryModule } from '../recovery/recovery.module';

@Module({
  imports: [DatabaseModule, AuthModule, RecoveryModule],
  controllers: [
    TransactionsController,
    MvpTransactionsController,
    OfxController,
  ],
  providers: [TransactionsService, MvpWriteIntentService, OfxService],
})
export class TransactionsModule {}
