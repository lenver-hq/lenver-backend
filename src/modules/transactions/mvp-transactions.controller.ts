import {
  Body,
  Controller,
  Header,
  Headers,
  HttpCode,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import { AuthGuard } from '../auth/auth.guard';
import type { AuthenticatedRequest } from '../auth/auth.guard';
import { MvpTransactionDto } from './dto/mvp-transaction.dto';
import { TransactionsService } from './transactions.service';

@Controller('mvp/transactions')
@UseGuards(AuthGuard)
export class MvpTransactionsController {
  constructor(private readonly transactions: TransactionsService) {}

  @Post('receipt')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  async lookupTransactionReceipt(
    @Req() { principal }: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpTransactionDto,
  ) {
    return {
      receipt: await this.transactions.registerMvp(
        dto,
        key,
        principal.userId,
        principal,
        true,
      ),
    };
  }

  @Post('reserve')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  async reserve(
    @Body() dto: MvpTransactionDto,
    @Headers('idempotency-key') key: string,
    @Req() { principal }: AuthenticatedRequest,
  ) {
    return {
      intent: await this.transactions.reserveMvp(
        dto,
        key,
        principal.userId,
        principal,
      ),
    };
  }

  @Post()
  @Header('Cache-Control', 'no-store')
  register(
    @Body() dto: MvpTransactionDto,
    @Headers('idempotency-key') key: string,
    @Req() request: AuthenticatedRequest,
  ) {
    return this.transactions.registerMvp(
      dto,
      key,
      request.principal.userId,
      request.principal,
    );
  }
}
