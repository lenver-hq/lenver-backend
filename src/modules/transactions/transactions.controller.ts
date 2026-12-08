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
import { TransactionsService } from './transactions.service';
import { CreateTransactionDto } from './dto/create-transaction.dto';
import { TransactionResponseDto } from './dto/transaction-response.dto';

@Controller('transactions')
@UseGuards(AuthGuard)
export class TransactionsController {
  constructor(private readonly transactionsService: TransactionsService) {}

  @Post('receipt')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  async lookupReceipt(
    @Body() dto: CreateTransactionDto,
    @Headers('idempotency-key') idempotencyKey: string,
    @Req() request: AuthenticatedRequest,
  ) {
    return {
      receipt: await this.transactionsService.lookupLegacyReceipt(
        dto, idempotencyKey, request.principal.userId, request.principal,
      ),
    };
  }

  @Post()
  createTransaction(
    @Body() dto: CreateTransactionDto,
    @Headers('idempotency-key') idempotencyKey: string,
    @Req() request: AuthenticatedRequest,
  ): Promise<TransactionResponseDto> {
    return this.transactionsService.createTransaction(
      dto,
      idempotencyKey,
      request.principal.userId,
      request.principal,
    );
  }

  @Post('reserve')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  async reserveTransaction(
    @Body() dto: CreateTransactionDto,
    @Headers('idempotency-key') idempotencyKey: string,
    @Req() request: AuthenticatedRequest,
  ) {
    return {
      intent: await this.transactionsService.reserveLegacy(
        dto,
        idempotencyKey,
        request.principal,
      ),
    };
  }
}
