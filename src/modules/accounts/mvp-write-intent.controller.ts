import {
  Body,
  Controller,
  Get,
  Header,
  Headers,
  HttpCode,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import { AuthGuard } from '../auth/auth.guard';
import type { AuthenticatedRequest } from '../auth/auth.guard';
import {
  MvpWriteIntentAcknowledgeDto,
  MvpWriteIntentCloseDto,
} from './mvp-write-intent.dto';
import { MvpWriteIntentService } from './mvp-write-intent.service';

@Controller('mvp/intents')
@UseGuards(AuthGuard)
export class MvpWriteIntentController {
  constructor(private readonly intents: MvpWriteIntentService) {}

  @Get('pending')
  @Header('Cache-Control', 'no-store')
  async list(@Req() { principal }: AuthenticatedRequest) {
    return { intents: await this.intents.list(principal) };
  }

  @Post('close')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  async close(
    @Req() { principal }: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() _dto: MvpWriteIntentCloseDto,
  ) {
    return this.intents.close(principal, key);
  }

  @Post('acknowledge')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  async acknowledge(
    @Req() { principal }: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() _dto: MvpWriteIntentAcknowledgeDto,
  ) {
    return this.intents.acknowledge(principal, key);
  }
}
