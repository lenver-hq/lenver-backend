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
import { AuthGuard, type AuthenticatedRequest } from '../auth/auth.guard';
import { OfxAccountDto, OfxConfirmationDto, OfxPreviewDto } from './ofx.dto';
import { OfxService } from './ofx.service';

@Controller('mvp/ofx-imports')
@UseGuards(AuthGuard)
export class OfxController {
  constructor(private readonly ofx: OfxService) {}

  @Post('preview')
  @Header('Cache-Control', 'no-store')
  @HttpCode(200)
  preview(
    @Req() { principal }: AuthenticatedRequest,
    @Body() dto: OfxPreviewDto,
  ) {
    return this.ofx.preview(principal, dto);
  }

  @Post('reserve')
  @Header('Cache-Control', 'no-store')
  @HttpCode(200)
  reserve(
    @Req() { principal }: AuthenticatedRequest,
    @Body() dto: OfxConfirmationDto,
    @Headers('idempotency-key') key: string,
  ) {
    return this.ofx.reserve(principal, dto, key).then((intent) => ({ intent }));
  }

  @Get('intents')
  @Header('Cache-Control', 'no-store')
  async intents(@Req() { principal }: AuthenticatedRequest) {
    return { intents: await this.ofx.pendingIntents(principal) };
  }

  @Post('confirm')
  @Header('Cache-Control', 'no-store')
  @HttpCode(200)
  confirm(
    @Req() { principal }: AuthenticatedRequest,
    @Body() dto: OfxConfirmationDto,
    @Headers('idempotency-key') key: string,
  ) {
    return this.ofx.confirm(principal, dto, key);
  }

  @Post('receipt')
  @Header('Cache-Control', 'no-store')
  @HttpCode(200)
  receipt(
    @Req() { principal }: AuthenticatedRequest,
    @Body() dto: OfxAccountDto,
    @Headers('idempotency-key') key: string,
  ) {
    return this.ofx.receipt(principal, dto, key);
  }
}
