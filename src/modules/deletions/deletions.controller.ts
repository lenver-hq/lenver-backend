import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Header,
  Headers,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import { AuthGuard, DeletionAcceptanceGuard } from '../auth/auth.guard';
import type { AuthenticatedRequest } from '../auth/auth.guard';
import { CreateDeletionDto, DeletionReauthenticationDto } from './deletion.dto';
import { DeletionsService } from './deletions.service';

@Controller('v1/deletions')
export class DeletionsController {
  constructor(private readonly deletions: DeletionsService) {}

  @Post('reauthentication')
  @Header('Cache-Control', 'no-store')
  @UseGuards(AuthGuard)
  reauthenticate(
    @Body() dto: DeletionReauthenticationDto,
    @Req() request: AuthenticatedRequest,
  ) {
    return this.deletions.reauthenticate(request.principal, dto);
  }

  @Post()
  @Header('Cache-Control', 'no-store')
  @UseGuards(DeletionAcceptanceGuard)
  @HttpCode(HttpStatus.ACCEPTED)
  accept(
    @Body() dto: CreateDeletionDto,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Headers('x-lenver-deletion-proof') lookupProof: string | undefined,
    @Req() request: AuthenticatedRequest,
  ) {
    if (!dto.confirmed) throw new BadRequestException('Explicit confirmation required');
    if (!idempotencyKey || idempotencyKey.toLowerCase() !== dto.requestId.toLowerCase()) {
      throw new BadRequestException('Idempotency key must match the original request id');
    }
    if (!lookupProof) throw new BadRequestException('Protected deletion lookup required');
    return this.deletions.accept(request.principal, dto.requestId, dto.proofId, lookupProof);
  }

  @Get(':requestId')
  @Header('Cache-Control', 'no-store')
  status(
    @Param('requestId', new ParseUUIDPipe()) requestId: string,
    @Headers('x-lenver-deletion-proof') lookupProof: string | undefined,
  ) {
    if (!lookupProof) throw new BadRequestException('Protected deletion lookup required');
    return this.deletions.status(requestId, lookupProof);
  }
}
