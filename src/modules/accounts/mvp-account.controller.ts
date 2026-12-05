import {
  Body,
  Controller,
  Get,
  Header,
  Headers,
  HttpCode,
  Param,
  ParseUUIDPipe,
  Post,
  Query,
  Req,
  UseGuards,
} from '@nestjs/common';
import { AuthGuard } from '../auth/auth.guard';
import type { AuthenticatedRequest } from '../auth/auth.guard';
import { MvpAccountService } from './mvp-account.service';
import { MvpCheckService } from './mvp-check.service';
import {
  MvpCheckConfirmation,
  MvpCheckInput,
  MvpCheckQuery,
} from './mvp-check.dto';
import { MvpOpeningDto } from './mvp-opening.dto';
import { MvpHistoryQuery } from './mvp-history.dto';
import {
  MvpRecoveryPreviewInput,
  MvpRecoveryConfirmation,
} from './mvp-recovery.dto';
import { MvpRecoveryService } from './mvp-recovery.service';

import {
  MvpAuditInput,
  MvpAuditConfirmation,
  MvpContextualProofInput,
} from './mvp-audit.dto';
import { MvpAuditService } from './mvp-audit.service';

@Controller('mvp')
@UseGuards(AuthGuard)
export class MvpAccountController {
  constructor(
    private readonly accounts: MvpAccountService,
    private readonly checks: MvpCheckService,
    private readonly recoveries: MvpRecoveryService,
    private readonly audit: MvpAuditService,
  ) {}

  @Post('audit-previews')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  previewAudit(
    @Req() request: AuthenticatedRequest,
    @Body() dto: MvpAuditInput,
  ) {
    return this.audit.preview(request.principal.userId, dto);
  }

  @Post('audit-authorizations')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  issueAuditAuthorization(
    @Req() request: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpContextualProofInput,
  ) {
    return this.audit.issueProof(request.principal, key, dto);
  }

  @Post('audit-receipts')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  recoverAuditReceipt(
    @Req() request: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpAuditConfirmation,
  ) {
    return this.audit.recoverContextual(request.principal, key, dto);
  }

  @Post('audited-changes/receipt')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  lookupAuditReceipt(
    @Req() { principal }: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpAuditConfirmation,
  ) {
    return this.audit.lookupReceipt(principal, key, dto);
  }

  @Post('audited-changes/reserve')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  async reserveAudit(
    @Req() { principal }: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpAuditConfirmation,
  ) {
    return { intent: await this.audit.reserve(principal.userId, key, dto, principal) };
  }

  @Post('audited-changes')
  @Header('Cache-Control', 'no-store')
  confirmAudit(
    @Req() request: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Headers('contextual-proof') proofId: string | undefined,
    @Body() dto: MvpAuditConfirmation,
  ) {
    return this.audit.confirm(
      request.principal.userId,
      key,
      dto,
      request.principal,
      proofId,
    );
  }

  @Get('account/:accountId/base-versions')
  @Header('Cache-Control', 'no-store')
  baseVersions(
    @Req() request: AuthenticatedRequest,
    @Param('accountId', ParseUUIDPipe) accountId: string,
  ) {
    return this.audit.baseVersions(request.principal.userId, accountId);
  }

  @Get('account/:accountId/history/:movementId/versions')
  @Header('Cache-Control', 'no-store')
  movementVersions(
    @Req() request: AuthenticatedRequest,
    @Param('accountId', ParseUUIDPipe) accountId: string,
    @Param('movementId', ParseUUIDPipe) movementId: string,
  ) {
    return this.audit.versions(request.principal.userId, accountId, movementId);
  }

  @Post('recovery-previews')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  previewRecovery(
    @Req() request: AuthenticatedRequest,
    @Body() dto: MvpRecoveryPreviewInput,
  ) {
    return this.recoveries.preview(request.principal.userId, dto);
  }

  @Post('recoveries/receipt')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  async lookupRecoveryReceipt(
    @Req() { principal }: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpRecoveryConfirmation,
  ) {
    return {
      receipt: await this.recoveries.confirm(
        principal.userId,
        key,
        dto,
        principal,
        true,
      ),
    };
  }

  @Post('recoveries/reserve')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  async reserveRecovery(
    @Req() { principal }: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpRecoveryConfirmation,
  ) {
    return { intent: await this.recoveries.reserve(principal.userId, key, dto, principal) };
  }

  @Post('recoveries')
  @Header('Cache-Control', 'no-store')
  confirmRecovery(
    @Req() request: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpRecoveryConfirmation,
  ) {
    return this.recoveries.confirm(
      request.principal.userId,
      key,
      dto,
      request.principal,
    );
  }

  @Post('check-previews')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  previewCheck(
    @Req() request: AuthenticatedRequest,
    @Body() dto: MvpCheckInput,
  ) {
    return this.checks.preview(request.principal.userId, dto);
  }

  @Post('checks/receipt')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  async lookupCheckReceipt(
    @Req() { principal }: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpCheckConfirmation,
  ) {
    return {
      receipt: await this.checks.confirm(
        principal.userId,
        key,
        dto,
        principal,
        true,
      ),
    };
  }

  @Post('checks/reserve')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  async reserveCheck(
    @Req() { principal }: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpCheckConfirmation,
  ) {
    return { intent: await this.checks.reserve(principal.userId, key, dto, principal) };
  }

  @Post('checks')
  @Header('Cache-Control', 'no-store')
  confirmCheck(
    @Req() request: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpCheckConfirmation,
  ) {
    return this.checks.confirm(
      request.principal.userId,
      key,
      dto,
      request.principal,
    );
  }

  @Get('account/:accountId/checks')
  @Header('Cache-Control', 'no-store')
  listChecks(
    @Req() request: AuthenticatedRequest,
    @Param('accountId', ParseUUIDPipe) accountId: string,
    @Query() query: MvpCheckQuery,
  ) {
    return this.checks.list(request.principal.userId, accountId, query);
  }

  @Get('account/:accountId/checks/:checkId')
  @Header('Cache-Control', 'no-store')
  checkById(
    @Req() request: AuthenticatedRequest,
    @Param('accountId', ParseUUIDPipe) accountId: string,
    @Param('checkId', ParseUUIDPipe) checkId: string,
    @Query('revision') revision?: string,
  ) {
    return this.checks.byId(
      request.principal.userId,
      accountId,
      checkId,
      revision,
    );
  }

  @Get('account/:accountId/checks/:checkId/attributions')
  @Header('Cache-Control', 'no-store')
  attributions(
    @Req() request: AuthenticatedRequest,
    @Param('accountId', ParseUUIDPipe) accountId: string,
    @Param('checkId', ParseUUIDPipe) checkId: string,
  ) {
    return this.recoveries.attributions(
      request.principal.userId,
      accountId,
      checkId,
    );
  }

  @Get('account')
  @Header('Cache-Control', 'no-store')
  read(@Req() request: AuthenticatedRequest) {
    return this.accounts.read(request.principal.userId);
  }

  @Get('account/:accountId')
  @Header('Cache-Control', 'no-store')
  readOwn(
    @Req() request: AuthenticatedRequest,
    @Param('accountId', ParseUUIDPipe) accountId: string,
  ) {
    return this.accounts.read(request.principal.userId, accountId);
  }

  @Get('account/:accountId/history')
  @Header('Cache-Control', 'no-store')
  history(
    @Req() request: AuthenticatedRequest,
    @Param('accountId', ParseUUIDPipe) accountId: string,
    @Query() query: MvpHistoryQuery,
  ) {
    return this.accounts.history(request.principal.userId, accountId, query);
  }

  @Post('account-previews')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  preview(@Req() request: AuthenticatedRequest, @Body() dto: MvpOpeningDto) {
    return this.accounts.preview(request.principal.userId, dto);
  }

  @Post('account/receipt')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  async lookupOpeningReceipt(
    @Req() { principal }: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpOpeningDto,
  ) {
    return {
      receipt: await this.accounts.open(
        principal.userId,
        key,
        dto,
        principal,
        true,
      ),
    };
  }

  @Post('account/reserve')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  async reserveOpening(
    @Req() { principal }: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpOpeningDto,
  ) {
    return {
      intent: await this.accounts.reserveOpening(
        principal.userId,
        key,
        dto,
        principal,
      ),
    };
  }

  @Post('account')
  @Header('Cache-Control', 'no-store')
  open(
    @Req() request: AuthenticatedRequest,
    @Headers('idempotency-key') key: string,
    @Body() dto: MvpOpeningDto,
  ) {
    return this.accounts.open(
      request.principal.userId,
      key,
      dto,
      request.principal,
    );
  }
}
