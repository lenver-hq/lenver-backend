import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { Request, Response } from 'express';
import { AuthService } from './auth.service';
import { DatabaseService } from '../../common/database/database.service';
import { sessionAuthority } from './session-authority';
import { AuthPrincipal } from './auth.types';
import {
  isAuthorizedSyntheticEmail,
  syntheticStagingRequested,
} from '../../common/synthetic-staging';

export type AuthenticatedRequest = Request & { principal: AuthPrincipal };

@Injectable()
export class AuthGuard implements CanActivate {
  constructor(
    private readonly authService: AuthService,
    private readonly db: DatabaseService,
  ) {}

  protected readonly requiresFinancialAuthority: boolean = true;
  protected readonly checksIdentitySuppression: boolean = true;

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const http = context.switchToHttp();
    http.getResponse<Response>().setHeader('Cache-Control', 'no-store');
    const request = http.getRequest<AuthenticatedRequest>();
    const authorization = request.headers.authorization;

    if (!authorization?.startsWith('Bearer ')) {
      throw new UnauthorizedException();
    }

    request.principal = this.authService.verifyAccessToken(
      authorization.slice('Bearer '.length),
    );
    if (syntheticStagingRequested() && request.principal.authMethod === 'apple')
      throw new UnauthorizedException();
    const authority = await sessionAuthority(
      this.db,
      request.principal,
      this.requiresFinancialAuthority,
    );
    if (
      syntheticStagingRequested() &&
      (!isAuthorizedSyntheticEmail(authority.email) || authority.hasApple)
    )
      throw new UnauthorizedException();
    if (this.checksIdentitySuppression)
      await this.authService.assertNotSuppressed(request.principal);
    return true;
  }
}

@Injectable()
export class IdentityGuard extends AuthGuard {
  protected readonly requiresFinancialAuthority = false;
}

@Injectable()
export class DeletionAcceptanceGuard extends AuthGuard {
  protected readonly checksIdentitySuppression = false;

  constructor(authService: AuthService, db: DatabaseService) {
    super(authService, db);
  }
}
