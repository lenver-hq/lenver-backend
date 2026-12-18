import {
  CallHandler,
  ExecutionContext,
  Injectable,
  NestInterceptor,
  UnauthorizedException,
} from '@nestjs/common';
import type { Request } from 'express';
import { defer, lastValueFrom } from 'rxjs';
import { recoveryEpochContext } from '../../common/database/recovery-epoch-context';
import type { AuthPrincipal } from '../auth/auth.types';
import { RecoveryEpochService } from './recovery-epoch';
import {
  RecoveryAdmissionService,
  recoveryAdmissionRouteKey,
} from './recovery-admission';

export function isProtectedDeletionStatus(method: string, path: string) {
  return (
    method === 'GET' &&
    /^\/v1\/deletions\/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\/?$/i.test(
      path,
    )
  );
}

@Injectable()
export class RecoveryEpochInterceptor implements NestInterceptor {
  constructor(
    private readonly epochs: RecoveryEpochService,
    private readonly admission: RecoveryAdmissionService,
  ) {}

  intercept(context: ExecutionContext, next: CallHandler) {
    const request = context
      .switchToHttp()
      .getRequest<Request & { principal?: AuthPrincipal }>();
    const { method, path, principal } = request;
    if (
      (method === 'GET' && (path === '/health' || path === '/ready')) ||
      isProtectedDeletionStatus(method, path)
    )
      return next.handle();
    const route = recoveryAdmissionRouteKey(request);
    return defer(() => {
      const run = () =>
        this.epochs.withCurrent(() => {
          if (
            principal &&
            principal.authorityEpoch !== recoveryEpochContext.getStore()?.epoch
          )
            throw new UnauthorizedException();
          return lastValueFrom(next.handle());
        });
      return this.admission.isSyntheticLaneRequested()
        ? this.admission.withSyntheticEpoch(route, run)
        : run();
    });
  }
}
