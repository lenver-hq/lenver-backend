import { isProtectedDeletionStatus } from './recovery-epoch.interceptor';
import {
  CanActivate,
  ExecutionContext,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';
import type { Request } from 'express';
import {
  RecoveryAdmissionService,
  recoveryAdmissionRouteKey,
} from './recovery-admission';

@Injectable()
export class RecoveryAdmissionGuard implements CanActivate {
  constructor(private readonly admission: RecoveryAdmissionService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<Request>();
    if (
      request.method === 'GET' &&
      (request.path === '/health' || request.path === '/ready')
    ) {
      return true;
    }
    if (isProtectedDeletionStatus(request.method, request.path)) return true;
    const routeKey = recoveryAdmissionRouteKey(request);
    if (await this.admission.isRouteAdmitted(routeKey)) return true;
    throw new ServiceUnavailableException({ status: 'recovery_fenced' });
  }
}
