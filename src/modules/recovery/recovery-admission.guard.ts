import {
  CanActivate,
  ExecutionContext,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';
import type { Request } from 'express';
import { RecoveryAdmissionService } from './recovery-admission';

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
    const route = (request as unknown as { route?: { path?: unknown } }).route;
    const routePath =
      typeof route?.path === 'string' ? route.path : request.path;
    const path = `/${[request.baseUrl, routePath]
      .filter(Boolean)
      .join('/')}`.replace(/\/{2,}/g, '/');
    const canonicalPath = path.replace(/^\/v1(?=\/auth\/)/, '');
    const routeKey = `${request.method.toUpperCase()} ${canonicalPath}`;
    if (await this.admission.isRouteAdmitted(routeKey)) return true;
    throw new ServiceUnavailableException({ status: 'recovery_fenced' });
  }
}
