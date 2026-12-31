import { timingSafeEqual } from 'node:crypto';
import type {
  RecoveryCustodyPublisher,
  RecoveryPublicationRequest,
} from './recovery-custody';
import type {
  DurableAppend,
  IndependentRecoveryPinWriter,
} from './recovery-custody-publisher';
import type { RecoveryAuthorityClient } from './recovery-remote-connectors';
import { object, readJson } from './recovery-remote-protocol';

const MAX_PUBLICATION_BYTES = 16 * 1024;
const TOKEN = /^[A-Za-z0-9_-]{43,128}$/;

function response(value: object, status = 200): Response {
  return Response.json(value, {
    status,
    headers: { 'cache-control': 'no-store' },
  });
}

function endpoint(
  path: string,
  token: string,
  operation: (input: Record<string, unknown>) => Promise<object>,
) {
  if (!TOKEN.test(token))
    throw new Error('Invalid recovery publication credential');
  const expected = Buffer.from(`Bearer ${token}`, 'utf8');
  return async (request: Request) => {
    if (request.method !== 'POST' || new URL(request.url).pathname !== path)
      return response({ code: 'RECOVERY_ROUTE_UNAVAILABLE' }, 404);
    const supplied = Buffer.from(
      request.headers.get('authorization') ?? '',
      'utf8',
    );
    if (
      supplied.length !== expected.length ||
      !timingSafeEqual(supplied, expected)
    )
      return response({ code: 'RECOVERY_PUBLICATION_UNAUTHORIZED' }, 403);
    if (request.headers.get('content-type') !== 'application/json')
      return response({ code: 'RECOVERY_PUBLICATION_CONTENT_TYPE' }, 415);
    let input: Record<string, unknown>;
    try {
      input = object(await readJson(request, MAX_PUBLICATION_BYTES));
    } catch {
      return response({ code: 'RECOVERY_PUBLICATION_INVALID' }, 400);
    }
    try {
      return response(await operation(input));
    } catch {
      return response({ code: 'RECOVERY_PUBLICATION_INCONCLUSIVE' }, 503);
    }
  };
}

export function jPublicationEndpoint(
  runtimeToken: string,
  producer: RecoveryCustodyPublisher,
) {
  return endpoint('/v1/publications', runtimeToken, async (input) => ({
    // The producer validates the typed input and the external live lease.
    outcome: await producer.requestAppend(input as RecoveryPublicationRequest),
  }));
}

export function kConfirmationEndpoint(
  jConfirmationToken: string,
  coordinator: IndependentRecoveryPinWriter,
) {
  return endpoint(
    '/v1/publications/confirm',
    jConfirmationToken,
    async (input) => {
      if (typeof input.publicationId !== 'string')
        throw new Error('Missing recovery publication hold identifier');
      await coordinator.confirm(
        object(input.append) as DurableAppend,
        object(input.request) as RecoveryPublicationRequest,
        input.publicationId,
      );
      return { confirmed: true };
    },
  );
}

export class RemotePinConfirmation implements IndependentRecoveryPinWriter {
  constructor(private readonly authority: RecoveryAuthorityClient) {}

  async confirm(
    append: DurableAppend,
    request: RecoveryPublicationRequest,
    publicationId?: string,
  ) {
    if (!publicationId)
      throw new Error('Missing recovery publication hold identifier');
    const result = object(
      await this.authority.post('/v1/publications/confirm', {
        append,
        request,
        publicationId,
      }),
    );
    if (result.confirmed !== true)
      throw new Error('K publication confirmation is inconclusive');
  }
}
