import { createPublicKey, timingSafeEqual } from 'node:crypto';
import { relayRecoveryHost, type HostRelayEnvironment } from './host-relay';
import {
  checkpoint,
  object,
  pinPointer,
  readJson,
  samePointer,
  type Checkpoint,
  type PinPointer,
} from '../../src/modules/recovery/recovery-remote-protocol';
import {
  digestDocument,
  keyIdFor,
  verifyDocument,
  type SignedDocument,
} from '../../src/modules/recovery/recovery-signed-document';

// Structural subset of the SQLite-backed Durable Object storage API.
interface Storage {
  transactionSync<T>(callback: () => T): T;
  kv: {
    get<T>(key: string): T | undefined;
    put<T>(key: string, value: T): void;
  };
}

interface Context {
  storage: Storage;
}
interface Namespace {
  idFromName(name: string): unknown;
  get(id: unknown): { fetch(request: Request): Promise<Response> };
}

interface WorkerEnv extends Partial<HostRelayEnvironment> {
  AUTHORITY: 'pin' | 'fence';
  ENVIRONMENT_ID: string;
  AUTHORITY_OBJECT: Namespace;
  RUNTIME_TOKEN: string;
  ADMIN_TOKEN: string;
  PUBLISHER_TOKEN?: string;
  FLOOR_WRITER_TOKEN?: string;
  AUTHORITY_PUBLIC_KEY: string;
}

type FenceGrant = SignedDocument & {
  kind: 'lenver-recovery-fence-v1';
  environmentId: string;
  revision: string;
  epoch: string;
  state: string;
};

type FenceState = {
  closed: boolean;
  lastAdmittedEpoch?: string;
  grant?: FenceGrant;
  leases: Record<string, string>;
  publications: Record<string, { leaseId: string; revision: string }>;
};

const STATE = 'state';
const FLOOR = 'pin-floor';
const MAX_LEASES = 64;
const ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const COUNTER = /^(0|[1-9][0-9]{0,18})$/;
const TOKEN = /^[A-Za-z0-9_-]{43,128}$/;

class AuthorityFailure extends Error {
  constructor(readonly status: number) {
    super('Recovery authority rejected the operation');
  }
}

function requireValue(condition: unknown, status = 409): asserts condition {
  if (!condition) throw new AuthorityFailure(status);
}

function authorized(request: Request, token?: string): boolean {
  if (!token || !TOKEN.test(token)) return false;
  const supplied = request.headers.get('authorization');
  const expected = `Bearer ${token}`;
  return (
    supplied !== null &&
    supplied.length === expected.length &&
    timingSafeEqual(
      Buffer.from(supplied, 'utf8'),
      Buffer.from(expected, 'utf8'),
    )
  );
}

function identifier(input: unknown): string {
  requireValue(typeof input === 'string' && ID.test(input), 400);
  return input;
}

function counter(input: unknown): string {
  requireValue(typeof input === 'string' && COUNTER.test(input), 400);
  return input;
}

function signed(value: unknown, publicKey: string): SignedDocument {
  const document = object(value);
  requireValue(typeof document.signature === 'string', 403);
  const key = createPublicKey(publicKey);
  requireValue(verifyDocument(document as SignedDocument, key), 403);
  return document as SignedDocument;
}

function readFenceGrant(value: unknown, env: WorkerEnv): FenceGrant {
  const grant = signed(value, env.AUTHORITY_PUBLIC_KEY);
  requireValue(
    grant.kind === 'lenver-recovery-fence-v1' &&
      grant.keyId === keyIdFor(env.AUTHORITY_PUBLIC_KEY) &&
      grant.environmentId === env.ENVIRONMENT_ID &&
      typeof grant.state === 'string' &&
      [
        'ACTIVE',
        'OPEN',
        'FENCED',
        'RESTORING',
        'RECONCILING',
        'RECONCILED',
        'READY_FOR_AUTHORIZED_REOPEN',
      ].includes(grant.state),
    403,
  );
  counter(grant.epoch);
  counter(grant.revision);
  return grant as FenceGrant;
}

function serving(grant: FenceGrant): boolean {
  return (
    grant.state === 'ACTIVE' ||
    (grant.state === 'OPEN' && Boolean(object(grant.reopen).readback))
  );
}

function advancePointer(
  current: PinPointer | undefined,
  input: Record<string, unknown>,
) {
  const next = pinPointer(input.next);
  if (current && samePointer(current, next)) return next;
  if (current) {
    requireValue(samePointer(current, pinPointer(input.expected)));
    requireValue(next.sequence === current.sequence + 1);
  } else {
    requireValue(input.expected === null);
  }
  return next;
}

function reply(body: object, status = 200) {
  return Response.json(body, {
    status,
    headers: { 'cache-control': 'no-store' },
  });
}

export class RecoveryAuthority {
  private readonly storage: Storage;

  constructor(
    context: Context,
    private readonly env: WorkerEnv,
  ) {
    this.storage = context.storage;
  }

  async fetch(request: Request): Promise<Response> {
    try {
      const path = new URL(request.url).pathname;
      requireValue(request.method === 'POST', 405);
      const options = this.tokenFor(path);
      requireValue(options !== undefined, 404);
      const configuredTokens = [
        this.env.RUNTIME_TOKEN,
        this.env.ADMIN_TOKEN,
        ...(this.env.AUTHORITY === 'fence'
          ? [this.env.PUBLISHER_TOKEN, this.env.FLOOR_WRITER_TOKEN]
          : []),
      ];
      requireValue(
        configuredTokens.every((token) => token && TOKEN.test(token)) &&
          configuredTokens.length === new Set(configuredTokens).size,
        503,
      );
      requireValue(authorized(request, options), 403);
      requireValue(
        request.headers.get('content-type') === 'application/json',
        415,
      );
      const input = object(await readJson(request));
      requireValue(input.environmentId === this.env.ENVIRONMENT_ID, 403);
      // Verify signatures outside the transaction. The current pointer,
      // lease counts and expected versions are checked again inside it.
      const grant =
        this.env.AUTHORITY === 'fence' && path === '/v1/grants/install'
          ? readFenceGrant(input.grant, this.env)
          : undefined;
      if (this.env.AUTHORITY === 'pin' && path === '/v1/checkpoint/commit') {
        const authorization = signed(
          input.authorization,
          this.env.AUTHORITY_PUBLIC_KEY,
        );
        requireValue(
          authorization.kind === 'lenver-custody-k-commit-v1' &&
            authorization.digest ===
              digestDocument({
                environmentId: input.environmentId,
                expected: input.expected,
                next: input.next,
              }),
          403,
        );
      }
      const result = this.storage.transactionSync(() =>
        this.env.AUTHORITY === 'pin'
          ? this.pinCommand(path, input)
          : this.fenceCommand(path, input, grant),
      );
      return reply(result);
    } catch (error) {
      return reply(
        { code: 'RECOVERY_AUTHORITY_UNAVAILABLE' },
        error instanceof AuthorityFailure ? error.status : 503,
      );
    }
  }

  private tokenFor(path: string) {
    if (this.env.AUTHORITY === 'pin') {
      if (path === '/v1/checkpoint/current') return this.env.RUNTIME_TOKEN;
      if (path === '/v1/checkpoint/commit') return this.env.ADMIN_TOKEN;
      return undefined;
    }
    switch (path) {
      case '/v1/leases/acquire':
      case '/v1/leases/release':
      case '/v1/pin-floor/current':
        return this.env.RUNTIME_TOKEN;
      case '/v1/publication-leases/acquire':
      case '/v1/publication-leases/release':
        return this.env.PUBLISHER_TOKEN;
      case '/v1/pin-floor/advance':
        return this.env.FLOOR_WRITER_TOKEN;
      case '/v1/drain':
      case '/v1/grants/install':
      case '/v1/admit':
        return this.env.ADMIN_TOKEN;
      default:
        return undefined;
    }
  }

  private pinCommand(path: string, input: Record<string, unknown>) {
    const current = this.storage.kv.get<Checkpoint>(STATE);
    if (path === '/v1/checkpoint/current') {
      requireValue(current, 503);
      return current;
    }
    const next = checkpoint(input.next, this.env.ENVIRONMENT_ID);
    advancePointer(current, input);
    if (current && samePointer(current, next)) {
      requireValue(digestDocument(current) === digestDocument(next));
      return current;
    }
    if (current) {
      requireValue(
        current.recordVersions.every(
          (version, index) => version === next.recordVersions[index],
        ),
      );
    }
    this.storage.kv.put(STATE, next);
    return next;
  }

  private fenceCommand(
    path: string,
    input: Record<string, unknown>,
    grant?: FenceGrant,
  ) {
    if (path.startsWith('/v1/pin-floor/')) {
      const current = this.storage.kv.get<PinPointer>(FLOOR);
      if (path === '/v1/pin-floor/current') {
        requireValue(current, 503);
        return current;
      }
      const next = advancePointer(current, input);
      if (current && samePointer(current, next)) return current;
      const state = this.storage.kv.get<FenceState>(STATE);
      if (current) {
        const publicationId = identifier(input.publicationId);
        requireValue(
          state?.publications[publicationId]?.revision ===
            state?.grant?.revision &&
            state?.publications[publicationId] !== undefined,
        );
      } else {
        requireValue(
          state === undefined ||
            (state.closed &&
              Object.keys(state.leases).length === 0 &&
              Object.keys(state.publications).length === 0),
        );
      }
      this.storage.kv.put(FLOOR, next);
      return next;
    }
    const state = this.storage.kv.get<FenceState>(STATE) ?? {
      closed: true,
      leases: {},
      publications: {},
    };
    const active = () => Object.keys(state.leases).length;
    const pending = () => Object.keys(state.publications).length;
    const save = <T extends object>(response: T): T => {
      this.storage.kv.put(STATE, state);
      return response;
    };
    switch (path) {
      case '/v1/leases/acquire': {
        const leaseId = identifier(input.leaseId);
        const current = state.grant;
        requireValue(current && serving(current) && !state.closed, 503);
        requireValue(
          state.leases[leaseId] === undefined && active() < MAX_LEASES,
        );
        state.leases[leaseId] = current.revision;
        return save({ leaseId, grant: current });
      }
      case '/v1/leases/release': {
        const leaseId = identifier(input.leaseId);
        if (state.leases[leaseId] === undefined) return { released: true };
        delete state.leases[leaseId];
        return save({ released: true });
      }
      case '/v1/publication-leases/acquire': {
        const leaseId = identifier(input.leaseId);
        const publicationId = identifier(input.publicationId);
        const revision = counter(input.fenceRevision);
        requireValue(
          state.leases[leaseId] === revision &&
            state.grant?.revision === revision,
        );
        requireValue(
          state.publications[publicationId] === undefined &&
            pending() < MAX_LEASES,
        );
        state.publications[publicationId] = { leaseId, revision };
        return save({ publicationId, grant: state.grant });
      }
      case '/v1/publication-leases/release': {
        const publicationId = identifier(input.publicationId);
        if (state.publications[publicationId] === undefined)
          return { released: true };
        delete state.publications[publicationId];
        return save({ released: true });
      }
      case '/v1/drain':
        state.closed = true;
        return save({ closed: true, active: active(), pending: pending() });
      case '/v1/grants/install': {
        requireValue(
          state.closed && active() === 0 && pending() === 0 && grant,
        );
        const prior = state.grant;
        if (prior && digestDocument(prior) === digestDocument(grant))
          return { grant };
        requireValue(
          prior
            ? input.expectedRevision === prior.revision &&
                BigInt(grant.revision) === BigInt(prior.revision) + 1n &&
                BigInt(grant.epoch) >= BigInt(prior.epoch)
            : input.expectedRevision === null && grant.revision === '1',
        );
        state.grant = grant;
        return save({ grant });
      }
      case '/v1/admit': {
        const current = state.grant;
        requireValue(
          state.closed &&
            active() === 0 &&
            pending() === 0 &&
            current &&
            serving(current) &&
            input.revision === current.revision &&
            this.storage.kv.get<PinPointer>(FLOOR) &&
            (state.lastAdmittedEpoch === undefined ||
              BigInt(current.epoch) > BigInt(state.lastAdmittedEpoch)),
        );
        state.lastAdmittedEpoch = current.epoch;
        state.closed = false;
        return save({ admitted: true, revision: current.revision });
      }
      default:
        throw new AuthorityFailure(404);
    }
  }
}

export default {
  fetch(request: Request, env: WorkerEnv) {
    if (
      !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(env.ENVIRONMENT_ID) ||
      (env.AUTHORITY !== 'pin' && env.AUTHORITY !== 'fence')
    )
      return reply({ code: 'RECOVERY_AUTHORITY_UNAVAILABLE' }, 503);
    if (
      env.AUTHORITY === 'pin' &&
      new URL(request.url).pathname === '/v1/publications/confirm'
    ) {
      if (
        !env.HOST_ORIGIN ||
        !env.HOST_RELAY_TOKEN ||
        !env.HOST_CLIENT_TOKEN ||
        [env.RUNTIME_TOKEN, env.ADMIN_TOKEN].includes(env.HOST_CLIENT_TOKEN)
      )
        return reply({ code: 'RECOVERY_AUTHORITY_UNAVAILABLE' }, 503);
      return relayRecoveryHost(
        request,
        {
          HOST_ORIGIN: env.HOST_ORIGIN,
          HOST_RELAY_TOKEN: env.HOST_RELAY_TOKEN,
          HOST_CLIENT_TOKEN: env.HOST_CLIENT_TOKEN,
        },
        '/v1/publications/confirm',
      );
    }
    const namespace = env.AUTHORITY_OBJECT;
    return namespace
      .get(namespace.idFromName(env.ENVIRONMENT_ID))
      .fetch(request);
  },
};
