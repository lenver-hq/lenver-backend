import { randomUUID } from 'node:crypto';
import type {
  RecoveryCustodyPublisher,
  RecoveryCustodyReader,
  RecoveryPublicationRequest,
} from './recovery-custody';
import type {
  RecoveryFenceReader,
  SignedRecoveryFence,
} from './recovery-custody-authority';
import type { B2RetainedEvidenceReader } from './recovery-b2-reader';
import {
  checkpoint,
  object,
  pinPointer,
  readJson,
  samePointer,
} from './recovery-remote-protocol';

export class RecoveryAuthorityClient {
  readonly origin: string;

  constructor(
    endpoint: string,
    private readonly token: string,
    private readonly request: typeof fetch = fetch,
    private readonly timeoutMs = 5_000,
  ) {
    const url = new URL(endpoint);
    if (
      url.protocol !== 'https:' ||
      url.href !== url.origin + '/' ||
      !url.hostname.endsWith('.workers.dev') ||
      !/^[A-Za-z0-9_-]{43,128}$/.test(token)
    )
      throw new Error('Invalid scoped recovery authority configuration');
    this.origin = url.origin;
  }

  async post(path: string, body: object): Promise<unknown> {
    const response = await this.request(this.origin + path, {
      method: 'POST',
      redirect: 'error',
      cache: 'no-store',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: {
        authorization: `Bearer ${this.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify(body),
    });
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new Error(
        'External recovery authority did not confirm the operation',
      );
    }
    return readJson(response);
  }
  async release(
    path: '/v1/leases/release' | '/v1/publication-leases/release',
    body: object,
  ): Promise<void> {
    const result = object(await this.post(path, body));
    if (result.released !== true)
      throw new Error('External recovery lease release is inconclusive');
  }
}

export class RemoteRecoveryCustody
  implements RecoveryCustodyReader, RecoveryCustodyPublisher
{
  constructor(
    private readonly environmentId: string,
    private readonly producer: RecoveryAuthorityClient,
    private readonly index: RecoveryAuthorityClient,
    private readonly fence: RecoveryAuthorityClient,
    private readonly logObjects: B2RetainedEvidenceReader,
    private readonly pinObjects: B2RetainedEvidenceReader,
  ) {}

  async readCurrent(environmentId: string) {
    this.assertEnvironment(environmentId);
    const reference = checkpoint(
      await this.index.post('/v1/checkpoint/current', { environmentId }),
      environmentId,
    );
    const [anchor, pin] = await Promise.all([
      this.logObjects.read(reference.anchorVersion),
      this.pinObjects.read(reference.pinVersion),
    ]);
    const document = object(JSON.parse(pin.body));
    const signedPin = pinPointer({
      ...document,
      headDigest: document.digest,
      pinVersion: pin.versionId,
    });
    if (!samePointer(reference, signedPin))
      throw new Error('Signed pin does not match the published pointer');
    const records: Awaited<ReturnType<B2RetainedEvidenceReader['read']>>[] = [];
    for (let index = 0; index < reference.recordVersions.length; index += 4) {
      records.push(
        ...(await Promise.all(
          reference.recordVersions
            .slice(index, index + 4)
            .map((id) => this.logObjects.read(id)),
        )),
      );
    }
    // Check currentness after remote I/O. Equality to a monotonic independent
    // pointer also prevents a K snapshot restore from reviving a prior pin.
    const current = pinPointer(
      await this.fence.post('/v1/pin-floor/current', { environmentId }),
    );
    if (!samePointer(reference, current))
      throw new Error(
        'Recovery checkpoint does not match the independent floor',
      );
    return { records, anchor, pin };
  }

  async requestAppend(request: RecoveryPublicationRequest) {
    this.assertEnvironment(request.environmentId);
    const response = object(
      await this.producer.post('/v1/publications', request),
    );
    if (response.outcome === 'accepted' || response.outcome === 'conflict')
      return response.outcome;
    throw new Error('External recovery publication is inconclusive');
  }

  private assertEnvironment(environmentId: string) {
    if (environmentId !== this.environmentId)
      throw new Error('Recovery connector environment does not match');
  }
}

export class RemoteRecoveryFence implements RecoveryFenceReader {
  constructor(
    private readonly environmentId: string,
    private readonly authority: RecoveryAuthorityClient,
  ) {}

  async withLease<T>(
    environmentId: string,
    work: (fence: SignedRecoveryFence, leaseId: string) => Promise<T>,
  ): Promise<T> {
    if (environmentId !== this.environmentId)
      throw new Error('Recovery lease environment does not match');
    const leaseId = randomUUID();
    const parameters = { environmentId, leaseId };
    const response = object(
      await this.authority.post('/v1/leases/acquire', parameters),
    );
    try {
      const grant = object(response.grant);
      if (
        response.leaseId !== leaseId ||
        grant.kind !== 'lenver-recovery-fence-v1' ||
        grant.environmentId !== environmentId ||
        typeof grant.signature !== 'string'
      )
        throw new Error('Invalid external recovery lease');
      // CustodyRecoveryEpochAuthority verifies the full signed grant before
      // entering any application callback.
      return await work(grant as SignedRecoveryFence, leaseId);
    } finally {
      await this.authority.release('/v1/leases/release', parameters);
    }
  }
}
