import { createHash } from 'node:crypto';
import type { RetainedEvidenceObject } from './recovery-custody';
import {
  boundedBody,
  MAX_OBJECT_BYTES,
  object,
  readJson,
  versionId,
} from './recovery-remote-protocol';

const authorizeUrl =
  'https://api.backblazeb2.com/b2api/v4/b2_authorize_account';
const readerCapabilities = ['readFiles', 'readFileRetentions'];

export type B2RecoveryConfiguration = Readonly<{
  accountId: string;
  bucketId: string;
  prefix: string;
  applicationKeyId: string;
  applicationKey: string;
}>;

type Session = {
  downloadOrigin: string;
  apiOrigin: string;
  token: string;
  expiresAt: number;
};

class B2RecoveryClient {
  private session?: Promise<Session>;

  constructor(
    protected readonly config: B2RecoveryConfiguration,
    private readonly capabilities: readonly string[],
    protected readonly request: typeof fetch = fetch,
  ) {}

  protected async authorized(): Promise<Session> {
    const session = await this.session;
    if (session && session.expiresAt > Date.now()) return session;
    // Another read may have started authorization while this one was waiting.
    if (this.session) {
      const current = await this.session;
      if (current.expiresAt > Date.now()) return current;
    }
    const pending = this.authorize();
    this.session = pending;
    try {
      return await pending;
    } catch (error) {
      if (this.session === pending) this.session = undefined;
      throw error;
    }
  }

  private async authorize(): Promise<Session> {
    const { applicationKeyId, applicationKey, accountId, bucketId, prefix } =
      this.config;
    const basic = Buffer.from(`${applicationKeyId}:${applicationKey}`).toString(
      'base64',
    );
    const response = await this.get(authorizeUrl, `Basic ${basic}`);
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new Error('B2 recovery authorization was denied');
    }
    const document = object(await readJson(response, MAX_OBJECT_BYTES));
    const storage = object(object(document.apiInfo).storageApi);
    const allowed = object(storage.allowed);
    const buckets = allowed.buckets;
    const capabilities = allowed.capabilities;
    if (
      document.accountId !== accountId ||
      !Array.isArray(buckets) ||
      buckets.length !== 1 ||
      object(buckets[0]).id !== bucketId ||
      allowed.namePrefix !== prefix ||
      !Array.isArray(capabilities) ||
      capabilities.length !== this.capabilities.length ||
      !this.capabilities.every((capability) =>
        capabilities.includes(capability),
      ) ||
      typeof document.authorizationToken !== 'string' ||
      !document.authorizationToken ||
      typeof storage.downloadUrl !== 'string' ||
      typeof storage.apiUrl !== 'string' ||
      !/^https:\/\/api[0-9]+\.backblazeb2\.com$/.test(storage.apiUrl) ||
      !/^https:\/\/f[0-9]+\.backblazeb2\.com$/.test(storage.downloadUrl)
    )
      throw new Error('B2 read credentials exceed the recovery scope');
    return {
      downloadOrigin: storage.downloadUrl,
      apiOrigin: storage.apiUrl,
      token: document.authorizationToken,
      expiresAt: Date.now() + 60 * 60_000,
    };
  }

  protected get(url: string | URL, authorization: string) {
    return this.request(url, {
      headers: { authorization, 'cache-control': 'no-store' },
      redirect: 'error',
      cache: 'no-store',
      signal: AbortSignal.timeout(5_000),
    });
  }
}

export class B2RetainedEvidenceReader extends B2RecoveryClient {
  constructor(config: B2RecoveryConfiguration, request: typeof fetch = fetch) {
    super(config, readerCapabilities, request);
  }

  async read(id: string): Promise<RetainedEvidenceObject> {
    const fileId = versionId(id);
    const session = await this.authorized();
    const url = new URL(
      '/b2api/v4/b2_download_file_by_id',
      session.downloadOrigin,
    );
    url.searchParams.set('fileId', fileId);
    const response = await this.get(url, session.token);
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new Error('Retained recovery version is unavailable');
    }
    const headers = response.headers;
    const retainUntil = Number(
      headers.get('x-bz-file-retention-retain-until-timestamp'),
    );
    const name = decodeURIComponent(headers.get('x-bz-file-name') ?? '');
    if (
      headers.get('x-bz-file-id') !== fileId ||
      !name.startsWith(this.config.prefix) ||
      headers.get('x-bz-file-retention-mode') !== 'compliance' ||
      !Number.isSafeInteger(retainUntil) ||
      retainUntil <= Date.now() ||
      retainUntil > 8.64e15
    ) {
      await response.body?.cancel();
      throw new Error('Retained recovery version or retention does not match');
    }
    const bytes = await boundedBody(response.body, MAX_OBJECT_BYTES);
    if (
      createHash('sha1').update(bytes).digest('hex') !==
      headers.get('x-bz-content-sha1')
    )
      throw new Error('B2 download checksum differs');
    return {
      versionId: fileId,
      retentionMode: 'COMPLIANCE',
      retainUntil: new Date(retainUntil).toISOString(),
      body: new TextDecoder('utf-8', { fatal: true }).decode(bytes),
    };
  }
}

export class B2RetainedEvidenceWriter extends B2RecoveryClient {
  constructor(config: B2RecoveryConfiguration, request: typeof fetch = fetch) {
    super(config, ['writeFiles'], request);
  }

  async append(name: string, body: string): Promise<string> {
    if (!/^[a-zA-Z0-9._-]{1,120}$/.test(name))
      throw new Error('Invalid B2 recovery object name');
    const bytes = Buffer.from(body, 'utf8');
    if (bytes.length === 0 || bytes.length > MAX_OBJECT_BYTES)
      throw new Error('Invalid B2 recovery object size');
    const session = await this.authorized();
    const response = await this.request(
      new URL('/b2api/v4/b2_get_upload_url', session.apiOrigin),
      {
        method: 'POST',
        headers: {
          authorization: session.token,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ bucketId: this.config.bucketId }),
        redirect: 'error',
        signal: AbortSignal.timeout(5_000),
      },
    );
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new Error('B2 upload authorization was denied');
    }
    const upload = object(await readJson(response, MAX_OBJECT_BYTES));
    if (
      upload.bucketId !== this.config.bucketId ||
      typeof upload.uploadUrl !== 'string' ||
      typeof upload.authorizationToken !== 'string' ||
      !upload.authorizationToken
    )
      throw new Error('B2 recovery upload scope is invalid');
    const uploadUrl = new URL(upload.uploadUrl);
    const uploadPath = '/b2api/v4/b2_upload_file';
    const pathMatchesBucket =
      (uploadUrl.pathname === uploadPath &&
        uploadUrl.searchParams.get('bucket') === this.config.bucketId) ||
      uploadUrl.pathname.startsWith(`${uploadPath}/${this.config.bucketId}/`);
    if (
      uploadUrl.protocol !== 'https:' ||
      uploadUrl.username ||
      uploadUrl.password ||
      uploadUrl.port ||
      !/^pod-[0-9]+-[0-9]+-[0-9]+\.backblaze\.com$/.test(uploadUrl.hostname) ||
      !pathMatchesBucket
    )
      throw new Error('B2 recovery upload destination is invalid');
    const fileName = this.config.prefix + name;
    const checksum = createHash('sha1').update(bytes).digest('hex');
    const result = await this.request(uploadUrl, {
      method: 'POST',
      headers: {
        authorization: upload.authorizationToken,
        'content-type': 'application/json',
        'content-length': String(bytes.byteLength),
        'x-bz-file-name': encodeURIComponent(fileName),
        'x-bz-content-sha1': checksum,
      },
      body: new Uint8Array(bytes),
      redirect: 'error',
      signal: AbortSignal.timeout(5_000),
    });
    if (result.status !== 200) {
      await result.body?.cancel();
      throw new Error('B2 recovery upload is inconclusive');
    }
    const observed = object(await readJson(result, MAX_OBJECT_BYTES));
    if (
      observed.bucketId !== this.config.bucketId ||
      observed.fileName !== fileName ||
      observed.contentSha1 !== checksum
    )
      throw new Error('B2 recovery upload readback differs');
    return versionId(observed.fileId);
  }
}
