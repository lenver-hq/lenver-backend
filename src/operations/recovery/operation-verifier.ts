import { createPublicKey, type KeyObject } from 'node:crypto';
import type { SignedRecoveryFence } from '../../modules/recovery/recovery-custody-authority';
import type { RecoveryPublicationRequest } from '../../modules/recovery/recovery-custody';
import {
  digestDocument,
  keyIdFor,
  verifyDocument,
  type SignedDocument,
} from '../../modules/recovery/recovery-signed-document';
import {
  object,
  readJson,
} from '../../modules/recovery/recovery-remote-protocol';

const TOKEN = /^[A-Za-z0-9_-]{43,128}$/;

// The verifier must independently observe the operation. Its signed response
// binds the decision to this exact request and live fence grant.
export class RecoveryOperationVerifier {
  private readonly publicKey: KeyObject;
  private readonly endpoint: URL;
  readonly keyId: string;

  constructor(
    origin: string,
    private readonly token: string,
    publicKey: string,
    private readonly environmentId: string,
    private readonly request: typeof fetch = fetch,
  ) {
    this.endpoint = new URL(origin);
    if (
      this.endpoint.protocol !== 'https:' ||
      this.endpoint.href !== this.endpoint.origin + '/' ||
      !TOKEN.test(token)
    )
      throw new Error('Invalid independent recovery verifier configuration');
    this.publicKey = createPublicKey(publicKey);
    this.keyId = keyIdFor(this.publicKey);
  }

  async verify(
    operation: RecoveryPublicationRequest,
    grant: SignedRecoveryFence,
  ): Promise<boolean> {
    try {
      if (operation.environmentId !== this.environmentId) return false;
      const response = await this.request(
        new URL('/v1/recovery/verify-operation', this.endpoint),
        {
          method: 'POST',
          redirect: 'error',
          cache: 'no-store',
          signal: AbortSignal.timeout(5_000),
          headers: {
            authorization: `Bearer ${this.token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ operation, grant }),
        },
      );
      if (response.status !== 200) {
        await response.body?.cancel();
        return false;
      }
      const receipt = object(
        await readJson(response, 16 * 1024),
      ) as SignedDocument;
      const issuedAt =
        typeof receipt.issuedAt === 'string'
          ? Date.parse(receipt.issuedAt)
          : NaN;
      const expiresAt =
        typeof receipt.expiresAt === 'string'
          ? Date.parse(receipt.expiresAt)
          : NaN;
      const now = Date.now();
      return (
        receipt.kind === 'lenver-recovery-operation-verification-v1' &&
        receipt.environmentId === this.environmentId &&
        receipt.keyId === keyIdFor(this.publicKey) &&
        receipt.approved === true &&
        receipt.requestDigest === digestDocument(operation) &&
        receipt.grantDigest === digestDocument(grant) &&
        Number.isFinite(issuedAt) &&
        Number.isFinite(expiresAt) &&
        issuedAt <= now &&
        now < expiresAt &&
        expiresAt - issuedAt <= 15_000 &&
        verifyDocument(receipt, this.publicKey)
      );
    } catch {
      return false;
    }
  }
}
