import { generateKeyPairSync } from 'node:crypto';
import type { SignedRecoveryFence } from '../../modules/recovery/recovery-custody-authority';
import type { RecoveryPublicationRequest } from '../../modules/recovery/recovery-custody';
import {
  digestDocument,
  keyIdFor,
  signDocument,
} from '../../modules/recovery/recovery-signed-document';
import { RecoveryOperationVerifier } from './operation-verifier';

describe('independent operation verification', () => {
  const keys = generateKeyPairSync('ed25519');
  const publicKey = keys.publicKey
    .export({ format: 'pem', type: 'spki' })
    .toString();
  const operation = {
    environmentId: 'staging',
    leaseId: 'synthetic-lease',
    input: { eventId: 'synthetic-event' },
  } as unknown as RecoveryPublicationRequest;
  const grant = {
    revision: '1',
    environmentId: 'staging',
  } as unknown as SignedRecoveryFence;

  function receipt(overrides: Record<string, unknown> = {}) {
    const now = Date.now();
    return signDocument(
      {
        kind: 'lenver-recovery-operation-verification-v1',
        environmentId: 'staging',
        keyId: keyIdFor(keys.publicKey),
        approved: true,
        requestDigest: digestDocument(operation),
        grantDigest: digestDocument(grant),
        issuedAt: new Date(now - 1000).toISOString(),
        expiresAt: new Date(now + 5000).toISOString(),
        ...overrides,
      },
      keys.privateKey,
    );
  }

  function verifier(document: object) {
    const request = jest.fn(() =>
      Promise.resolve(Response.json(document)),
    ) as unknown as typeof fetch;
    return new RecoveryOperationVerifier(
      'https://verifier.example',
      'v'.repeat(43),
      publicKey,
      'staging',
      request,
    );
  }

  it('accepts a fresh signed decision bound to the operation and grant', async () => {
    await expect(verifier(receipt()).verify(operation, grant)).resolves.toBe(
      true,
    );
  });

  it.each([
    { approved: false },
    { requestDigest: '0'.repeat(64) },
    { grantDigest: '0'.repeat(64) },
    { environmentId: 'other' },
    { expiresAt: '2000-01-01T00:00:00Z' },
    { expiresAt: '2099-01-01T00:00:00Z' },
  ])('rejects an invalid signed decision %j', async (override) => {
    await expect(
      verifier(receipt(override)).verify(operation, grant),
    ).resolves.toBe(false);
  });

  it('rejects a tampered signature and an unavailable verifier', async () => {
    await expect(
      verifier({ ...receipt(), signature: 'invalid' }).verify(operation, grant),
    ).resolves.toBe(false);
    const unavailable = new RecoveryOperationVerifier(
      'https://verifier.example',
      'v'.repeat(43),
      publicKey,
      'staging',
      () => Promise.reject(new Error('unavailable')),
    );
    await expect(unavailable.verify(operation, grant)).resolves.toBe(false);
  });
});
