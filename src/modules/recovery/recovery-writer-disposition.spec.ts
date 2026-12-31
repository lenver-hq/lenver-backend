import { generateKeyPairSync } from 'node:crypto';
import {
  digestDocument,
  keyIdFor,
  signDocument,
} from './recovery-signed-document';
import { REQUIRED_RECOVERY_WRITER_DIGEST } from './recovery-writers';
import {
  verifyWriterDisposition,
  WRITER_SOURCES,
} from './recovery-writer-disposition';

describe('direct writer disposition', () => {
  const keys = generateKeyPairSync('ed25519');
  const now = Date.now();
  const binding = {
    environmentId: 'staging',
    serviceId: 'srv-synthetic',
    backendCommit: 'a'.repeat(40),
    destinationId: 'neon-synthetic',
    fenceRevision: '1',
    epoch: '2',
    provenance: {
      sourceGeneration: '123:1',
      schemaMarker: 'schema',
      sourcePosition: '0/20',
    },
    publicKey: keys.publicKey,
    now,
  };
  function proof(overrides: Record<string, unknown> = {}) {
    return signDocument(
      {
        kind: 'lenver-writer-disposition-v1' as const,
        environmentId: binding.environmentId,
        serviceId: binding.serviceId,
        backendCommit: binding.backendCommit,
        destinationId: binding.destinationId,
        fenceRevision: binding.fenceRevision,
        epoch: binding.epoch,
        sourceGeneration: binding.provenance.sourceGeneration,
        schemaMarker: binding.provenance.schemaMarker,
        writerCoverageDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
        observedAt: new Date(now - 1000).toISOString(),
        sources: WRITER_SOURCES.map((source) => ({
          source,
          disposition: 'FENCED' as const,
          evidenceDigest: 'b'.repeat(64),
        })),
        keyId: keyIdFor(keys.publicKey),
        ...overrides,
      },
      keys.privateKey,
    );
  }

  it('requires all five sources and the separately authorized digest', () => {
    const document = proof() as unknown as Parameters<
      typeof verifyWriterDisposition
    >[0];
    expect(
      verifyWriterDisposition(document, {
        ...binding,
        authorizationDigest: digestDocument(document),
      }),
    ).toBe(true);
    expect(
      verifyWriterDisposition(document, {
        ...binding,
        authorizationDigest: undefined,
      }),
    ).toBe(false);
  });

  it.each([
    { destinationId: 'other' },
    { backendCommit: 'c'.repeat(40) },
    { fenceRevision: '2' },
    { observedAt: '2000-01-01T00:00:00Z' },
    { sources: [] },
    {
      sources: WRITER_SOURCES.map((source) => ({
        source,
        disposition: 'UNKNOWN',
        evidenceDigest: 'b'.repeat(64),
      })),
    },
  ])('rejects incomplete, stale or mismatched proof %j', (overrides) => {
    const document = proof(overrides) as unknown as Parameters<
      typeof verifyWriterDisposition
    >[0];
    expect(
      verifyWriterDisposition(document, {
        ...binding,
        authorizationDigest: digestDocument(document),
      }),
    ).toBe(false);
  });
});
