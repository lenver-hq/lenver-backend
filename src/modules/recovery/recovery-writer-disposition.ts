import type { KeyObject } from 'node:crypto';
import {
  digestDocument,
  keyIdFor,
  verifyDocument,
  type SignedDocument,
} from './recovery-signed-document';
import type { PostgresRecoveryProvenance } from './recovery-postgres-observer';
import { REQUIRED_RECOVERY_WRITER_DIGEST } from './recovery-writers';

export const DIRECT_WRITERS = 'authorized direct SQL/job writers';
export const WRITER_SOURCES = [
  'application',
  'platform',
  'database',
  'ci',
  'manual',
] as const;

export type SignedWriterDisposition = SignedDocument & {
  kind: 'lenver-writer-disposition-v1';
  environmentId: string;
  serviceId: string;
  backendCommit: string;
  destinationId: string;
  fenceRevision: string;
  epoch: string;
  sourceGeneration: string;
  schemaMarker: string;
  writerCoverageDigest: string;
  observedAt: string;
  sources: Array<{
    source: (typeof WRITER_SOURCES)[number];
    disposition: 'ABSENT' | 'FENCED';
    evidenceDigest: string;
  }>;
  keyId: string;
};

// The observer must inspect each source under the fence. A signed inventory
// and a separate operator authorization bind that inspection to this release.
export function verifyWriterDisposition(
  proof: SignedWriterDisposition,
  binding: {
    environmentId: string;
    serviceId: string;
    backendCommit: string;
    destinationId: string;
    fenceRevision: string;
    epoch: string;
    provenance: PostgresRecoveryProvenance;
    authorizationDigest: string | undefined;
    publicKey: KeyObject;
    now: number;
  },
): boolean {
  try {
    const observedAt = Date.parse(proof.observedAt);
    if (
      !binding.environmentId ||
      !binding.serviceId ||
      !binding.destinationId ||
      !/^[a-f0-9]{40}$/.test(binding.backendCommit) ||
      !/^[1-9][0-9]*$/.test(binding.fenceRevision) ||
      !/^[1-9][0-9]*$/.test(binding.epoch) ||
      proof.kind !== 'lenver-writer-disposition-v1' ||
      proof.environmentId !== binding.environmentId ||
      proof.serviceId !== binding.serviceId ||
      proof.backendCommit !== binding.backendCommit ||
      proof.destinationId !== binding.destinationId ||
      proof.fenceRevision !== binding.fenceRevision ||
      proof.epoch !== binding.epoch ||
      proof.sourceGeneration !== binding.provenance.sourceGeneration ||
      proof.schemaMarker !== binding.provenance.schemaMarker ||
      proof.writerCoverageDigest !== REQUIRED_RECOVERY_WRITER_DIGEST ||
      proof.keyId !== keyIdFor(binding.publicKey) ||
      binding.authorizationDigest !== digestDocument(proof) ||
      !Number.isFinite(observedAt) ||
      observedAt > binding.now ||
      binding.now - observedAt > 120_000 ||
      !Array.isArray(proof.sources) ||
      proof.sources.length !== WRITER_SOURCES.length ||
      new Set(proof.sources.map((item) => item.source)).size !==
        WRITER_SOURCES.length ||
      !WRITER_SOURCES.every((source) =>
        proof.sources.some(
          (item) =>
            item.source === source &&
            (item.disposition === 'ABSENT' || item.disposition === 'FENCED') &&
            /^[a-f0-9]{64}$/.test(item.evidenceDigest),
        ),
      )
    )
      return false;
    return verifyDocument(proof, binding.publicKey);
  } catch {
    return false;
  }
}
