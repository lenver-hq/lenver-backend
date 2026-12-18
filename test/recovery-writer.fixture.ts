import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { ConflictException, ServiceUnavailableException } from '@nestjs/common';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseService } from '../src/common/database/database.service';
import { LocalRecoveryEvidenceStore } from '../src/modules/recovery/recovery-evidence';
import { PostgresRecoveryProvenanceObserver } from '../src/modules/recovery/recovery-postgres-observer';
import { RecoveryWriterEvidenceService } from '../src/modules/recovery/recovery-writer-evidence';

export function createRecoveryWriterFixture(
  deletionWorkerKey?: Buffer,
  financialWriterKey?: Buffer,
  referenceKey = randomBytes(32),
) {
  const evidenceKeys = generateKeyPairSync('ed25519');
  const pinKeys = generateKeyPairSync('ed25519');
  const root = mkdtempSync(join(tmpdir(), 'lenver-integration-jk-'));
  const database = new DatabaseService();
  const observer = new PostgresRecoveryProvenanceObserver(database);
  const store = new LocalRecoveryEvidenceStore({
    evidencePath: join(root, 'events', 'records.jsonl'),
    trustedHeadPath: join(root, 'head', 'trusted.json'),
    pinnedHeadPath: join(root, 'pin', 'pinned.json'),
    environmentId: `lenver-integration-${randomUUID()}`,
    publicKey: evidenceKeys.publicKey,
    privateKey: evidenceKeys.privateKey,
    pinnedHeadPublicKey: pinKeys.publicKey,
    pinnedHeadPrivateKey: pinKeys.privateKey,
  });
  const evidence = new RecoveryWriterEvidenceService({
    store,
    provenance: (client) => observer.observe(client),
    receiptExists: async (holderId, key, requestHash, client, operation) => {
      if (operation === 'auth.logout') {
        if (!client) return false;
        const result = await client.query(
          `SELECT 1 FROM public.refresh_sessions
           WHERE user_id = $1 AND token_hash = $2 AND revoked_at IS NOT NULL`,
          [holderId, requestHash],
        );
        return result.rowCount === 1;
      }
      if (operation === 'auth.password_change') {
        if (!client) return false;
        let request: unknown;
        try {
          request = JSON.parse(requestHash);
        } catch {
          return false;
        }
        if (
          !Array.isArray(request) ||
          request.length !== 4 ||
          request.some((part) => typeof part !== 'string')
        )
          return false;
        const [familyId, operationId, proofHash] = request as string[];
        const result = await client.query(
          `SELECT 1 FROM public.identity_password_changes
           WHERE user_id = $1 AND family_id = $2 AND operation_id = $3
             AND proof_hash = $4 AND committed_at IS NOT NULL`,
          [holderId, familyId, operationId, proofHash],
        );
        return result.rowCount === 1;
      }
      const query = `SELECT request_hash FROM public.idempotency_keys
        WHERE user_id = $1 AND idempotency_key = $2`;
      const result = client
        ? await client.query<{ request_hash: string }>(query, [holderId, key])
        : await database.query<{ request_hash: string }>(query, [
            holderId,
            key,
          ]);
      const receipt = result.rows[0];
      if (receipt && receipt.request_hash !== requestHash)
        throw new ConflictException({ code: 'IDEMPOTENCY_CONFLICT' });
      return Boolean(receipt);
    },
    referenceKey,
    deletionWorkerKey,
    financialWriterKey,
  });
  const confirm = evidence.confirm.bind(evidence);
  const closeNoEffect = evidence.closeNoEffectForKey.bind(evidence);
  let failNextConfirmationFor: string | undefined;
  let failNextClosureFor: string | undefined;
  evidence.confirm = async (...args) => {
    if (args[0] === failNextConfirmationFor) {
      failNextConfirmationFor = undefined;
      throw new ServiceUnavailableException(
        'Synthetic post-commit evidence failure',
      );
    }
    return confirm(...args);
  };
  evidence.closeNoEffectForKey = async (holderId, key) => {
    if (key.toLowerCase() === failNextClosureFor) {
      failNextClosureFor = undefined;
      throw new ServiceUnavailableException(
        'Synthetic post-commit closure evidence failure',
      );
    }
    return closeNoEffect(holderId, key);
  };
  return {
    evidence,
    referenceKey,
    failNextConfirmationFor(operationRef: string) {
      failNextConfirmationFor = operationRef;
    },
    failNextClosureFor(key: string) {
      failNextClosureFor = key.toLowerCase();
    },
    append(input: Parameters<typeof store.append>[0]) {
      return store.append(input);
    },
    readRecords() {
      return store.readVerifiedRecords();
    },
    async resetEvidence() {
      await store.readVerifiedRecords();
      for (const relativePath of [
        'events/records.jsonl',
        'head/trusted.json',
        'pin/pinned.json',
      ]) {
        rmSync(join(root, relativePath), { force: true });
      }
    },
    async close() {
      try {
        await database.onModuleDestroy();
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    },
  };
}
