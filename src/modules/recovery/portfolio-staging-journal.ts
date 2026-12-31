import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { DatabaseService } from '../../common/database/database.service';
import {
  beginAuthorizedTransaction, commitTransaction, recoveryEpochContext,
  releaseTransactionClient, rollbackTransaction,
} from '../../common/database/recovery-epoch-context';
import {
  digestDocument, recoveryEvidenceInputOf, validateRecoveryEvidenceInput,
  type RecoveryEvidenceInput, type RecoveryEvidenceStore,
  type SignedEvidenceRecord, type VerifiedRecoveryHead,
} from './recovery-evidence';

const ZERO = '0'.repeat(64);
const LIMIT = 10_000;

/** A single-database journal. Its MAC detects edits without the application
 * key. A database restore can roll back the entire chain and is not detectable
 * from this journal alone. No independent custody is asserted. */
export class PortfolioStagingJournal implements RecoveryEvidenceStore {
  private readonly keyId: string;

  constructor(
    private readonly database: DatabaseService,
    private readonly environmentId: string,
    private readonly key: Buffer,
  ) {
    if (key.length !== 32) throw new Error('Invalid journal key');
    this.keyId = createHash('sha256').update(key).digest('hex').slice(0, 24);
  }

  private mac(digest: string): string {
    return createHmac('sha256', this.key)
      .update('lenver-portfolio-journal-v1|' + digest).digest('base64');
  }

  private validate(records: SignedEvidenceRecord[]): SignedEvidenceRecord[] {
    if (records.length > LIMIT) throw new Error('Journal capacity exceeded');
    let previous = ZERO;
    const ids = new Set<string>();
    for (const [index, record] of records.entries()) {
      if (!record || typeof record !== 'object') throw new Error('Invalid journal');
      const { digest, signature, ...body } = record;
      validateRecoveryEvidenceInput(recoveryEvidenceInputOf(record));
      const expected = Buffer.from(this.mac(String(digest)));
      const actual = Buffer.from(typeof signature === 'string' ? signature : '');
      if (
        record.evidenceVersion !== 1 || record.environmentId !== this.environmentId ||
        record.keyId !== this.keyId || record.sequence !== index + 1 ||
        record.previousDigest !== previous || ids.has(record.eventId) ||
        typeof digest !== 'string' || !/^[a-f0-9]{64}$/.test(digest) ||
        digestDocument(body) !== digest || actual.length !== expected.length ||
        !timingSafeEqual(actual, expected)
      ) throw new Error('Journal integrity check failed');
      ids.add(record.eventId);
      previous = digest;
    }
    return records;
  }

  private async read(client: { query: (sql: string) => Promise<{ rows: { record: SignedEvidenceRecord }[] }> }) {
    const { rows } = await client.query('SELECT record FROM public.portfolio_staging_journal_read()');
    return this.validate(rows.map(({ record }) => record));
  }

  readVerifiedRecords() {
    return this.read(this.database);
  }

  readVerifiedRecordsWithoutAppendLock() {
    // One SQL statement sees a consistent committed snapshot.
    return this.read(this.database);
  }

  private head(record: SignedEvidenceRecord): VerifiedRecoveryHead {
    const { evidenceVersion, environmentId, sequence, eventId, digest,
      sourceGeneration, schemaMarker, sourcePosition, keyId, signature,
      eventType, requestDigest, writerCoverageDigest } = record;
    return { evidenceVersion, environmentId, sequence, eventId, digest,
      sourceGeneration, schemaMarker, sourcePosition, keyId, signature,
      eventType, requestDigest, writerCoverageDigest };
  }

  async verify(): Promise<VerifiedRecoveryHead> {
    const last = (await this.readVerifiedRecords()).at(-1);
    if (!last) throw new Error('Journal is empty');
    return this.head(last);
  }

  async appendIf(decide: (records: readonly SignedEvidenceRecord[]) => RecoveryEvidenceInput | undefined) {
    const epoch = recoveryEpochContext.getStore();
    if (!epoch?.localStaging) throw new Error('Portfolio journal requires a bound request');
    const client = await this.database.getClient();
    try {
      await beginAuthorizedTransaction(client);
      await client.query("SELECT set_config('lock_timeout', '1500ms', true)");
      await client.query('SELECT pg_advisory_xact_lock(311061702, 11)');
      const records = await this.read(client);
      const current = records.at(-1);
      const input = decide(records);
      if (!input) {
        await commitTransaction(client);
        return current ? this.head(current) : undefined;
      }
      validateRecoveryEvidenceInput(input);
      if (records.some((record) => record.eventId === input.eventId) ||
          input.sourceGeneration !== epoch.sourceGeneration ||
          input.schemaMarker !== epoch.schemaMarker ||
          (current && current.sourceGeneration !== input.sourceGeneration))
        throw new Error('Journal lineage mismatch');
      if (current && lsn(input.sourcePosition) < lsn(current.sourcePosition))
        throw new Error('Evidence source position cannot move backwards');
      const body = {
        evidenceVersion: 1 as const, environmentId: this.environmentId,
        sequence: records.length + 1, ...input,
        previousDigest: current?.digest ?? ZERO, keyId: this.keyId,
      };
      const digest = digestDocument(body);
      const record: SignedEvidenceRecord = { ...body, digest, signature: this.mac(digest) };
      await client.query('SELECT public.portfolio_staging_journal_append($1::jsonb)', [JSON.stringify(record)]);
      await commitTransaction(client);
      return this.head(record);
    } catch (error) {
      await rollbackTransaction(client);
      throw error;
    } finally {
      releaseTransactionClient(client);
    }
  }

  onModuleDestroy() {
    return this.database.onModuleDestroy();
  }
}

function lsn(value: string) {
  const [high, low] = value.split('/');
  return (BigInt('0x' + high) << 32n) + BigInt('0x' + low);
}
