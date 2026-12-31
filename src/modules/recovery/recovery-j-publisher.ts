import { createPublicKey, randomUUID, sign, type KeyObject } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  B2RetainedEvidenceReader,
  B2RetainedEvidenceWriter,
} from './recovery-b2-reader';
import type {
  RecoveryCustodyCheckpoint,
  RecoveryPublicationRequest,
} from './recovery-custody';
import type { SignedRecoveryFence } from './recovery-custody-authority';
import type {
  ConditionalRecoveryLogWriter,
  DurableAppend,
  IndependentRecoveryPinWriter,
  RecoveryPublicationAuthorization,
} from './recovery-custody-publisher';
import {
  comparePostgresLsn,
  digestDocument,
  keyIdFor,
  signDocument,
  verifyDocument,
  validateRecoveryEvidenceInput,
} from './recovery-evidence';
import type { RecoveryAuthorityClient } from './recovery-remote-connectors';
import { MAX_RECORDS, object } from './recovery-remote-protocol';

export type StoredRecoveryAppend = DurableAppend & { anchorVersionId: string };

type JournalEntry = {
  requestDigest: string;
  phase: 'writing_record' | 'writing_anchor' | 'stored' | 'confirmed';
  receipt: string | null;
};

export class B2RecoveryLogWriter implements ConditionalRecoveryLogWriter {
  private readonly keyId: string;

  constructor(
    private readonly options: {
      environmentId: string;
      journal: DatabaseSync;
      checkpoint: () => Promise<RecoveryCustodyCheckpoint>;
      writer: Pick<B2RetainedEvidenceWriter, 'append'>;
      reader: Pick<B2RetainedEvidenceReader, 'read'>;
      signingKey: KeyObject;
      minimumRetentionUntil: number;
    },
  ) {
    this.keyId = keyIdFor(createPublicKey(options.signingKey));
    options.journal.exec(`
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS recovery_publications (
        environment_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        request_digest TEXT NOT NULL,
        phase TEXT NOT NULL CHECK (phase IN ('writing_record','writing_anchor','stored','confirmed')),
        receipt TEXT,
        PRIMARY KEY (environment_id, event_id)
      ) STRICT;
      CREATE UNIQUE INDEX IF NOT EXISTS recovery_publication_pending
        ON recovery_publications(environment_id) WHERE phase <> 'confirmed';
    `);
  }

  async append(
    request: RecoveryPublicationRequest,
  ): Promise<StoredRecoveryAppend | 'conflict'> {
    const { environmentId, journal, checkpoint, signingKey } = this.options;
    if (request.environmentId !== environmentId)
      throw new Error('Recovery append environment does not match');
    validateRecoveryEvidenceInput(request.input);
    const requestDigest = digestDocument({
      input: request.input,
      environmentId,
      expectedHeadDigest: request.expectedHeadDigest,
      expectedPinVersion: request.expectedPinVersion,
    });
    const eventId = request.input.eventId;
    const observed = this.entry(eventId);
    if (observed) return this.resume(observed, requestDigest);

    const current = await checkpoint();
    // A duplicate may have arrived while the external checkpoint was read.
    const concurrent = this.entry(eventId);
    if (concurrent) return this.resume(concurrent, requestDigest);
    if (
      current.pinVersion !== request.expectedPinVersion ||
      current.head.digest !== request.expectedHeadDigest
    )
      return 'conflict';
    if (
      current.head.sequence >= MAX_RECORDS ||
      current.records.some((record) => record.eventId === eventId) ||
      (current.head.sourceGeneration === request.input.sourceGeneration &&
        comparePostgresLsn(
          request.input.sourcePosition,
          current.head.sourcePosition,
        ) < 0)
    )
      throw new Error('Recovery append cannot extend the checkpoint');

    // The unique pending index is the durable single-writer claim. An
    // ambiguous upload leaves this reservation active across process restart.
    journal
      .prepare(
        `
      INSERT INTO recovery_publications
        (environment_id, event_id, request_digest, phase)
      VALUES (?, ?, ?, 'writing_record')
    `,
      )
      .run(environmentId, eventId, requestDigest);
    const sequence = current.head.sequence + 1;
    const previousDigest = current.head.digest;
    const body = {
      ...request.input,
      evidenceVersion: 1 as const,
      environmentId,
      sequence,
      previousDigest,
      keyId: this.keyId,
    };
    const digest = digestDocument(body);
    const record = {
      ...body,
      digest,
      signature: sign(null, Buffer.from(digest, 'hex'), signingKey).toString(
        'base64',
      ),
    };
    const objectVersionId = await this.writeAndVerify(
      `record-${sequence}-${digest}`,
      record,
    );
    const partial = {
      environmentId,
      sequence,
      eventId,
      previousDigest,
      digest,
      objectVersionId,
    };
    journal
      .prepare(
        `
      UPDATE recovery_publications SET phase = 'writing_anchor', receipt = ?
      WHERE environment_id = ? AND event_id = ? AND phase = 'writing_record'
    `,
      )
      .run(JSON.stringify(partial), environmentId, eventId);
    const anchor = signDocument(
      {
        evidenceVersion: body.evidenceVersion,
        environmentId,
        sequence,
        eventId,
        digest,
        sourceGeneration: body.sourceGeneration,
        schemaMarker: body.schemaMarker,
        sourcePosition: body.sourcePosition,
        keyId: this.keyId,
      },
      signingKey,
    );
    const anchorVersionId = await this.writeAndVerify(
      `anchor-${sequence}-${digest}`,
      anchor,
    );
    const receipt = { ...partial, anchorVersionId };
    journal
      .prepare(
        `
      UPDATE recovery_publications SET phase = 'stored', receipt = ?
      WHERE environment_id = ? AND event_id = ? AND phase = 'writing_anchor'
    `,
      )
      .run(JSON.stringify(receipt), environmentId, eventId);
    return receipt;
  }

  // Invoke after independent K confirmation and current-pointer readback.
  confirm(receipt: StoredRecoveryAppend): void {
    const current = this.entry(receipt.eventId);
    if (
      !current?.receipt ||
      (current.phase !== 'stored' && current.phase !== 'confirmed') ||
      digestDocument(JSON.parse(current.receipt)) !== digestDocument(receipt)
    )
      throw new Error('Recovery publication acknowledgement differs');
    this.options.journal
      .prepare(
        `
      UPDATE recovery_publications SET phase = 'confirmed'
      WHERE environment_id = ? AND event_id = ? AND phase = 'stored'
    `,
      )
      .run(this.options.environmentId, receipt.eventId);
  }

  private entry(eventId: string): JournalEntry | undefined {
    return this.options.journal
      .prepare(
        `
      SELECT request_digest AS requestDigest, phase, receipt
      FROM recovery_publications WHERE environment_id = ? AND event_id = ?
    `,
      )
      .get(this.options.environmentId, eventId) as JournalEntry | undefined;
  }

  private resume(
    entry: JournalEntry,
    expectedDigest: string,
  ): StoredRecoveryAppend {
    if (
      entry.requestDigest !== expectedDigest ||
      !entry.receipt ||
      (entry.phase !== 'stored' && entry.phase !== 'confirmed')
    )
      throw new Error(
        'Recovery append requires reconciliation of a pending operation',
      );
    return JSON.parse(entry.receipt) as StoredRecoveryAppend;
  }

  private async writeAndVerify(name: string, document: object) {
    const body = JSON.stringify(document);
    const id = await this.options.writer.append(name, body);
    const retained = await this.options.reader.read(id);
    const retention = Date.parse(retained.retainUntil);
    if (
      retained.versionId !== id ||
      retained.body !== body ||
      retained.retentionMode !== 'COMPLIANCE' ||
      !(
        retention > Date.now() &&
        retention >= this.options.minimumRetentionUntil
      )
    )
      throw new Error('J did not confirm the exact retained recovery version');
    return id;
  }
}

// A separate J principal keeps the publication hold after the runtime has
// settled or timed out. The caller-provided verifier must independently
// establish the operation evidence; a signature on the request alone is not it.
export class FencedRecoveryPublication implements RecoveryPublicationAuthorization {
  constructor(
    private readonly options: {
      environmentId: string;
      fence: RecoveryAuthorityClient;
      fencePublicKey: KeyObject;
      verifyOperation: (
        request: RecoveryPublicationRequest,
        grant: SignedRecoveryFence,
      ) => Promise<boolean>;
    },
  ) {}

  async underLiveLease<T>(
    request: RecoveryPublicationRequest,
    publish: (publicationId?: string) => Promise<T>,
  ): Promise<T> {
    if (request.environmentId !== this.options.environmentId)
      throw new Error('Recovery publication environment does not match');
    const publicationId = randomUUID();
    const environmentId = request.environmentId;
    const response = object(
      await this.options.fence.post('/v1/publication-leases/acquire', {
        environmentId,
        publicationId,
        leaseId: request.leaseId,
        fenceRevision: request.fenceRevision,
      }),
    );
    let publishing = false;
    let confirmed = false;
    try {
      const grant = object(response.grant) as SignedRecoveryFence;
      if (
        response.publicationId !== publicationId ||
        grant.kind !== 'lenver-recovery-fence-v1' ||
        grant.environmentId !== environmentId ||
        grant.revision !== request.fenceRevision ||
        grant.epoch !== request.input.authorityEpoch ||
        grant.keyId !== keyIdFor(this.options.fencePublicKey) ||
        !verifyDocument(grant, this.options.fencePublicKey) ||
        !(
          grant.state === 'ACTIVE' ||
          (grant.state === 'OPEN' && grant.reopen?.readback)
        ) ||
        grant.destination?.sourceGeneration !==
          request.input.sourceGeneration ||
        grant.destination?.schemaMarker !== request.input.schemaMarker ||
        !(await this.options.verifyOperation(request, grant))
      )
        throw new Error(
          'Recovery operation is outside the live publication lease',
        );
      publishing = true;
      const result = await publish(publicationId);
      confirmed = true;
      return result;
    } finally {
      // A timeout after publishing can hide an accepted record or pin. Keep
      // the hold until independent reconciliation establishes the outcome.
      if (!publishing || confirmed) {
        await this.options.fence.release('/v1/publication-leases/release', {
          environmentId,
          publicationId,
        });
      }
    }
  }
}

// Keep the J journal claimed until a separately authenticated K confirms the
// retained append. A failed downstream call leaves both the claim and hold.
export class JournaledPinConfirmation implements IndependentRecoveryPinWriter {
  constructor(
    private readonly k: IndependentRecoveryPinWriter,
    private readonly journal: B2RecoveryLogWriter,
  ) {}

  async confirm(
    append: DurableAppend,
    request: RecoveryPublicationRequest,
    publicationId?: string,
  ) {
    if (!append.anchorVersionId || !publicationId)
      throw new Error(
        'Recovery pin lacks an immutable anchor or publication hold',
      );
    await this.k.confirm(append, request, publicationId);
    this.journal.confirm({
      ...append,
      anchorVersionId: append.anchorVersionId,
    });
  }
}
