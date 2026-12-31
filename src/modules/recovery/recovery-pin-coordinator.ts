import type { DatabaseSync } from 'node:sqlite';
import type { B2RetainedEvidenceReader } from './recovery-b2-reader';
import type { RecoveryPublicationRequest } from './recovery-custody';
import type {
  DurableAppend,
  IndependentRecoveryPinWriter,
} from './recovery-custody-publisher';
import {
  digestDocument,
  recoveryEvidenceInputOf,
  type SignedEvidenceRecord,
} from './recovery-evidence';
import type { RetainedRecoveryPinPublisher } from './recovery-pin-publisher';
import type { RecoveryAuthorityClient } from './recovery-remote-connectors';
import { checkpoint, object, samePointer } from './recovery-remote-protocol';

type PendingPin = {
  requestDigest: string;
  prior: string;
  next: string | null;
  confirmed: number;
};

// Runs under K. The transport must authenticate J separately from the
// runtime and never return an accepted response before this method completes.
export class IndependentPinCoordinator implements IndependentRecoveryPinWriter {
  constructor(
    private readonly options: {
      environmentId: string;
      journal: DatabaseSync;
      logObjects: Pick<B2RetainedEvidenceReader, 'read'>;
      index: RecoveryAuthorityClient;
      publisher: RetainedRecoveryPinPublisher;
    },
  ) {
    options.journal.exec(`
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS recovery_pins (
        environment_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        request_digest TEXT NOT NULL,
        prior TEXT NOT NULL,
        next TEXT,
        confirmed INTEGER NOT NULL DEFAULT 0 CHECK (confirmed IN (0, 1)),
        PRIMARY KEY (environment_id, event_id)
      ) STRICT;
      CREATE UNIQUE INDEX IF NOT EXISTS recovery_pin_pending
        ON recovery_pins(environment_id) WHERE confirmed = 0;
    `);
  }

  async confirm(
    append: DurableAppend,
    request: RecoveryPublicationRequest,
    publicationId?: string,
  ): Promise<void> {
    const { environmentId, index, logObjects, journal, publisher } =
      this.options;
    if (
      !publicationId ||
      !append.anchorVersionId ||
      request.environmentId !== environmentId ||
      append.environmentId !== environmentId ||
      append.eventId !== request.input.eventId ||
      append.previousDigest !== request.expectedHeadDigest
    )
      throw new Error('Pin confirmation lacks a scoped append proof');
    const eventId = append.eventId;
    const expectedDigest = digestDocument({
      append,
      environmentId,
      expectedPinVersion: request.expectedPinVersion,
      input: request.input,
    });
    const current = () =>
      index.post('/v1/checkpoint/current', { environmentId });
    let entry = this.entry(eventId);
    if (!entry) {
      const prior = checkpoint(await current(), environmentId);
      const retained = await logObjects.read(append.objectVersionId);
      const record = object(JSON.parse(retained.body)) as SignedEvidenceRecord;
      if (
        prior.sequence + 1 !== append.sequence ||
        prior.pinVersion !== request.expectedPinVersion ||
        prior.headDigest !== request.expectedHeadDigest ||
        retained.versionId !== append.objectVersionId ||
        record.digest !== append.digest ||
        record.eventId !== eventId ||
        record.previousDigest !== prior.headDigest ||
        digestDocument(recoveryEvidenceInputOf(record)) !==
          digestDocument(request.input)
      )
        throw new Error('The retained J record does not match K’s predecessor');
      // Reserve the slot before asking B2 to create the new pin version.
      // Overlap is rejected atomically by the journal's unique indexes.
      journal
        .prepare(
          `
        INSERT INTO recovery_pins
          (environment_id, event_id, request_digest, prior)
        VALUES (?, ?, ?, ?)
      `,
        )
        .run(environmentId, eventId, expectedDigest, JSON.stringify(prior));
      const next = await publisher.retain(prior, {
        recordVersions: [...prior.recordVersions, append.objectVersionId],
        anchorVersion: append.anchorVersionId,
      });
      if (next.headDigest !== append.digest)
        throw new Error('The retained K pin does not name the J append');
      journal
        .prepare(
          `
        UPDATE recovery_pins SET next = ?
        WHERE environment_id = ? AND event_id = ? AND next IS NULL
      `,
        )
        .run(JSON.stringify(next), environmentId, eventId);
      entry = this.entry(eventId);
    }
    if (!entry?.next || entry.requestDigest !== expectedDigest)
      throw new Error('Pin upload requires reconciliation before any retry');
    const prior = checkpoint(JSON.parse(entry.prior), environmentId);
    const next = checkpoint(JSON.parse(entry.next), environmentId);
    if (entry.confirmed) {
      const observed = checkpoint(await current(), environmentId);
      if (
        observed.sequence < next.sequence ||
        (observed.sequence === next.sequence && !samePointer(observed, next)) ||
        !next.recordVersions.every(
          (version, i) => observed.recordVersions[i] === version,
        )
      )
        throw new Error('K cannot confirm the retained publication');
      return;
    }
    await publisher.commit(prior, next, publicationId);
    journal
      .prepare(
        `
      UPDATE recovery_pins SET confirmed = 1
      WHERE environment_id = ? AND event_id = ? AND next IS NOT NULL
    `,
      )
      .run(environmentId, eventId);
  }

  private entry(eventId: string): PendingPin | undefined {
    return this.options.journal
      .prepare(
        `
      SELECT request_digest AS requestDigest, prior, next, confirmed
      FROM recovery_pins WHERE environment_id = ? AND event_id = ?
    `,
      )
      .get(this.options.environmentId, eventId) as PendingPin | undefined;
  }
}
