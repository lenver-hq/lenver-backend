import {
  canonicalJson,
  hmacRecoveryReference,
  type SignedEvidenceRecord,
} from './recovery-evidence';
import {
  linkRecoveryEvents,
  type RecoverySnapshotRow,
} from './recovery-event-links';
import { classifyRecoveryItem } from './recovery-reconciliation';

describe('classifyRecoveryItem', () => {
  it('preserves an effect only when intent, effect, receipt, and revision match', () => {
    const result = classifyRecoveryItem({
      evidence: record('EFFECT_COMMITTED'),
      restored: {
        requestDigest: 'request-digest',
        effectDigest: 'effect-digest',
        receiptDigest: 'receipt-digest',
        revision: '7',
      },
      coverageComplete: true,
      absenceProven: false,
    });
    expect(result).toMatchObject({ state: 'PRESERVED', blocked: false });
  });

  it('preserves a uniquely matched intent and blocks historical duplicates or a mismatched terminal', () => {
    const intent = record('INTENT_RESERVED');
    const terminal = {
      ...record('EFFECT_COMMITTED'),
      sequence: 2,
      digest: 'e'.repeat(64),
    };
    const classify = (verifiedRecords: SignedEvidenceRecord[]) =>
      classifyRecoveryItem({
        evidence: intent,
        verifiedRecords,
        restored: {
          requestDigest: 'request-digest',
          effectDigest: 'effect-digest',
          receiptDigest: 'receipt-digest',
          revision: '7',
        },
        coverageComplete: true,
        absenceProven: false,
      });
    expect(classify([intent, terminal])).toMatchObject({
      state: 'PRESERVED',
      blocked: false,
    });
    expect(classify([intent])).toMatchObject({
      state: 'INCONCLUSIVE',
      blocked: true,
    });
    expect(
      classify([
        intent,
        terminal,
        { ...terminal, eventId: 'duplicate', sequence: 3 },
      ]),
    ).toMatchObject({ state: 'DIVERGENT', blocked: true });
    expect(
      classify([
        intent,
        terminal,
        { ...intent, eventId: 'duplicate-intent', sequence: 3 },
      ]),
    ).toMatchObject({ state: 'DIVERGENT', blocked: true });
    expect(
      classify([intent, { ...terminal, requestDigest: 'different' }]),
    ).toMatchObject({ state: 'DIVERGENT', blocked: true });
  });

  it('reconciles legacy effects without inventing revision evidence', () => {
    const result = classifyRecoveryItem({
      evidence: {
        ...record('EFFECT_COMMITTED'),
        previousRevision: undefined,
        revision: undefined,
      },
      restored: {
        requestDigest: 'request-digest',
        effectDigest: 'effect-digest',
        receiptDigest: 'receipt-digest',
      },
      coverageComplete: true,
      absenceProven: false,
    });
    const partialRevision = classifyRecoveryItem({
      evidence: { ...record('EFFECT_COMMITTED'), previousRevision: undefined },
      restored: {
        requestDigest: 'request-digest',
        effectDigest: 'effect-digest',
        receiptDigest: 'receipt-digest',
        revision: '7',
      },
      coverageComplete: true,
      absenceProven: false,
    });
    expect(result).toMatchObject({ state: 'PRESERVED', blocked: false });
    expect(partialRevision).toMatchObject({
      state: 'INCONCLUSIVE',
      blocked: true,
    });
  });

  it('reports a lost effect only when the complete inventory proves absence', () => {
    const result = classifyRecoveryItem({
      evidence: record('EFFECT_COMMITTED'),
      coverageComplete: true,
      absenceProven: true,
    });
    expect(result).toMatchObject({ state: 'CONFIRMED_LOST', blocked: true });
  });

  it('never treats a reserved intent or an incomplete inventory as no effect', () => {
    const reserved = classifyRecoveryItem({
      evidence: record('INTENT_RESERVED'),
      restored: { noEffect: true },
      coverageComplete: true,
      absenceProven: true,
    });
    const gap = classifyRecoveryItem({
      evidence: record('EFFECT_COMMITTED'),
      restored: {
        requestDigest: 'request-digest',
        effectDigest: 'effect-digest',
        receiptDigest: 'receipt-digest',
        revision: '7',
      },
      coverageComplete: false,
      absenceProven: false,
    });
    expect(reserved.state).toBe('INCONCLUSIVE');
    expect(gap.state).toBe('INCONCLUSIVE');
    expect(reserved.blocked).toBe(true);
  });

  it('preserves a closed intent only when the no-effect inventory is complete', () => {
    const intent = record('INTENT_RESERVED');
    const closed = {
      ...record('INTENT_CLOSED_NO_EFFECT'),
      sequence: 2,
      digest: 'e'.repeat(64),
    };
    const result = classifyRecoveryItem({
      evidence: closed,
      verifiedRecords: [intent, closed],
      restored: { noEffect: true },
      coverageComplete: true,
      absenceProven: true,
    });
    const unresolved = classifyRecoveryItem({
      evidence: closed,
      verifiedRecords: [intent, closed],
      restored: { noEffect: true },
      coverageComplete: false,
      absenceProven: true,
    });
    expect(result).toMatchObject({ state: 'PRESERVED', blocked: false });
    expect(unresolved).toMatchObject({ state: 'INCONCLUSIVE', blocked: true });
    expect(
      classifyRecoveryItem({
        evidence: intent,
        verifiedRecords: [intent, closed],
        restored: { noEffect: true },
        coverageComplete: true,
        absenceProven: true,
      }),
    ).toMatchObject({ state: 'PRESERVED', blocked: false });
  });

  it('blocks conflicting effect receipts and no-effect terminals', () => {
    const effectConflict = classifyRecoveryItem({
      evidence: record('EFFECT_COMMITTED'),
      restored: {
        requestDigest: 'request-digest',
        effectDigest: 'different-effect',
        receiptDigest: 'receipt-digest',
        revision: '7',
      },
      coverageComplete: true,
      absenceProven: false,
    });
    const terminalConflict = classifyRecoveryItem({
      evidence: record('INTENT_CLOSED_NO_EFFECT'),
      restored: { effectDigest: 'late-effect' },
      coverageComplete: true,
      absenceProven: true,
    });
    expect(effectConflict.state).toBe('DIVERGENT');
    expect(terminalConflict.state).toBe('DIVERGENT');
    expect(
      classifyRecoveryItem({
        evidence: record('INTENT_CLOSED_NO_EFFECT'),
        restored: { noEffect: true, receiptDigest: 'orphan-receipt' },
        coverageComplete: true,
        absenceProven: true,
      }).state,
    ).toBe('DIVERGENT');
  });

  it('keeps deletion and revocation barriers monotonic across restore', () => {
    expect(
      classifyRecoveryItem({
        evidence: record('DELETION_ACCEPTED'),
        restored: { tombstonePresent: true, sessionsRevoked: true },
        coverageComplete: true,
        absenceProven: false,
      }).state,
    ).toBe('PRESERVED');
    expect(
      classifyRecoveryItem({
        evidence: record('DELETION_DATA_PURGED'),
        restored: {
          tombstonePresent: false,
          holderRecreated: true,
          dataPurged: false,
        },
        coverageComplete: true,
        absenceProven: false,
      }).state,
    ).toBe('DIVERGENT');
    expect(
      classifyRecoveryItem({
        evidence: record('SESSION_REVOKED'),
        restored: { bearerActive: true },
        coverageComplete: true,
        absenceProven: false,
      }).state,
    ).toBe('DIVERGENT');
    expect(
      classifyRecoveryItem({
        evidence: record('IDENTITY_SUPPRESSED'),
        restored: { identityBlocked: false, holderRecreated: true },
        coverageComplete: true,
        absenceProven: false,
      }).state,
    ).toBe('DIVERGENT');
  });

  it('requires a matching terminal for request and identity preparation', () => {
    const prepared = record('DELETION_REQUEST_PREPARED');
    const identity = {
      ...record('DELETION_IDENTITY_PREPARED'),
      sequence: 2,
      identityRef: 'prepared-identity',
    };
    const accepted = { ...record('DELETION_ACCEPTED'), sequence: 3 };
    const suppressed = {
      ...record('IDENTITY_SUPPRESSED'),
      sequence: 4,
      identityRef: identity.identityRef,
    };
    const verifiedRecords = [prepared, identity, accepted, suppressed];
    const classify = (
      evidence: SignedEvidenceRecord,
      records = verifiedRecords,
    ) =>
      classifyRecoveryItem({
        evidence,
        verifiedRecords: records,
        restored: {
          tombstonePresent: true,
          sessionsRevoked: true,
          identityBlocked: true,
        },
        coverageComplete: true,
        absenceProven: false,
      }).state;
    expect(classify(prepared, [prepared])).toBe('INCONCLUSIVE');
    expect(classify(prepared)).toBe('PRESERVED');
    expect(
      classify(prepared, [{ ...accepted, sequence: 0 }, ...verifiedRecords]),
    ).toBe('DIVERGENT');
    expect(classify(identity)).toBe('PRESERVED');
    expect(classify(identity, [prepared, identity, accepted])).toBe(
      'INCONCLUSIVE',
    );
    expect(
      classify(identity, [
        prepared,
        identity,
        accepted,
        {
          ...suppressed,
          identityRef: 'another-identity',
        },
      ]),
    ).toBe('INCONCLUSIVE');
    expect(
      classify(prepared, [
        prepared,
        { ...accepted, holderRef: 'another-holder' },
      ]),
    ).toBe('INCONCLUSIVE');
    expect(
      classify(prepared, [
        ...verifiedRecords,
        { ...record('DELETION_REJECTED_NO_COMMIT'), sequence: 5 },
      ]),
    ).toBe('DIVERGENT');
  });

  it('requires explicit proof that a rejected deletion left no acceptance state', () => {
    const prepared = record('DELETION_REQUEST_PREPARED');
    const rejected = { ...record('DELETION_REJECTED_NO_COMMIT'), sequence: 2 };
    const classify = (tombstonePresent: boolean, absenceProven: boolean) =>
      classifyRecoveryItem({
        evidence: prepared,
        verifiedRecords: [prepared, rejected],
        restored: { deletionStatusPresent: false, tombstonePresent },
        coverageComplete: true,
        absenceProven,
      }).state;
    expect(classify(false, true)).toBe('REJECTED_NO_COMMIT');
    expect(classify(false, false)).toBe('INCONCLUSIVE');
    expect(classify(true, true)).toBe('DIVERGENT');
  });

  it.each([
    ['DELETION_PURGE_PREPARED', 'DELETION_DATA_PURGED'],
    ['DELETION_STATUS_EXPIRY_PREPARED', 'DELETION_STATUS_EXPIRED'],
  ])(
    'classifies %s using the matching worker terminal',
    (preparation, outcome) => {
      const prepared = record(preparation);
      const terminal = { ...record(outcome), sequence: 2 };
      const classify = (
        holderRecreated: boolean,
        ...terminals: SignedEvidenceRecord[]
      ) =>
        classifyRecoveryItem({
          evidence: prepared,
          verifiedRecords: [prepared, ...terminals],
          restored: {
            holderRecreated,
            tombstonePresent: true,
            dataPurged: true,
            deletionStatusPresent: false,
          },
          coverageComplete: true,
          absenceProven: false,
        }).state;
      expect(classify(false, terminal)).toBe('LEGITIMATELY_REMOVED');
      expect(
        classify(false, { ...terminal, holderRef: 'another-holder' }),
      ).toBe('INCONCLUSIVE');
      expect(classify(false, terminal, { ...terminal, sequence: 3 })).toBe(
        'DIVERGENT',
      );
      expect(classify(true, terminal)).toBe('DIVERGENT');
    },
  );
});

function record(eventType: string): SignedEvidenceRecord {
  return {
    evidenceVersion: 1,
    environmentId: 'lab-01',
    sequence: 1,
    eventId: `event-${eventType}`,
    eventType,
    sourceGeneration: 'generation-1',
    schemaMarker: 'schema-v1',
    sourcePosition: '0/10',
    occurredAt: new Date().toISOString(),
    operationRef: 'operation-1',
    holderRef: 'hmac-sha256:v1:' + 'a'.repeat(64),
    requestDigest: 'request-digest',
    effectDigest: 'effect-digest',
    receiptDigest: 'receipt-digest',
    previousRevision: '6',
    revision: '7',
    authorityEpoch: 7,
    previousDigest: '0'.repeat(64),
    keyId: 'key-1',
    digest: 'd'.repeat(64),
    signature: 'c2ln',
  };
}

describe('links to immutable financial effects', () => {
  const key = Buffer.alloc(32, 7);
  const holder = 'holder';
  const intentKey = 'operation-key';
  const requestHash = 'a'.repeat(64);
  const hmac = (value: string) => hmacRecoveryReference(value, key);
  const digest = (value: unknown) => hmac(canonicalJson(value));
  const row = (
    dataset: string,
    data: Record<string, unknown>,
  ): RecoverySnapshotRow => ({ dataset, rowRef: dataset, holder, data });
  const posted = '2026-12-17T00:00:00.123456Z';
  const receipt = {
    id: 'effect-id',
    accountId: 'account',
    authorId: holder,
    transactionId: 'movement',
    action: 'correct',
    reason: 'synthetic',
    revision: '7',
    createdAt: posted,
  };
  const reservation: SignedEvidenceRecord = {
    ...record('INTENT_RESERVED'),
    operationRef: `mvp.audit.confirm:${intentKey}`,
    holderRef: hmac(holder),
    requestDigest: hmac(requestHash),
    previousRevision: undefined,
    revision: undefined,
    receiptDigest: undefined,
    effectDigest: undefined,
  };
  const terminal: SignedEvidenceRecord = {
    ...reservation,
    eventId: 'terminal',
    eventType: 'EFFECT_COMMITTED',
    sequence: 2,
    previousRevision: '6',
    revision: '7',
    receiptDigest: digest(receipt),
    effectDigest: digest({
      id: receipt.id,
      accountId: receipt.accountId,
      targetId: receipt.transactionId,
      action: receipt.action,
      previousRevision: '6',
      revision: '7',
    }),
  };
  const canonical = row('idempotency_keys', {
    idempotency_key: intentKey,
    response: receipt,
    request_hash: requestHash,
    user_id: holder,
  });
  const anchor = row('mvp_protected_receipt_anchors', {
    intent: intentKey,
    effect_id: receipt.id,
    request_hash: requestHash,
    terms: null,
  });
  const changed = row('mvp_movement_versions', {
    id: receipt.id,
    account_id: receipt.accountId,
    transaction_id: receipt.transactionId,
    mvp_write_key: intentKey,
    mvp_revision: '7',
    created_at: posted,
    reason: receipt.reason,
    action: receipt.action,
  });
  const assess = (
    rows: RecoverySnapshotRow[],
    events = [reservation, terminal],
  ) =>
    linkRecoveryEvents(events, rows, key, new Map()).map((link) => link.state);

  it('corroborates a pre-binding audit receipt using its retained anchor and immutable revision', () => {
    expect(assess([canonical, anchor, changed])).toEqual([
      'PRESERVED',
      'PRESERVED',
    ]);
    expect(assess([canonical, changed])).toEqual(['DIVERGENT', 'DIVERGENT']);
    expect(
      assess([
        canonical,
        anchor,
        { ...changed, data: { ...changed.data, mvp_revision: '8' } },
      ]),
    ).toEqual(['DIVERGENT', 'DIVERGENT']);
  });

  it('blocks ambiguous terminals and multiple receipts for one effect', () => {
    expect(
      assess(
        [canonical, anchor, changed],
        [
          reservation,
          terminal,
          { ...terminal, eventId: 'second-terminal', sequence: 3 },
        ],
      ),
    ).toEqual(['DIVERGENT', 'DIVERGENT', 'DIVERGENT']);
    expect(
      assess([
        canonical,
        anchor,
        changed,
        {
          ...canonical,
          rowRef: 'duplicate',
          data: { ...canonical.data, idempotency_key: 'other' },
        },
      ]),
    ).toEqual(['DIVERGENT', 'DIVERGENT']);
  });

  it('requires durable closure and absence of receipts for a no-effect terminal', () => {
    const closed: SignedEvidenceRecord = {
      ...reservation,
      eventId: 'closed',
      eventType: 'INTENT_CLOSED_NO_EFFECT',
      sequence: 2,
    };
    const intent = row('mvp_write_intents', {
      intent_key: intentKey,
      operation: 'mvp.audit.confirm',
      request_hash: requestHash,
      status: 'closed_no_effect',
    });
    expect(assess([intent], [reservation, closed])).toEqual([
      'PRESERVED',
      'PRESERVED',
    ]);
    expect(assess([], [reservation, closed])).toEqual([
      'INCONCLUSIVE',
      'INCONCLUSIVE',
    ]);
    expect(assess([intent, canonical], [reservation, closed])).toEqual([
      'DIVERGENT',
      'DIVERGENT',
    ]);
  });
});
