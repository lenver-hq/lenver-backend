import type { KeyObject } from 'node:crypto';
import { digestDocument } from './recovery-evidence';
import {
  REQUIRED_RECOVERY_INVENTORY_CLASSES,
  verifyRecoveryInventory,
  type InventoryCut,
  type InventoryPosition,
  type SignedRecoveryInventory,
} from './recovery-inventory';
import type { SignedDocument, SignedEvidenceRecord } from './recovery-evidence';

export type RecoveryReconciliationState =
  | 'PRESERVED'
  | 'LEGITIMATELY_REMOVED'
  | 'REJECTED_NO_COMMIT'
  | 'CONFIRMED_LOST'
  | 'INCONCLUSIVE'
  | 'DIVERGENT';

export type RestoredRecoveryState = {
  requestDigest?: string;
  effectDigest?: string;
  receiptDigest?: string;
  revision?: string;
  noEffect?: boolean;
  tombstonePresent?: boolean;
  dataPurged?: boolean;
  sessionsRevoked?: boolean;
  providerRevoked?: boolean;
  identityBlocked?: boolean;
  holderRecreated?: boolean;
  bearerActive?: boolean;
  deletionStatusPresent?: boolean;
};

export type RecoveryReconciliationResult = {
  operationRef: string;
  holderRef?: string;
  state: RecoveryReconciliationState;
  blocked: boolean;
  reason: string;
};

export { REQUIRED_RECOVERY_INVENTORY_CLASSES } from './recovery-inventory';

export type SignedRecoveryReconciliationManifest = SignedDocument & {
  documentVersion: 2;
  decision: 'RECONCILING' | 'RECONCILED';
  environmentId: string;
  restoreId: string;
  sourceGeneration: string;
  schemaMarker: string;
  sourcePosition: string;
  evidenceSequence: number;
  evidenceDigest: string;
  observationDigest: string;
  referenceInventory: SignedRecoveryInventory;
  destinationInventory: SignedRecoveryInventory;
  items: Array<{
    eventId: string;
    operationRef: string;
    holderRef?: string;
    state: RecoveryReconciliationState;
  }>;
  reconciledAt: string;
  keyId: string;
};

type RecoveryItemInput = {
  evidence: SignedEvidenceRecord;
  restored?: RestoredRecoveryState;
  verifiedRecords?: readonly SignedEvidenceRecord[];
  coverageComplete: boolean;
  absenceProven: boolean;
};

export function classifyRecoveryItem(
  input: RecoveryItemInput,
): RecoveryReconciliationResult {
  const { evidence, restored } = input;
  let state: RecoveryReconciliationState;
  let reason: string;

  if (!input.coverageComplete) {
    state = 'INCONCLUSIVE';
    reason = 'Recovery coverage has a gap';
  } else if (evidence.eventType === 'INTENT_RESERVED') {
    const pair = classifyReservedIntent(input);
    state = pair.state;
    reason = pair.reason;
  } else if (evidence.eventType === 'INTENT_CLOSED_NO_EFFECT') {
    if (restored?.effectDigest || restored?.receiptDigest) {
      state = 'DIVERGENT';
      reason =
        'A no-effect terminal conflicts with a restored effect or receipt';
    } else if (restored?.noEffect === true && input.absenceProven) {
      state = 'PRESERVED';
      reason = 'The terminal no-effect result and absence proof match';
    } else {
      state = 'INCONCLUSIVE';
      reason = 'The effect absence is not independently proven';
    }
  } else if (evidence.eventType === 'EFFECT_COMMITTED') {
    const hasPreviousRevision = evidence.previousRevision !== undefined;
    const hasRevision = evidence.revision !== undefined;
    const completeEffect =
      Boolean(evidence.requestDigest) &&
      Boolean(evidence.effectDigest) &&
      Boolean(evidence.receiptDigest) &&
      hasPreviousRevision === hasRevision;
    if (!completeEffect) {
      state = 'INCONCLUSIVE';
      reason = 'The committed effect proof is incomplete';
    } else if (!restored) {
      state = input.absenceProven ? 'CONFIRMED_LOST' : 'INCONCLUSIVE';
      reason = input.absenceProven
        ? 'The covered committed effect is absent from the restored inventory'
        : 'The restored inventory cannot prove the effect is absent';
    } else if (
      evidence.requestDigest !== restored.requestDigest ||
      evidence.effectDigest !== restored.effectDigest ||
      evidence.receiptDigest !== restored.receiptDigest ||
      (hasRevision && evidence.revision !== restored.revision)
    ) {
      state = 'DIVERGENT';
      reason = 'Intent, effect, receipt, or revision does not match';
    } else {
      state = 'PRESERVED';
      reason = 'Intent, effect, receipt, and revision match';
    }
  } else if (
    evidence.eventType === 'DELETION_REQUEST_PREPARED' ||
    evidence.eventType === 'DELETION_IDENTITY_PREPARED'
  ) {
    const identityPreparation =
      evidence.eventType === 'DELETION_IDENTITY_PREPARED';
    const related = relatedDeletionRecords(input);
    const accepted = related.filter(
      (record) => record.eventType === 'DELETION_ACCEPTED',
    );
    const rejected = related.filter(
      (record) => record.eventType === 'DELETION_REJECTED_NO_COMMIT',
    );
    const suppressed = identityPreparation
      ? related.filter(
          (record) =>
            record.eventType === 'IDENTITY_SUPPRESSED' &&
            record.identityRef === evidence.identityRef,
        )
      : [];
    const terminal =
      rejected[0] ?? (identityPreparation ? suppressed[0] : accepted[0]);
    if (
      accepted.length + rejected.length > 1 ||
      suppressed.length > 1 ||
      (rejected.length && suppressed.length) ||
      (terminal && terminal.sequence <= evidence.sequence) ||
      (accepted[0] && accepted[0].sequence <= evidence.sequence) ||
      (accepted[0] &&
        suppressed[0] &&
        suppressed[0].sequence <= accepted[0].sequence)
    ) {
      state = 'DIVERGENT';
      reason = 'The deletion preparation has conflicting terminal evidence';
    } else if (
      evidence.operationRef &&
      evidence.holderRef &&
      evidence.requestDigest &&
      (!identityPreparation || evidence.identityRef) &&
      terminal &&
      (rejected[0] || accepted[0])
    ) {
      ({ state, reason } = classifyRecoveryItem({
        ...input,
        evidence: terminal,
      }));
    } else {
      state = 'INCONCLUSIVE';
      reason = 'The deletion preparation has no verified terminal outcome';
    }
  } else if (evidence.eventType === 'DELETION_REJECTED_NO_COMMIT') {
    if (
      restored?.deletionStatusPresent === true ||
      restored?.tombstonePresent === true
    ) {
      state = 'DIVERGENT';
      reason = 'A rejected deletion conflicts with restored acceptance state';
    } else if (
      restored?.deletionStatusPresent === false &&
      restored.tombstonePresent === false &&
      input.absenceProven
    ) {
      state = 'REJECTED_NO_COMMIT';
      reason = 'The rejection and absence of acceptance state match';
    } else {
      state = 'INCONCLUSIVE';
      reason = 'The absence of deletion acceptance is unverified';
    }
  } else if (
    evidence.eventType === 'DELETION_PURGE_PREPARED' ||
    evidence.eventType === 'DELETION_STATUS_EXPIRY_PREPARED'
  ) {
    const terminalType =
      evidence.eventType === 'DELETION_PURGE_PREPARED'
        ? 'DELETION_DATA_PURGED'
        : 'DELETION_STATUS_EXPIRED';
    const terminals = relatedDeletionRecords(input).filter(
      (record) => record.eventType === terminalType,
    );
    const [terminal] = terminals;
    if (
      terminals.length > 1 ||
      (terminal && terminal.sequence <= evidence.sequence)
    ) {
      state = 'DIVERGENT';
      reason =
        'The deletion worker preparation has conflicting terminal evidence';
    } else if (
      terminal &&
      evidence.operationRef &&
      evidence.holderRef &&
      evidence.requestDigest
    ) {
      ({ state, reason } = classifyRecoveryItem({
        ...input,
        evidence: terminal,
      }));
    } else {
      state = 'INCONCLUSIVE';
      reason =
        'The deletion worker preparation has no verified terminal outcome';
    }
  } else if (evidence.eventType === 'DELETION_PROVIDER_SIMULATED') {
    state = 'INCONCLUSIVE';
    reason = 'A simulated provider step does not prove external revocation';
  } else if (evidence.eventType === 'DELETION_STATUS_EXPIRED') {
    if (
      restored?.holderRecreated === true ||
      restored?.deletionStatusPresent === true ||
      restored?.tombstonePresent === false
    ) {
      state = 'DIVERGENT';
      reason =
        'Expired lookup state or its holder tombstone conflicts with retention';
    } else if (
      restored?.deletionStatusPresent === false &&
      restored.tombstonePresent === true
    ) {
      state = 'LEGITIMATELY_REMOVED';
      reason = 'The expired lookup is absent and its holder tombstone remains';
    } else {
      state = 'INCONCLUSIVE';
      reason = 'Status expiry or retained tombstone is unverified';
    }
  } else if (evidence.eventType === 'DELETION_ACCEPTED') {
    if (!restored) {
      state = 'INCONCLUSIVE';
      reason = 'The restored deletion state is unavailable';
    } else if (
      restored.holderRecreated === true ||
      restored.tombstonePresent === false ||
      restored.sessionsRevoked === false
    ) {
      state = 'DIVERGENT';
      reason = 'The accepted deletion barrier conflicts with restored state';
    } else if (
      restored.tombstonePresent === true &&
      restored.sessionsRevoked === true
    ) {
      state = 'PRESERVED';
      reason = 'The deletion barrier and local session revocation are present';
    } else {
      state = 'INCONCLUSIVE';
      reason = 'The deletion barrier or session revocation is unverified';
    }
  } else if (evidence.eventType === 'DELETION_DATA_PURGED') {
    if (
      restored?.holderRecreated === true ||
      restored?.tombstonePresent === false
    ) {
      state = 'DIVERGENT';
      reason = 'Purged identity suppression conflicts with restored state';
    } else if (
      restored?.dataPurged === true &&
      restored.tombstonePresent === true
    ) {
      state = 'LEGITIMATELY_REMOVED';
      reason = 'Purged data remains absent and its tombstone is present';
    } else {
      state = 'INCONCLUSIVE';
      reason = 'Purge or tombstone state has not been verified';
    }
  } else if (evidence.eventType === 'IDENTITY_SUPPRESSED') {
    if (
      restored?.holderRecreated === true ||
      restored?.identityBlocked === false
    ) {
      state = 'DIVERGENT';
      reason = 'A suppressed identity can authenticate or create a holder';
    } else if (restored?.identityBlocked === true) {
      state = 'PRESERVED';
      reason = 'The pseudonymized identity remains suppressed';
    } else {
      state = 'INCONCLUSIVE';
      reason = 'Identity suppression has not been verified';
    }
  } else if (
    evidence.eventType === 'SESSION_REVOKED' ||
    evidence.eventType === 'PROVIDER_REVOCATION_CONFIRMED'
  ) {
    if (
      restored?.bearerActive === true ||
      (evidence.eventType === 'PROVIDER_REVOCATION_CONFIRMED' &&
        restored?.providerRevoked === false)
    ) {
      state = 'DIVERGENT';
      reason = 'Revoked authority is active after restore';
    } else if (
      restored?.bearerActive === false &&
      (evidence.eventType !== 'PROVIDER_REVOCATION_CONFIRMED' ||
        restored.providerRevoked === true)
    ) {
      state = 'PRESERVED';
      reason = 'Revocation remains effective after restore';
    } else {
      state = 'INCONCLUSIVE';
      reason = 'Revocation has not been verified';
    }
  } else {
    state = 'DIVERGENT';
    reason = 'The recovery event type has no reconciliation rule';
  }

  return {
    operationRef: evidence.operationRef ?? evidence.eventId,
    holderRef: evidence.holderRef,
    state,
    blocked: ![
      'PRESERVED',
      'LEGITIMATELY_REMOVED',
      'REJECTED_NO_COMMIT',
    ].includes(state),
    reason,
  };
}

function relatedDeletionRecords({
  evidence,
  verifiedRecords,
}: RecoveryItemInput) {
  return (
    verifiedRecords?.filter(
      (record) =>
        record.operationRef === evidence.operationRef &&
        record.holderRef === evidence.holderRef &&
        record.requestDigest === evidence.requestDigest,
    ) ?? []
  );
}

function classifyReservedIntent(
  input: RecoveryItemInput,
): Pick<RecoveryReconciliationResult, 'state' | 'reason'> {
  const { evidence, verifiedRecords } = input;
  const related =
    verifiedRecords?.filter(
      (record) =>
        record.holderRef === evidence.holderRef &&
        record.operationRef === evidence.operationRef,
    ) ?? [];
  const intents = related.filter(
    (record) => record.eventType === 'INTENT_RESERVED',
  );
  const terminals = related.filter(
    (record) =>
      record.eventType === 'EFFECT_COMMITTED' ||
      record.eventType === 'INTENT_CLOSED_NO_EFFECT',
  );
  const [intent] = intents;
  const [terminal] = terminals;
  if (
    intents.length > 1 ||
    terminals.length > 1 ||
    (terminal &&
      (terminal.sequence <= evidence.sequence ||
        terminal.requestDigest !== evidence.requestDigest))
  ) {
    return {
      state: 'DIVERGENT',
      reason: 'The intent and terminal are ambiguous or conflicting',
    };
  }
  if (
    !evidence.operationRef ||
    !evidence.holderRef ||
    !evidence.requestDigest ||
    intent?.digest !== evidence.digest ||
    !terminal
  ) {
    return {
      state: 'INCONCLUSIVE',
      reason:
        'A reserved intent has no independently confirmed terminal result',
    };
  }
  return classifyRecoveryItem({ ...input, evidence: terminal });
}

export function reconcileRecoveryInventories(input: {
  reference: SignedRecoveryInventory;
  destination: SignedRecoveryInventory;
  publicKey: KeyObject;
  expectedCut: InventoryCut;
  expectedDestination: InventoryPosition;
}): {
  environmentBlocked: boolean;
  blockedHolders: string[];
  findings: Array<RecoveryReconciliationResult & { dataset?: string }>;
} {
  const {
    reference,
    destination,
    publicKey,
    expectedCut,
    expectedDestination,
  } = input;
  if (
    !verifyRecoveryInventory(reference, publicKey) ||
    !verifyRecoveryInventory(destination, publicKey) ||
    reference.side !== 'reference' ||
    destination.side !== 'destination' ||
    reference.schemaDigest !== destination.schemaDigest ||
    digestDocument(reference.cut) !== digestDocument(expectedCut) ||
    digestDocument(destination.cut) !== digestDocument(expectedCut) ||
    digestDocument(destination.observation) !==
      digestDocument(expectedDestination)
  ) {
    return {
      environmentBlocked: true,
      blockedHolders: [],
      findings: [
        {
          operationRef: 'inventory',
          state: 'INCONCLUSIVE',
          blocked: true,
          reason:
            'Inventory integrity, coverage or provenance could not be verified',
        },
      ],
    };
  }

  const findings: Array<RecoveryReconciliationResult & { dataset: string }> =
    [];
  for (const name of REQUIRED_RECOVERY_INVENTORY_CLASSES) {
    for (const [dataset, source] of Object.entries(
      reference.classes[name].datasets,
    )) {
      const target = new Map(
        destination.classes[name].datasets[dataset].rows.map((row) => [
          row.rowRef,
          row,
        ]),
      );
      for (const row of source.rows) {
        const restored = target.get(row.rowRef);
        target.delete(row.rowRef);
        const state = !restored
          ? row.pending
            ? 'INCONCLUSIVE'
            : 'CONFIRMED_LOST'
          : row.holderRef !== restored.holderRef ||
              row.digest !== restored.digest ||
              row.pending !== restored.pending
            ? 'DIVERGENT'
            : row.pending
              ? 'INCONCLUSIVE'
              : 'PRESERVED';
        if (state === 'PRESERVED') continue;
        findings.push({
          dataset,
          operationRef: row.rowRef,
          holderRef:
            restored && row.holderRef !== restored.holderRef
              ? undefined
              : (row.holderRef ?? undefined),
          state,
          blocked: true,
          reason: !restored
            ? 'Reference row is absent from the destination'
            : state === 'DIVERGENT'
              ? 'Destination row differs from the reference'
              : 'The operation or authority remains inconclusive',
        });
      }
      for (const row of target.values()) {
        findings.push({
          dataset,
          operationRef: row.rowRef,
          holderRef: row.holderRef ?? undefined,
          state: 'DIVERGENT',
          blocked: true,
          reason: 'Destination row has no counterpart at the reference cut',
        });
      }
    }
  }
  return {
    environmentBlocked: findings.some((item) => !item.holderRef),
    blockedHolders: [
      ...new Set(
        findings.flatMap((item) => (item.holderRef ? [item.holderRef] : [])),
      ),
    ].sort(),
    findings,
  };
}

/** Evaluate signed collector results against the exact independently verified J/K prefix. */
export function reconcileRecoveryEventLinks(
  reference: SignedRecoveryInventory,
  destination: SignedRecoveryInventory,
  records: readonly SignedEvidenceRecord[],
): Array<RecoveryReconciliationResult & { eventId: string }> {
  const source = new Map(
    reference.eventLinks.map((link) => [link.eventId, link]),
  );
  const target = new Map(
    destination.eventLinks.map((link) => [link.eventId, link]),
  );
  const expected = records.filter(
    (record) => record.eventType !== 'COVERAGE_SEAL',
  );
  if (source.size !== expected.length || target.size !== expected.length)
    return [
      {
        eventId: 'inventory-coverage',
        operationRef: 'inventory-coverage',
        state: 'INCONCLUSIVE',
        blocked: true,
        reason: 'Event link coverage does not match the verified watermark',
      },
    ];

  return expected.map((record) => {
    const origin = source.get(record.eventId);
    const restored = target.get(record.eventId);
    const holder = record.holderRef ?? null;
    let state: RecoveryReconciliationState;
    const expectedOutcome = (value: RecoveryReconciliationState) =>
      value === 'PRESERVED' ||
      value === 'LEGITIMATELY_REMOVED' ||
      value === 'REJECTED_NO_COMMIT';
    if (
      !origin ||
      !restored ||
      origin.eventDigest !== record.digest ||
      restored.eventDigest !== record.digest ||
      origin.holderRef !== holder ||
      restored.holderRef !== holder
    ) {
      state = 'DIVERGENT';
    } else if (origin.state === 'DIVERGENT' || restored.state === 'DIVERGENT') {
      state = 'DIVERGENT';
    } else if (
      origin.state === 'REJECTED_NO_COMMIT' &&
      restored.state === 'REJECTED_NO_COMMIT'
    ) {
      state = 'REJECTED_NO_COMMIT';
    } else if (
      expectedOutcome(origin.state) &&
      restored.state === 'LEGITIMATELY_REMOVED'
    ) {
      state = 'LEGITIMATELY_REMOVED';
    } else if (
      origin.state === 'LEGITIMATELY_REMOVED' &&
      restored.state === 'LEGITIMATELY_REMOVED'
    ) {
      state = 'LEGITIMATELY_REMOVED';
    } else if (origin.state !== 'PRESERVED') {
      state = 'INCONCLUSIVE';
    } else {
      state = restored.state;
    }
    return {
      eventId: record.eventId,
      operationRef: record.operationRef ?? record.eventId,
      holderRef: record.holderRef,
      state,
      blocked: !expectedOutcome(state),
      reason:
        state === 'PRESERVED'
          ? 'Both snapshots independently match the event'
          : 'The verified event lacks a compatible link in both snapshots',
    };
  });
}
