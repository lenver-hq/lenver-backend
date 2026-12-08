import type { SignedDocument, SignedEvidenceRecord } from './recovery-evidence';

export type RecoveryReconciliationState =
  'PRESERVED' | 'CONFIRMED_LOST' | 'INCONCLUSIVE' | 'DIVERGENT';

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

export const REQUIRED_RECOVERY_INVENTORY_CLASSES = [
  'accounts',
  'financial_effects',
  'intents',
  'canonical_receipts',
  'deletion_requests',
  'tombstones',
  'identities',
  'sessions',
  'provider_revocations',
  'identity_suppression',
].sort();

export type SignedRecoveryReconciliationManifest = SignedDocument & {
  documentVersion: 1;
  decision: 'RECONCILED';
  environmentId: string;
  restoreId: string;
  sourceGeneration: string;
  schemaMarker: string;
  sourcePosition: string;
  evidenceSequence: number;
  evidenceDigest: string;
  observationDigest: string;
  inventoryClasses: string[];
  inventoryDigest: string;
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
      state = 'PRESERVED';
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
      state = 'PRESERVED';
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
      state = 'PRESERVED';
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
    blocked: state !== 'PRESERVED',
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
