import type { KeyObject } from 'node:crypto';
import {
  canonicalJson,
  comparePostgresLsn,
  digestDocument,
  hmacRecoveryReference,
  keyIdFor,
  signDocument,
  verifyDocument,
  type SignedDocument,
} from './recovery-evidence';

export const RECOVERY_INVENTORY_DATASETS = {
  accounts: ['accounts', 'categories', 'mvp_accounts'],
  financial_effects: [
    'transactions',
    'mvp_ofx_sources',
    'mvp_ofx_identities',
    'mvp_balance_checks',
    'mvp_expense_recoveries',
    'mvp_movement_versions',
    'mvp_check_replacements',
    'mvp_base_versions',
    'mvp_attribution_versions',
    'mvp_check_resolution_events',
    'mvp_check_resolution_state',
  ],
  intents: [
    'mvp_write_intents',
    'mvp_contextual_authorizations',
    'intent_evidence',
  ],
  canonical_receipts: [
    'idempotency_keys',
    'mvp_protected_receipt_anchors',
    'account_creation_receipts',
    'identity_method_receipts',
    'identity_recovery_receipts',
  ],
  deletion_requests: ['account_deletion_requests'],
  tombstones: ['account_deletion_tombstones'],
  identities: [
    'users',
    'auth_identities',
    'identity_email_proofs',
    'identity_password_changes',
  ],
  sessions: ['refresh_sessions'],
  provider_revocations: [
    'provider_revocation_state',
    'provider_revocation_evidence',
  ],
  identity_suppression: ['identity_suppression_evidence'],
} as const;

type InventoryClass = keyof typeof RECOVERY_INVENTORY_DATASETS;
export const REQUIRED_RECOVERY_INVENTORY_CLASSES = Object.keys(
  RECOVERY_INVENTORY_DATASETS,
).sort() as InventoryClass[];

export type InventoryPosition = {
  sourceGeneration: string;
  schemaMarker: string;
  sourcePosition: string;
};

export type InventoryCut = InventoryPosition & {
  environmentId: string;
  restoreId: string;
  schemaChecksum: string;
  evidenceSequence: number;
  evidenceDigest: string;
  referenceKeyId: string;
};

export type InventoryRow = {
  rowRef: string;
  holderRef: string | null;
  digest: string;
  pending: boolean;
};

type InventoryDataset = {
  rows: InventoryRow[];
  count: number;
  digest: string;
};

type InventoryClassContent = {
  datasets: Record<string, InventoryDataset>;
  count: number;
  digest: string;
  holders: Array<{ holderRef: string | null; count: number; digest: string }>;
};

export type RecoveryEventState =
  | 'PRESERVED'
  | 'LEGITIMATELY_REMOVED'
  | 'REJECTED_NO_COMMIT'
  | 'CONFIRMED_LOST'
  | 'INCONCLUSIVE'
  | 'DIVERGENT';

export type RecoveryEventLink = {
  eventId: string;
  eventDigest: string;
  holderRef: string | null;
  state: RecoveryEventState;
  rows: string[];
};

export type SignedRecoveryInventory = SignedDocument & {
  documentVersion: 1;
  cut: InventoryCut;
  side: 'reference' | 'destination';
  observation: InventoryPosition;
  classes: Record<InventoryClass, InventoryClassContent>;
  schemaDigest: string;
  eventLinks: RecoveryEventLink[];
  inventoryDigest: string;
  keyId: string;
};

const sha256 = /^[a-f0-9]{64}$/;
const opaque = /^hmac-sha256:v1:[a-f0-9]{64}$/;
const validLsn = /^[a-f0-9]{1,8}\/[a-f0-9]{1,8}$/i;

export function inventoryReferenceKeyId(key: Buffer): string {
  return hmacRecoveryReference('lenver:inventory:reference-key:v1', key);
}

export function inventoryRow(
  key: Buffer,
  dataset: string,
  id: readonly string[],
  holder: string | null,
  content: unknown,
  pending = false,
): InventoryRow {
  return {
    rowRef: hmacRecoveryReference(
      canonicalJson(['inventory-row:v1', dataset, id]),
      key,
    ),
    holderRef: holder === null ? null : hmacRecoveryReference(holder, key),
    digest: hmacRecoveryReference(
      canonicalJson(['inventory-content:v1', dataset, content]),
      key,
    ),
    pending,
  };
}

function datasetOf(rows: InventoryRow[]): InventoryDataset {
  return { rows, count: rows.length, digest: digestDocument(rows) };
}

function summarize(
  datasets: Record<string, InventoryDataset>,
): InventoryClassContent {
  const byHolder = new Map<
    string | null,
    Array<{ dataset: string; row: InventoryRow }>
  >();
  for (const dataset of Object.keys(datasets).sort()) {
    for (const row of datasets[dataset].rows) {
      const rows = byHolder.get(row.holderRef) ?? [];
      rows.push({ dataset, row });
      byHolder.set(row.holderRef, rows);
    }
  }
  const holders = [...byHolder.keys()].sort().map((holderRef) => {
    const rows = byHolder.get(holderRef)!;
    return { holderRef, count: rows.length, digest: digestDocument(rows) };
  });
  const count = holders.reduce((sum, holder) => sum + holder.count, 0);
  return { datasets, count, holders, digest: digestDocument(datasets) };
}

function buildClasses(rows: ReadonlyMap<string, InventoryRow[]>) {
  const classes = {} as SignedRecoveryInventory['classes'];
  for (const name of REQUIRED_RECOVERY_INVENTORY_CLASSES) {
    const datasets: Record<string, InventoryDataset> = {};
    for (const dataset of RECOVERY_INVENTORY_DATASETS[name]) {
      const entries = rows.get(dataset);
      if (!entries) throw new Error('Recovery inventory dataset is missing');
      const sorted = [...entries].sort((a, b) =>
        a.rowRef.localeCompare(b.rowRef, 'en'),
      );
      const ids = new Set<string>();
      for (const row of sorted) {
        if (
          typeof row.rowRef !== 'string' ||
          !opaque.test(row.rowRef) ||
          typeof row.digest !== 'string' ||
          !opaque.test(row.digest) ||
          (row.holderRef !== null &&
            (typeof row.holderRef !== 'string' ||
              !opaque.test(row.holderRef))) ||
          typeof row.pending !== 'boolean' ||
          ids.has(row.rowRef)
        ) {
          throw new Error('Invalid or duplicate recovery inventory reference');
        }
        ids.add(row.rowRef);
      }
      datasets[dataset] = datasetOf(sorted);
    }
    classes[name] = summarize(datasets);
  }
  return classes;
}

export function signRecoveryInventory(
  input: Pick<
    SignedRecoveryInventory,
    'cut' | 'side' | 'observation' | 'schemaDigest'
  >,
  rows: ReadonlyMap<string, InventoryRow[]>,
  privateKey: KeyObject,
  publicKey: KeyObject,
  eventLinks: RecoveryEventLink[] = [],
): SignedRecoveryInventory {
  const classes = buildClasses(rows);
  const inventory = signDocument(
    {
      ...input,
      documentVersion: 1 as const,
      classes,
      eventLinks,
      inventoryDigest: digestDocument(classes),
      keyId: keyIdFor(publicKey),
    },
    privateKey,
  );
  if (!verifyRecoveryInventory(inventory, publicKey)) {
    throw new Error('Recovery inventory could not be verified');
  }
  return inventory;
}

export function verifyRecoveryInventory(
  inventory: SignedRecoveryInventory,
  publicKey: KeyObject,
): boolean {
  try {
    const { cut, observation, side, classes } = inventory;
    if (
      inventory.documentVersion !== 1 ||
      (side !== 'reference' && side !== 'destination') ||
      inventory.keyId !== keyIdFor(publicKey) ||
      !verifyDocument(inventory, publicKey) ||
      !cut.environmentId ||
      !cut.restoreId ||
      !cut.sourceGeneration ||
      !observation.sourceGeneration ||
      !cut.schemaMarker ||
      cut.schemaMarker !== observation.schemaMarker ||
      !sha256.test(cut.schemaChecksum) ||
      !sha256.test(cut.evidenceDigest) ||
      !sha256.test(inventory.schemaDigest) ||
      !opaque.test(cut.referenceKeyId) ||
      !Number.isSafeInteger(cut.evidenceSequence) ||
      cut.evidenceSequence < 1 ||
      !validLsn.test(cut.sourcePosition) ||
      !validLsn.test(observation.sourcePosition) ||
      (side === 'reference' &&
        (cut.sourceGeneration !== observation.sourceGeneration ||
          comparePostgresLsn(observation.sourcePosition, cut.sourcePosition) <
            0)) ||
      inventory.inventoryDigest !== digestDocument(classes)
    )
      return false;

    const rows = new Map<string, InventoryRow[]>();
    for (const name of REQUIRED_RECOVERY_INVENTORY_CLASSES) {
      for (const dataset of RECOVERY_INVENTORY_DATASETS[name]) {
        rows.set(dataset, classes[name].datasets[dataset].rows);
      }
    }
    const indexed = new Map(
      [...rows.values()].flat().map((row) => [row.rowRef, row]),
    );
    const events = new Set<string>();
    for (const link of inventory.eventLinks) {
      if (
        typeof link.eventId !== 'string' ||
        !link.eventId ||
        !sha256.test(link.eventDigest) ||
        events.has(link.eventId) ||
        (link.holderRef !== null && !opaque.test(link.holderRef)) ||
        !['PRESERVED', 'CONFIRMED_LOST', 'INCONCLUSIVE', 'DIVERGENT'].includes(
          link.state,
        ) ||
        !Array.isArray(link.rows) ||
        new Set(link.rows).size !== link.rows.length ||
        (link.state === 'PRESERVED' &&
          (!link.holderRef || !link.rows.length)) ||
        link.rows.some((ref) => indexed.get(ref)?.holderRef !== link.holderRef)
      )
        return false;
      events.add(link.eventId);
    }
    return digestDocument(buildClasses(rows)) === inventory.inventoryDigest;
  } catch {
    return false;
  }
}
