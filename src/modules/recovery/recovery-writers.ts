import { digestDocument } from './recovery-evidence';

export const REQUIRED_RECOVERY_WRITERS = [
  'POST /accounts',
  'POST /auth/apple',
  'POST /auth/apple/link',
  'POST /auth/apple/unlink',
  'POST /auth/login',
  'POST /auth/logout',
  'POST /auth/password/change',
  'POST /auth/password/change/proof',
  'POST /auth/password/link',
  'POST /auth/password/link/confirm',
  'POST /auth/password/unlink',
  'POST /auth/recovery',
  'POST /auth/recovery/confirm',
  'POST /auth/register',
  'POST /auth/refresh',
  'POST /auth/verification',
  'POST /auth/verification/confirm',
  'POST /auth/verification/email',
  'GET /auth/method-operations/:operationId',
  'POST /transactions',
  'POST /transactions/reserve',
  'POST /mvp/audit-authorizations',
  'POST /mvp/audited-changes',
  'POST /mvp/audited-changes/reserve',
  'POST /mvp/account',
  'POST /mvp/account/reserve',
  'POST /mvp/checks',
  'POST /mvp/checks/reserve',
  'POST /mvp/recoveries',
  'POST /mvp/recoveries/reserve',
  'POST /mvp/transactions',
  'POST /mvp/transactions/reserve',
  'POST /mvp/ofx-imports/reserve',
  'POST /mvp/ofx-imports/confirm',
  'POST /mvp/ofx-imports/receipt',
  'POST /mvp/intents/close',
  'POST /mvp/intents/acknowledge',
  'POST /v1/deletions/reauthentication',
  'POST /v1/deletions',
  'deletions.worker',
  'deletions.status-expiry',
  'authorized direct SQL/job writers',
].sort();

export const REQUIRED_RECOVERY_WRITER_DIGEST = digestDocument(
  REQUIRED_RECOVERY_WRITERS,
);

// Include only writers with PostgreSQL proof of their J/K effect and receipt.
export const INTEGRATED_RECOVERY_WRITERS: readonly string[] = [
  'POST /accounts',
  'POST /auth/apple',
  'POST /auth/apple/link',
  'POST /auth/apple/unlink',
  'POST /auth/login',
  'POST /auth/logout',
  'POST /auth/password/change/proof',
  'POST /auth/password/change',
  'POST /auth/password/link',
  'POST /auth/password/link/confirm',
  'POST /auth/password/unlink',
  'POST /auth/recovery',
  'POST /auth/recovery/confirm',
  'POST /auth/register',
  'POST /auth/refresh',
  'POST /auth/verification',
  'POST /auth/verification/confirm',
  'POST /auth/verification/email',
  'GET /auth/method-operations/:operationId',
  'POST /mvp/account',
  'POST /mvp/account/reserve',
  'POST /mvp/audit-authorizations',
  'POST /mvp/audited-changes',
  'POST /mvp/audited-changes/reserve',
  'POST /mvp/checks',
  'POST /mvp/checks/reserve',
  'POST /mvp/intents/acknowledge',
  'POST /mvp/ofx-imports/reserve',
  'POST /mvp/ofx-imports/confirm',
  'POST /mvp/ofx-imports/receipt',
  'POST /mvp/intents/close',
  'POST /mvp/recoveries',
  'POST /mvp/recoveries/reserve',
  'POST /mvp/transactions',
  'POST /mvp/transactions/reserve',
  'POST /transactions',
  'POST /transactions/reserve',
  'POST /v1/deletions',
  'POST /v1/deletions/reauthentication',
  'deletions.status-expiry',
  'deletions.worker',
];

// The disposable lane excludes Apple and account deletion; both remain disabled there.
export const SYNTHETIC_STAGING_WRITERS = [
  ...INTEGRATED_RECOVERY_WRITERS.filter(
    (writer) =>
      !writer.startsWith('POST /auth/apple') &&
      !writer.startsWith('POST /v1/deletions') &&
      !writer.startsWith('deletions.'),
  ),
  // Contextual receipt recovery records J/K evidence and stays synthetic-only.
  'POST /mvp/audited-changes/receipt',
].sort();

export const SYNTHETIC_STAGING_WRITER_DIGEST = digestDocument(
  SYNTHETIC_STAGING_WRITERS,
);

// Audited-change receipt recovery writes J/K evidence, so it is not a query.
export const SYNTHETIC_STAGING_QUERY_ROUTES = [
  'GET /auth/password/change/:operationId',
  'GET /auth/session',
  'GET /mvp/account',
  'GET /mvp/account/:accountId',
  'GET /mvp/account/:accountId/base-versions',
  'GET /mvp/account/:accountId/checks',
  'GET /mvp/account/:accountId/checks/:checkId',
  'GET /mvp/account/:accountId/checks/:checkId/attributions',
  'GET /mvp/account/:accountId/history',
  'GET /mvp/account/:accountId/history/:movementId/versions',
  'GET /mvp/intents/pending',
  'GET /mvp/ofx-imports/intents',
  'POST /mvp/account-previews',
  'POST /mvp/account/receipt',
  'POST /mvp/audit-previews',
  'POST /mvp/check-previews',
  'POST /mvp/checks/receipt',
  'POST /mvp/recoveries/receipt',
  'POST /mvp/recovery-previews',
  'POST /mvp/ofx-imports/preview',
  'POST /mvp/transactions/receipt',
  'POST /transactions/receipt',
].sort();

export const SYNTHETIC_STAGING_QUERY_DIGEST = digestDocument(
  SYNTHETIC_STAGING_QUERY_ROUTES,
);
