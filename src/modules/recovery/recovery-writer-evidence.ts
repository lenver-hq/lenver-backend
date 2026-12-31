import {
  appleDeletionTerminalSteps,
  type AppleDeletionTerminalEvent,
} from './deletion-provider-evidence';
import { REQUIRED_RECOVERY_WRITER_DIGEST } from './recovery-writers';
import { recoveryEpochContext } from '../../common/database/recovery-epoch-context';
import {
  ConflictException,
  ForbiddenException,
  Injectable,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import { createHash, createHmac, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import type { PoolClient } from 'pg';
import {
  type RecoveryEvidenceStore,
  RecoveryEvidenceError,
  canonicalJson,
  comparePostgresLsn,
  hmacRecoveryReference,
  verifiedIdentityReference,
  type RecoveryEvidenceInput,
  type VerifiedRecoveryHead,
  type SignedEvidenceRecord,
} from './recovery-evidence';
import type { PostgresRecoveryProvenance } from './recovery-postgres-observer';
import { assertPortfolioConfiguration, portfolioStagingRequested } from './portfolio-staging-config';

type RecoveryWriterEvidenceOptions = {
  store: RecoveryEvidenceStore;
  provenance: (client?: PoolClient) => Promise<PostgresRecoveryProvenance>;
  receiptExists?: (
    holderId: string,
    key: string,
    requestHash: string,
    client?: PoolClient,
    operation?: string,
  ) => Promise<boolean>;
  referenceKey: Buffer;
  deletionWorkerKey?: Buffer;
  financialWriterKey?: Buffer;
};

type WriterEvent = Omit<
  RecoveryEvidenceInput,
  keyof PostgresRecoveryProvenance
>;

type IdentityReferenceInput = {
  method: 'password' | 'apple';
  value: string;
};

type DeletionEvent =
  | 'DELETION_REQUEST_PREPARED'
  | 'DELETION_REJECTED_NO_COMMIT'
  | 'DELETION_IDENTITY_PREPARED'
  | 'DELETION_ACCEPTED'
  | 'SESSION_REVOKED'
  | 'IDENTITY_SUPPRESSED'
  | 'DELETION_PURGE_PREPARED'
  | 'DELETION_DATA_PURGED'
  | 'DELETION_PROVIDER_SIMULATED'
  | 'DELETION_APPLE_PREPARED'
  | AppleDeletionTerminalEvent
  | 'DELETION_STATUS_EXPIRY_PREPARED'
  | 'DELETION_STATUS_EXPIRED';
const deletionWorkerEvents = {
  purge: 'DELETION_PURGE_PREPARED',
  defer_deadlock: 'DELETION_PURGE_PREPARED',
  defer_unavailable: 'DELETION_PURGE_PREPARED',
  confirm_purge: 'DELETION_DATA_PURGED',
  expire: 'DELETION_STATUS_EXPIRY_PREPARED',
  confirm_expiry: 'DELETION_STATUS_EXPIRED',
  apple_claim: 'DELETION_APPLE_PREPARED',
  apple_temporary_failure: 'DELETION_APPLE_PREPARED',
  apple_indeterminate: 'DELETION_APPLE_PREPARED',
  ...appleDeletionTerminalSteps,
} as const;

export type DeletionWorkerStep = keyof typeof deletionWorkerEvents;

const needsProvenance = new Error(
  'Recovery provenance is needed before append',
);
const keyedOperations = [
  'mvp.audit.confirm',
  'mvp.account.open',
  'mvp.check.confirm',
  'mvp.recovery.confirm',
  'mvp.transactions.register',
  'mvp.ofx.confirm',
  'transactions.create',
  'auth.logout',
  'auth.password_change',
];

@Injectable()
export class RecoveryWriterEvidenceService {
  constructor(private readonly options?: RecoveryWriterEvidenceOptions) {}

  operationReference(operation: string, value: unknown): string {
    const { referenceKey } = this.requireOptions();
    if (!/^[a-z][a-z0-9._-]{0,63}$/.test(operation)) throw inconclusive();
    const digest = hmacRecoveryReference(canonicalJson(value), referenceKey)
      .split(':')
      .at(-1);
    if (!digest) throw inconclusive();
    return `${operation}:${digest}`;
  }

  async lockDeletionIdentityReferences(
    client: PoolClient,
    identities: readonly IdentityReferenceInput[],
  ): Promise<string[]> {
    const { referenceKey } = this.requireOptions();
    const refs = Array.from(
      new Set(
        identities.map(({ method, value }) =>
          verifiedIdentityReference(method, value, referenceKey),
        ),
      ),
    ).sort();
    for (const ref of refs) {
      await client.query(
        'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
        [ref],
      );
    }
    return refs;
  }

  async assertIdentityNotSuppressed(
    client: PoolClient,
    identities: readonly IdentityReferenceInput[],
  ): Promise<void> {
    if (!identities.length) return;
    const refs = await this.lockDeletionIdentityReferences(client, identities);
    const { store } = this.requireOptions();
    const records = await this.run(() => store.readVerifiedRecords());
    const epoch = recoveryEpochContext.getStore();
    if (epoch && !epoch.localStaging)
      this.requireEpochSeal(records, epoch.evidenceDigest);
    const accepted = new Set(
      records
        .filter((record) => record.eventType === 'DELETION_ACCEPTED')
        .map((record) => record.operationRef),
    );
    const rejected = new Set(
      records
        .filter((record) => record.eventType === 'DELETION_REJECTED_NO_COMMIT')
        .map((record) => record.operationRef),
    );
    // The aggregate preparation digest cannot identify omitted references, so unresolved work fails closed globally.
    if (
      records.some(
        (record) =>
          record.eventType === 'DELETION_REQUEST_PREPARED' &&
          !accepted.has(record.operationRef) &&
          !rejected.has(record.operationRef),
      )
    )
      throw new ForbiddenException('Identity unavailable');
    const prepared = records.filter(
      (record) =>
        record.eventType === 'DELETION_IDENTITY_PREPARED' &&
        record.identityRef &&
        refs.includes(record.identityRef),
    );
    const suppression = new Map<string, number>();
    for (const record of records) {
      const ref = record.identityRef;
      if (!ref || !refs.includes(ref)) continue;
      const key = `${record.operationRef}:${ref}`;
      if (record.eventType === 'IDENTITY_SUPPRESSION_RELEASED')
        suppression.delete(key);
      if (
        record.eventType === 'IDENTITY_SUPPRESSED' &&
        record.suppressionUntil
      ) {
        suppression.set(
          key,
          Math.max(
            suppression.get(key) ?? 0,
            Date.parse(record.suppressionUntil),
          ),
        );
      }
    }
    if (
      prepared.some((record) => {
        if (rejected.has(record.operationRef)) return false;
        return (
          !accepted.has(record.operationRef) ||
          !suppression.has(`${record.operationRef}:${record.identityRef}`)
        );
      })
    )
      throw new ForbiddenException('Identity unavailable');
    if (
      Array.from(suppression.values()).some(
        (expiresAt) => expiresAt > Date.now(),
      )
    )
      throw new ForbiddenException('Identity unavailable');
  }

  async assertHolderNotSuppressed(
    client: PoolClient,
    holderId: string,
    familyId: string,
    authMethod: 'password' | 'apple',
  ): Promise<void> {
    try {
      const { rows } = await client.query<IdentityReferenceInput>(
        'SELECT method, value FROM public.lenver_identity_suppression_refs($1, $2, $3)',
        [holderId, familyId, authMethod],
      );
      await this.assertIdentityNotSuppressed(client, rows);
    } catch (error) {
      if (
        typeof error === 'object' &&
        error !== null &&
        'constraint' in error &&
        error.constraint === 'lenver_identity_session_required'
      )
        throw new UnauthorizedException();
      throw error;
    }
  }

  async assertRecoveryEpochEvidence(evidenceDigest: string): Promise<void> {
    const { store } = this.requireOptions();
    const records = await this.run(() => store.readVerifiedRecords());
    this.requireEpochSeal(records, evidenceDigest);
  }

  private requireEpochSeal(
    records: readonly SignedEvidenceRecord[],
    digest: string,
  ) {
    if (
      !records.some(
        (record) =>
          record.digest === digest &&
          record.eventType === 'COVERAGE_SEAL' &&
          record.writerCoverageDigest === REQUIRED_RECOVERY_WRITER_DIGEST,
      )
    )
      throw inconclusive();
  }

  async isDeletionStatusExpired(holderId: string): Promise<boolean> {
    return this.run(async () => {
      const { store, referenceKey } = this.requireOptions();
      const holderRef = hmacRecoveryReference(holderId, referenceKey);
      return (await store.readVerifiedRecordsWithoutAppendLock()).some(
        (record) =>
          record.holderRef === holderRef &&
          (record.eventType === 'DELETION_STATUS_EXPIRY_PREPARED' ||
            record.eventType === 'DELETION_STATUS_EXPIRED'),
      );
    });
  }

  async readDeletionEvents(
    operationRef: string,
    holderId: string,
    requestHash: string,
  ): Promise<SignedEvidenceRecord[]> {
    return this.run(async () => {
      const { store, referenceKey } = this.requireOptions();
      const holderRef = hmacRecoveryReference(holderId, referenceKey);
      const requestDigest = hmacRecoveryReference(requestHash, referenceKey);
      const related = (await store.readVerifiedRecords()).filter(
        (record) => record.operationRef === operationRef,
      );
      if (
        related.some(
          (record) =>
            record.holderRef !== holderRef ||
            record.requestDigest !== requestDigest,
        )
      )
        throw inconclusive();
      return related;
    });
  }

  async authorizeDeletionWorkerStep(
    binding: string,
    requestId: string,
    holderId: string,
    step: DeletionWorkerStep,
    terminalAt?: string,
  ): Promise<{ expires: number; digest: string; mac: Buffer }> {
    const { deletionWorkerKey, provenance } = this.requireOptions();
    const appleStep = step.startsWith('apple_');
    const appleTerminalStep = Object.hasOwn(appleDeletionTerminalSteps, step);
    const expiryStep = step === 'expire' || step === 'confirm_expiry';
    if (deletionWorkerKey?.length !== 32 || expiryStep !== Boolean(terminalAt))
      throw inconclusive();

    const acceptance = await this.readDeletionEvents(
      this.operationReference('deletions.accept', [holderId, requestId]),
      holderId,
      JSON.stringify(['delete_account', requestId]),
    );
    const records = terminalAt
      ? await this.readDeletionEvents(
          this.operationReference('deletions.status_expiry', [
            holderId,
            requestId,
            terminalAt,
          ]),
          holderId,
          JSON.stringify(['delete_status_expiry', requestId, terminalAt]),
        )
      : acceptance;
    const source = await provenance();
    const epoch = recoveryEpochContext.getStore();
    const { store } = this.requireOptions();
    const sealed = await store.readVerifiedRecords();
    if (!epoch) throw inconclusive();
    if (!epoch.localStaging && (
      !Number.isSafeInteger(epoch.sealSequence) ||
      epoch.sealSequence! < 1 ||
      sealed[epoch.sealSequence! - 1]?.digest !== epoch.evidenceDigest ||
      sealed[epoch.sealSequence! - 1]?.eventType !== 'COVERAGE_SEAL'
    ))
      throw inconclusive();
    if (!epoch.localStaging)
      this.requireEpochSeal(
        sealed.slice(0, epoch.sealSequence),
        epoch.evidenceDigest,
      );
    const currentLineage = (record: SignedEvidenceRecord) =>
      record.sourceGeneration === source.sourceGeneration &&
      record.schemaMarker === source.schemaMarker &&
      comparePostgresLsn(source.sourcePosition, record.sourcePosition) >= 0;
    const sealedPrefix = (record: SignedEvidenceRecord) =>
      !epoch.localStaging && record.sequence <= epoch.sealSequence! &&
      sealed[record.sequence - 1]?.digest === record.digest;
    const trustedForStep = (record: SignedEvidenceRecord) =>
      sealedPrefix(record) || currentLineage(record);
    const required = [
      ...[
        'DELETION_REQUEST_PREPARED',
        'DELETION_ACCEPTED',
        'SESSION_REVOKED',
      ].map((kind) => acceptance.find((record) => record.eventType === kind)),
      ...(expiryStep || appleStep || step === 'confirm_purge'
        ? [
            acceptance.find(
              (record) => record.eventType === 'DELETION_PURGE_PREPARED',
            ),
          ]
        : []),
      ...(expiryStep || appleStep
        ? [
            acceptance.find(
              (record) => record.eventType === 'DELETION_DATA_PURGED',
            ),
          ]
        : []),
      ...(appleTerminalStep
        ? [
            acceptance.find(
              (record) => record.eventType === 'DELETION_APPLE_PREPARED',
            ),
          ]
        : []),
      ...(step === 'confirm_expiry'
        ? [
            records.find(
              (record) =>
                record.eventType === 'DELETION_STATUS_EXPIRY_PREPARED',
            ),
          ]
        : []),
      records.find((record) => record.eventType === deletionWorkerEvents[step]),
    ];
    let previousSequence = 0;
    for (const record of required) {
      if (
        !record ||
        record.sequence <= previousSequence ||
        !trustedForStep(record)
      )
        throw inconclusive();
      previousSequence = record.sequence;
    }
    const preparedIdentities = acceptance.filter(
      (record) => record.eventType === 'DELETION_IDENTITY_PREPARED',
    );
    if (
      preparedIdentities.some(
        (prepared) =>
          !acceptance.some(
            (record) =>
              record.eventType === 'IDENTITY_SUPPRESSED' &&
              record.identityRef === prepared.identityRef &&
              record.sequence > prepared.sequence &&
              trustedForStep(record),
          ),
      )
    )
      throw inconclusive();

    const evidence = required.at(-1);
    if (
      !evidence ||
      acceptance.some(
        (record) => record.eventType === 'DELETION_REJECTED_NO_COMMIT',
      )
    )
      throw inconclusive();

    const digest = evidence.digest;
    const expires = Date.now() + 15_000;
    const mac = createHmac('sha256', deletionWorkerKey)
      .update(
        [
          'lenver-deletion-worker-v1',
          binding,
          requestId,
          holderId,
          step,
          terminalAt ? Date.parse(terminalAt) : '',
          expires,
          digest,
        ].join('|'),
      )
      .digest();
    return { expires, digest, mac };
  }

  async authorizeFinancialMutation(
    client: PoolClient,
    operationRef: string,
    holderId: string,
    requestHash: string,
    terms: unknown,
    familyId?: string,
    authMethod?: string,
    evidenceTerms = requestHash,
  ): Promise<{ termsDigest: string; expires: number; mac: Buffer }> {
    return this.run(async () => {
      const { referenceKey, provenance, store } = this.requireOptions();
      const holderRef = hmacRecoveryReference(holderId, referenceKey);
      const requestDigest = hmacRecoveryReference(evidenceTerms, referenceKey);
      const records = await store.readVerifiedRecords();
      const { related, intent, effect, closed, keyConflict } = this.events(
        records,
        operationRef,
        holderRef,
      );
      const source = await provenance(client);
      if (
        !intent ||
        related.length !== 1 ||
        effect ||
        closed ||
        keyConflict ||
        intent.requestDigest !== requestDigest ||
        intent.sourceGeneration !== source.sourceGeneration ||
        intent.schemaMarker !== source.schemaMarker ||
        comparePostgresLsn(source.sourcePosition, intent.sourcePosition) < 0
      )
        throw inconclusive();

      return this.signWriterAttestation(
        client,
        operationRef,
        holderId,
        requestHash,
        terms,
        familyId,
        authMethod,
      );
    });
  }

  async authorizeHistoricalIntentBinding(
    client: PoolClient,
    operationRef: string,
    holderId: string,
    requestHash: string,
    terms: readonly [string, string | null, string[], object, string],
    familyId: string,
    authMethod: string,
  ) {
    // SQL independently checks the canonical receipt before binding this projection.
    return this.run(() =>
      this.signWriterAttestation(
        client,
        operationRef,
        holderId,
        requestHash,
        terms,
        familyId,
        authMethod,
      ),
    );
  }

  async authorizeIdentityMutation(
    client: PoolClient,
    operationRef: string,
    holderId: string,
    requestRef: string,
    terms: unknown,
  ) {
    const requestHash = createHash('sha256').update(requestRef).digest('hex');
    return this.authorizeFinancialMutation(
      client,
      operationRef,
      holderId,
      requestHash,
      ['identity', terms],
      '00000000-0000-0000-0000-000000000000',
      'password',
      requestRef,
    );
  }

  async applyFinanceCommand<T>(
    client: PoolClient,
    principal: { familyId?: string; authMethod?: string } | undefined,
    operationRef: string,
    holderId: string,
    requestHash: string,
    ...[command, args]:
      | ['account', [id: string, name: string, currency: string]]
      | ['personal_account', [id: string]]
      | [
          'opening',
          [
            accountId: string,
            baseMinor: string,
            coverageStart: string,
            zone: string,
          ],
        ]
      | [
          'check',
          [
            id: string,
            accountId: string,
            observedMinor: string,
            referenceAt: string,
            revision: string,
          ],
        ]
      | [
          'recovery',
          [
            id: string,
            accountId: string,
            checkId: string,
            transactionId: string,
            action: string,
            declaration: object,
            evidence: string,
            externalSource: string | null,
            externalReference: string | null,
            revision: string,
          ],
        ]
      | [
          'refine_occurrence',
          [
            id: string,
            accountId: string,
            transactionId: string,
            revision: string,
            reason: string,
            occurredAt: string | null,
          ],
        ]
      | [
          'attribution',
          [
            id: string,
            accountId: string,
            recoveryId: string,
            revision: string,
            reason: string,
            action: string,
            evidence: string | null,
          ],
        ]
      | ['receipt', [id: string, response: object]]
  ) {
    const { familyId, authMethod } = principal ?? {};
    const attestation = await this.authorizeFinancialMutation(
      client,
      operationRef,
      holderId,
      requestHash,
      ['finance', command, args],
      familyId,
      authMethod,
    );
    const result = await client.query<{ value: T }>(
      'SELECT public.apply_attested_finance_command($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS value',
      [
        operationRef,
        holderId,
        requestHash,
        command,
        JSON.stringify(args),
        familyId,
        authMethod,
        attestation.termsDigest,
        attestation.expires,
        attestation.mac,
      ],
    );
    return {
      rowCount: result.rowCount,
      rows: result.rows.map(({ value }) => value),
    };
  }

  async issueContextualProof(
    client: PoolClient,
    proof: {
      operationRef: string;
      id: string;
      holderId: string;
      familyId: string;
      method: string;
      intentId: string;
      revision: string;
      requestHash: string;
      terms: object;
      deadline: number;
      evidenceTerms?: string;
    },
  ): Promise<void> {
    const {
      operationRef,
      id,
      holderId,
      familyId,
      method,
      intentId,
      revision,
      requestHash,
      terms,
      deadline,
      evidenceTerms,
    } = proof;
    const attestation = await this.authorizeFinancialMutation(
      client,
      operationRef,
      holderId,
      requestHash,
      [id, intentId, revision, terms, deadline],
      familyId,
      method,
      evidenceTerms,
    );
    await client.query(
      'SELECT public.issue_attested_contextual_proof($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)',
      [
        operationRef,
        id,
        holderId,
        familyId,
        method,
        intentId,
        revision,
        requestHash,
        JSON.stringify(terms),
        deadline,
        attestation.termsDigest,
        attestation.expires,
        attestation.mac,
      ],
    );
  }

  async authorizeDeletionAcceptance(
    client: PoolClient,
    context: { operationRef: string; holderId: string; requestHash: string },
    refs: string[],
    requestId: string,
    proofHash: string,
    proofId: string,
    lookupHash: string,
    familyId: string,
    authMethod: string,
  ) {
    return this.run(async () => {
      const { referenceKey, provenance } = this.requireOptions();
      const records = await this.readDeletionEvents(
        context.operationRef,
        context.holderId,
        context.requestHash,
      );
      const prepared = records[0];
      const source = await provenance(client);
      const preparedRefs = records.slice(1);
      if (
        prepared?.eventType !== 'DELETION_REQUEST_PREPARED' ||
        prepared.effectDigest !==
          hmacRecoveryReference(canonicalJson(refs), referenceKey) ||
        preparedRefs.length !== refs.length ||
        refs.some(
          (ref) =>
            !preparedRefs.some(
              (record) =>
                record.eventType === 'DELETION_IDENTITY_PREPARED' &&
                record.identityRef === ref,
            ),
        ) ||
        records.some(
          (record) =>
            record.sourceGeneration !== source.sourceGeneration ||
            record.schemaMarker !== source.schemaMarker ||
            comparePostgresLsn(source.sourcePosition, record.sourcePosition) <
              0,
        )
      )
        throw inconclusive();
      return this.signWriterAttestation(
        client,
        `deletions.accept:${requestId}`,
        context.holderId,
        proofHash,
        [proofId, lookupHash],
        familyId,
        authMethod,
      );
    });
  }

  private async signWriterAttestation(
    client: PoolClient,
    operationRef: string,
    holderId: string,
    requestHash: string,
    terms: unknown,
    familyId?: string,
    authMethod?: string,
  ) {
    const { financialWriterKey } = this.requireOptions();
    if (financialWriterKey?.length !== 32) throw inconclusive();
    const {
      rows: [binding],
    } = await client.query<{
      binding: string;
      termsDigest: string;
      serverNowMs: string;
    }>(
      `SELECT concat_ws('|', current_database(),
          extract(epoch FROM pg_postmaster_start_time())::text,
          pg_backend_pid(), pg_current_xact_id()) AS binding,
        floor(extract(epoch FROM clock_timestamp()) * 1000)::pg_catalog.int8::text AS "serverNowMs",
        encode(public.digest(convert_to(jsonb_build_array(
          $1::text, $2::uuid, $3::text, $4::jsonb, $5::uuid, $6::text
        )::text, 'UTF8'), 'sha256'), 'hex') AS "termsDigest"`,
      [
        operationRef,
        holderId,
        requestHash,
        JSON.stringify(terms),
        familyId ?? null,
        authMethod ?? null,
      ],
    );
    const serverNowMs = Number(binding.serverNowMs);
    if (!Number.isSafeInteger(serverNowMs)) throw inconclusive();
    const expires = serverNowMs + 15_000;
    const signedMessage = [
      'lenver-financial-writer-v1',
      binding.binding,
      operationRef,
      holderId,
      requestHash,
      familyId ?? '',
      authMethod ?? '',
      binding.termsDigest,
      expires,
    ].join('|');
    const mac = createHmac('sha256', financialWriterKey)
      .update(signedMessage)
      .digest();
    return { termsDigest: binding.termsDigest, expires, mac };
  }

  async recordDeletionEvent(
    input: {
      eventType: DeletionEvent;
      operationRef: string;
      holderId: string;
      requestHash: string;
      identityRef?: string;
      suppressionUntil?: string;
      effect?: unknown;
    },
    client?: PoolClient,
  ): Promise<void> {
    await this.run(async () => {
      const { referenceKey } = this.requireOptions();
      const {
        eventType,
        operationRef,
        holderId,
        requestHash,
        identityRef,
        suppressionUntil,
        effect,
      } = input;
      const holderRef = hmacRecoveryReference(holderId, referenceKey);
      const requestDigest = hmacRecoveryReference(requestHash, referenceKey);
      const effectDigest =
        effect === undefined
          ? undefined
          : hmacRecoveryReference(canonicalJson(effect), referenceKey);
      const head = await this.appendWithCurrentProvenance((records) => {
        const related = records.filter(
          (record) => record.operationRef === operationRef,
        );
        if (
          related.some(
            (record) =>
              record.holderRef !== holderRef ||
              record.requestDigest !== requestDigest,
          )
        )
          throw inconclusive();
        const existing = related.filter(
          (record) =>
            record.eventType === eventType &&
            record.identityRef === identityRef,
        );
        if (existing.length > 1) throw inconclusive();
        if (existing.length) {
          if (
            existing[0].effectDigest !== effectDigest ||
            existing[0].suppressionUntil !== suppressionUntil
          )
            throw inconclusive();
          return;
        }
        return {
          eventId: randomUUID(),
          eventType,
          occurredAt: new Date().toISOString(),
          operationRef,
          holderRef,
          requestDigest,
          effectDigest,
          identityRef,
          suppressionUntil,
        };
      }, client);
      if (!head) throw inconclusive();
    });
  }

  async reserveWithoutReceipt(
    operationRef: string,
    holderId: string,
    requestHash: string,
    client?: PoolClient,
  ) {
    return this.run(async () => {
      const { referenceKey } = this.requireOptions();
      const holderRef = hmacRecoveryReference(holderId, referenceKey);
      const requestDigest = hmacRecoveryReference(requestHash, referenceKey);
      await this.appendWithCurrentProvenance((records) => {
        const { related, intent, effect, closed, keyConflict, equivalent } =
          this.events(records, operationRef, holderRef);
        if (
          keyConflict ||
          related.some((record) => record.requestDigest !== requestDigest)
        ) {
          throw new ConflictException({ code: 'IDEMPOTENCY_CONFLICT' });
        }
        if (closed)
          throw new ConflictException({ code: 'INTENT_CLOSED_NO_EFFECT' });
        if (intent) return;
        if (effect || related.length > 0) throw inconclusive();
        if (equivalent(requestDigest))
          throw new ConflictException({ code: 'EQUIVALENT_INTENT_PENDING' });
        return {
          eventId: randomUUID(),
          eventType: 'INTENT_RESERVED',
          occurredAt: new Date().toISOString(),
          operationRef,
          holderRef,
          requestDigest,
        };
      }, client);
    });
  }

  async reserve(
    operationRef: string,
    holderId: string,
    requestHash: string,
    existingReceipt = false,
    client?: PoolClient,
  ): Promise<boolean> {
    return this.run(async () => {
      const { referenceKey, receiptExists } = this.requireOptions();
      const holderRef = hmacRecoveryReference(holderId, referenceKey);
      const requestDigest = hmacRecoveryReference(requestHash, referenceKey);
      let covered = true;
      const appendReservation = async (hasReceipt: boolean) => {
        await this.appendWithCurrentProvenance((records) => {
          const { related, intent, effect, closed, keyConflict, equivalent } =
            this.events(records, operationRef, holderRef);
          if (
            keyConflict ||
            related.some((record) => record.requestDigest !== requestDigest)
          ) {
            throw new ConflictException({ code: 'IDEMPOTENCY_CONFLICT' });
          }
          if (closed)
            throw new ConflictException({ code: 'INTENT_CLOSED_NO_EFFECT' });
          if (effect && !hasReceipt) {
            needsReceiptCheck = true;
            return;
          }
          if (intent) return;
          if (hasReceipt) {
            if (related.length > 0) throw inconclusive();
            covered = false;
            return;
          }
          if (equivalent(requestDigest)) {
            throw new ConflictException({ code: 'EQUIVALENT_INTENT_PENDING' });
          }
          return {
            eventId: randomUUID(),
            eventType: 'INTENT_RESERVED',
            occurredAt: new Date().toISOString(),
            operationRef,
            holderRef,
            requestDigest,
          };
        }, client);
      };
      let needsReceiptCheck = false;
      await appendReservation(existingReceipt);
      if (needsReceiptCheck) {
        const separator = operationRef.indexOf(':');
        const operation = operationRef.slice(0, separator);
        const key = operationRef.slice(separator + 1);
        if (
          separator < 0 ||
          !keyedOperations.includes(operation) ||
          !receiptExists ||
          !(await receiptExists(holderId, key, requestHash, client, operation))
        ) {
          throw inconclusive();
        }
        await appendReservation(true);
      }
      return covered;
    });
  }

  async confirm(
    operationRef: string,
    holderId: string,
    requestHash: string,
    effect: unknown,
    receipt: unknown,
    revision?: { previousRevision: string; revision: string },
  ): Promise<VerifiedRecoveryHead> {
    return this.run(async () => {
      const { referenceKey } = this.requireOptions();
      const holderRef = hmacRecoveryReference(holderId, referenceKey);
      const requestDigest = hmacRecoveryReference(requestHash, referenceKey);
      const effectDigest = hmacRecoveryReference(
        canonicalJson(effect),
        referenceKey,
      );
      const receiptDigest = hmacRecoveryReference(
        canonicalJson(receipt),
        referenceKey,
      );
      const head = await this.appendWithCurrentProvenance((records) => {
        const {
          intent,
          effect: existing,
          closed,
          keyConflict,
        } = this.events(records, operationRef, holderRef);
        if (keyConflict || closed || intent?.requestDigest !== requestDigest)
          throw inconclusive();
        if (existing) {
          if (
            existing.requestDigest !== requestDigest ||
            existing.effectDigest !== effectDigest ||
            existing.receiptDigest !== receiptDigest ||
            existing.previousRevision !== revision?.previousRevision ||
            existing.revision !== revision?.revision
          ) {
            throw inconclusive();
          }
          return;
        }
        return {
          eventId: randomUUID(),
          eventType: 'EFFECT_COMMITTED',
          occurredAt: new Date().toISOString(),
          operationRef,
          holderRef,
          requestDigest,
          effectDigest,
          receiptDigest,
          ...revision,
        };
      });
      if (!head) throw inconclusive();
      return head;
    });
  }

  async hasEffect(operationRef: string, holderId: string, requestHash: string) {
    return this.run(async () => {
      const { referenceKey, store } = this.requireOptions();
      const holderRef = hmacRecoveryReference(holderId, referenceKey);
      const requestDigest = hmacRecoveryReference(requestHash, referenceKey);
      const records = await store.readVerifiedRecords();
      const { effect } = this.events(records, operationRef, holderRef);
      if (effect && effect.requestDigest !== requestDigest)
        throw inconclusive();
      return Boolean(effect);
    });
  }

  async closeNoEffectForKey(holderId: string, key: string) {
    return this.run(async () => {
      const { referenceKey } = this.requireOptions();
      const holderRef = hmacRecoveryReference(holderId, referenceKey);
      await this.appendWithCurrentProvenance((records) => {
        const candidates = records.filter((record) => {
          if (
            record.holderRef !== holderRef ||
            record.eventType !== 'INTENT_RESERVED' ||
            !record.operationRef
          )
            return false;
          const separator = record.operationRef.indexOf(':');
          return (
            separator > 0 &&
            keyedOperations.includes(record.operationRef.slice(0, separator)) &&
            record.operationRef.slice(separator + 1) === key.toLowerCase()
          );
        });
        const [intent] = candidates;
        if (
          candidates.length !== 1 ||
          !intent.operationRef ||
          !intent.requestDigest
        )
          throw inconclusive();
        const { related, effect, closed } = this.events(
          records,
          intent.operationRef,
          holderRef,
        );
        if (related.length !== 1 && (!closed || related.length !== 2))
          throw inconclusive();
        if (effect) throw inconclusive();
        if (closed) return;
        return {
          eventId: randomUUID(),
          eventType: 'INTENT_CLOSED_NO_EFFECT',
          occurredAt: new Date().toISOString(),
          operationRef: intent.operationRef,
          holderRef,
          requestDigest: intent.requestDigest,
        };
      });
    });
  }

  private events(
    records: readonly SignedEvidenceRecord[],
    operationRef: string,
    holderRef: string,
  ) {
    const [operation] = operationRef.split(':', 1);
    const prefix = `${operation}:`;
    const key = operationRef.slice(prefix.length);
    const keyed = keyedOperations.includes(operation);
    const holderRecords = records.filter(
      (record) => record.holderRef === holderRef,
    );
    const related = holderRecords.filter(
      (record) => record.operationRef === operationRef,
    );
    // PostgreSQL uses one intent/receipt key namespace per holder across these operations.
    const siblingRefs = keyed
      ? keyedOperations
          .filter((other) => other !== operation)
          .map((other) => `${other}:${key}`)
      : [];
    const keyConflict = holderRecords.some(
      (record) =>
        record.operationRef && siblingRefs.includes(record.operationRef),
    );
    const intents = related.filter(
      (record) => record.eventType === 'INTENT_RESERVED',
    );
    const effects = related.filter(
      (record) => record.eventType === 'EFFECT_COMMITTED',
    );
    const closures = related.filter(
      (record) => record.eventType === 'INTENT_CLOSED_NO_EFFECT',
    );
    const [intent] = intents;
    const [effect] = effects;
    const [closure] = closures;
    if (
      intents.length > 1 ||
      effects.length > 1 ||
      closures.length > 1 ||
      (effect && closure) ||
      (effect && (!intent || effect.sequence <= intent.sequence)) ||
      (related.length > 0 && keyConflict)
    ) {
      throw inconclusive();
    }
    const equivalent = (requestDigest: string) => {
      if (!keyed) return false;
      const otherOperations = new Map<string, SignedEvidenceRecord[]>();
      for (const record of holderRecords) {
        const ref = record.operationRef;
        if (!ref || ref === operationRef || !ref.startsWith(prefix)) continue;
        const related = otherOperations.get(ref) ?? [];
        related.push(record);
        otherOperations.set(ref, related);
      }
      return Array.from(otherOperations.values()).some((events) => {
        const previousIntents = events.filter(
          (event) => event.eventType === 'INTENT_RESERVED',
        );
        if (
          !previousIntents.some(
            (event) => event.requestDigest === requestDigest,
          )
        )
          return false;
        const previousEffects = events.filter(
          (event) => event.eventType === 'EFFECT_COMMITTED',
        );
        const previousClosures = events.filter(
          (event) => event.eventType === 'INTENT_CLOSED_NO_EFFECT',
        );
        return (
          previousIntents.length !== 1 ||
          previousEffects.length + previousClosures.length !== 1 ||
          (previousEffects.length === 1 &&
            (previousEffects[0].requestDigest !== requestDigest ||
              previousEffects[0].sequence <= previousIntents[0].sequence)) ||
          (previousClosures.length === 1 &&
            (previousClosures[0].requestDigest !== requestDigest ||
              previousClosures[0].sequence <= previousIntents[0].sequence))
        );
      });
    };
    return {
      related,
      intent,
      effect,
      closed: Boolean(closure),
      keyConflict,
      equivalent,
    };
  }

  private requireOptions(): RecoveryWriterEvidenceOptions {
    if (!this.options || this.options.referenceKey.length < 32) {
      throw inconclusive();
    }
    return this.options;
  }

  private async appendWithCurrentProvenance(
    decide: (
      records: readonly SignedEvidenceRecord[],
    ) => WriterEvent | undefined,
    client?: PoolClient,
  ): Promise<VerifiedRecoveryHead | undefined> {
    const { store, provenance } = this.requireOptions();
    let source: PostgresRecoveryProvenance | undefined;
    for (let attempt = 0; attempt <= 3; attempt += 1) {
      try {
        return await store.appendIf((records) => {
          const input = decide(records);
          if (!input) return;
          if (!source) throw needsProvenance;
          const epoch = recoveryEpochContext.getStore();
          const previous = records.at(-1);
          const crossesGeneration =
            previous !== undefined &&
            previous.sourceGeneration !== source.sourceGeneration;
          if (
            epoch &&
            (epoch.sourceGeneration !== source.sourceGeneration ||
              epoch.schemaMarker !== source.schemaMarker ||
              epoch.fenceActive?.() === false)
          )
            throw inconclusive();
          if (
            crossesGeneration &&
            (!epoch ||
              !epoch.restoreId ||
              !epoch.fenceRevision ||
              !epoch.recoveryBindingDigest ||
              !/^[a-f0-9]{64}$/.test(epoch.recoveryBindingDigest) ||
              !Number.isSafeInteger(epoch.sealSequence) ||
              previous.sequence !== epoch.sealSequence ||
              previous.digest !== epoch.evidenceDigest ||
              epoch.fenceActive?.() !== true)
          )
            throw inconclusive();
          return {
            ...source,
            ...input,
            ...(epoch?.recoveryBindingDigest && {
              recoveryBindingDigest: epoch.recoveryBindingDigest,
            }),
          };
        });
      } catch (error) {
        if (
          attempt === 3 ||
          (error !== needsProvenance &&
            (!(error instanceof RecoveryEvidenceError) ||
              error.message !==
                'Evidence source position cannot move backwards'))
        ) {
          throw error;
        }
        // Observe outside the file lock. The next attempt checks the log again before writing.
        source = await provenance(client);
      }
    }
    throw inconclusive();
  }

  private async run<T>(operation: () => Promise<T>): Promise<T> {
    try {
      return await operation();
    } catch (error) {
      if (error instanceof ConflictException) throw error;
      if (error instanceof ServiceUnavailableException) throw error;
      throw inconclusive();
    }
  }
}

export async function createDefaultRecoveryWriterEvidence(
  provenance: (client?: PoolClient) => Promise<PostgresRecoveryProvenance>,
  receiptExists: RecoveryWriterEvidenceOptions['receiptExists'],
  store: RecoveryEvidenceStore | null,
): Promise<RecoveryWriterEvidenceService> {
  if (portfolioStagingRequested()) {
    assertPortfolioConfiguration();
    if (!store) throw new Error('Portfolio journal is required');
    return new RecoveryWriterEvidenceService({
      store, provenance, receiptExists,
      referenceKey: Buffer.from(process.env.LENVER_PORTFOLIO_REFERENCE_KEY!, 'base64url'),
      financialWriterKey: Buffer.from(process.env.LENVER_PORTFOLIO_FINANCIAL_KEY!, 'base64url'),
      deletionWorkerKey: Buffer.from(process.env.LENVER_PORTFOLIO_DELETION_KEY!, 'base64url'),
    });
  }
  const referenceKeyPath = process.env.LENVER_RECOVERY_REFERENCE_HMAC_KEY_PATH;
  const deletionWorkerKeyPath =
    process.env.LENVER_DELETION_WORKER_EVIDENCE_KEY_PATH;
  const financialWriterKeyPath =
    process.env.LENVER_FINANCIAL_WRITER_EVIDENCE_KEY_PATH;
  if (!store || !referenceKeyPath) return new RecoveryWriterEvidenceService();
  try {
    const referenceKey = await readFile(referenceKeyPath);
    return new RecoveryWriterEvidenceService({
      store,
      provenance,
      receiptExists,
      referenceKey,
      deletionWorkerKey: deletionWorkerKeyPath
        ? await readFile(deletionWorkerKeyPath).catch(() => undefined)
        : undefined,
      financialWriterKey: financialWriterKeyPath
        ? await readFile(financialWriterKeyPath).catch(() => undefined)
        : undefined,
    });
  } catch {
    return new RecoveryWriterEvidenceService();
  }
}

function inconclusive() {
  return new ServiceUnavailableException({
    status: 'recovery_evidence_inconclusive',
    code: 'RECOVERY_EVIDENCE_INCONCLUSIVE',
  });
}
