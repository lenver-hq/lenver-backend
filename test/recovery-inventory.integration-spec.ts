import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool, type QueryResultRow } from 'pg';
import {
  canonicalJson,
  digestDocument,
  hmacRecoveryReference,
  LocalRecoveryEvidenceStore,
  signDocument,
  verifiedIdentityReference,
} from '../src/modules/recovery/recovery-evidence';
import {
  inventoryReferenceKeyId,
  verifyRecoveryInventory,
  type InventoryCut,
  type InventoryPosition,
  type SignedRecoveryInventory,
} from '../src/modules/recovery/recovery-inventory';
import { capturePostgresRecoveryInventory } from '../src/modules/recovery/recovery-postgres-inventory';
import {
  observeRecoveryCheckpoint,
  type VerifiedRecoveryCheckpoint,
} from '../src/modules/recovery/recovery-observation';
import { readPostgresRecoveryProvenance } from '../src/modules/recovery/recovery-postgres-observer';
import { reconcileRecoveryInventories } from '../src/modules/recovery/recovery-reconciliation';
import { REQUIRED_RECOVERY_WRITER_DIGEST } from '../src/modules/recovery/recovery-writers';

const url = process.env.TEST_INVENTORY_DATABASE_URL;
const describeDatabase = url ? describe : describe.skip;
const migrations = [
  'db.sql',
  ...[
    '20261202_er03_p04',
    '20261202_er03_p05',
    '20261203_v44b_durable_intents',
    '20261205_v5_legacy_writer_fence',
    '20261205_v6a_coordinated_deletion',
    '20261206_v6b_recovery_provenance',
    '20261206_v6b_identity_suppression_read',
    '20261206_v6b_identity_method_witness',
    '20261206_v6b_replay_account_creation',
    '20261206_v6b_deletion_proof_witness',
    '20261206_v6b_deletion_acceptance_witness',
    '20261207_v6b_deletion_worker_recovery',
    '20261207_v6b_financial_writer_barrier',
    '20261207_v6b_contextual_writer_barrier',
    '20261207_v6b_local_writer_hardening',
    '20261207_v6b_finance_sql_boundary',
    '20261207_v6b_identity_sql_boundary',
    '20261225_mvp_ofx_imports',
  ].map((name) => `migrations/${name}.sql`),
].map((path) => readFileSync(path, 'utf8'));

describeDatabase(
  'B1 recovery inventory on a disposable PostgreSQL database',
  () => {
    let pool: Pool;
    let destinationPool: Pool | undefined;
    let directory: string;
    let store: LocalRecoveryEvidenceStore;
    let reference: SignedRecoveryInventory;
    let cut: InventoryCut;
    const holder = randomUUID();
    const account = randomUUID();
    const deletedHolder = randomUUID();
    const referenceKey = Buffer.alloc(32, 13);
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const pinned = generateKeyPairSync('ed25519');

    beforeAll(async () => {
      const target = new URL(url!);
      if (
        target.hostname !== '127.0.0.1' ||
        target.pathname !== '/lenver_inventory_test' ||
        target.search ||
        target.password
      )
        throw new Error('Use a disposable local inventory database');
      pool = new Pool({ connectionString: target.href });
      directory = await mkdtemp(join(tmpdir(), 'lenver-inventory-'));
      store = new LocalRecoveryEvidenceStore({
        evidencePath: join(directory, 'evidence', 'records.jsonl'),
        trustedHeadPath: join(directory, 'trust', 'head.json'),
        pinnedHeadPath: join(directory, 'pin', 'head.json'),
        environmentId: 'inventory-lab',
        privateKey,
        publicKey,
        pinnedHeadPrivateKey: pinned.privateKey,
        pinnedHeadPublicKey: pinned.publicKey,
      });

      await pool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public');
      await pool.query(migrations[0]);
      await pool.query(
        "INSERT INTO users(id,email,password_hash) VALUES ($1,$2,'fixture-hash')",
        [holder, 'holder@example.test'],
      );
      await pool.query(
        "INSERT INTO accounts(id,user_id,name,currency) VALUES ($1,$2,'Synthetic account','BRL')",
        [account, holder],
      );
      await pool.query(
        `INSERT INTO transactions(id,user_id,account_id,type,amount_minor,currency,occurred_at)
      VALUES ($1,$2,$3,'expense',300,'BRL',now())`,
        [randomUUID(), holder, account],
      );
      await pool.query(
        `INSERT INTO idempotency_keys(id,user_id,idempotency_key,request_hash,response)
      VALUES ($1,$2,$3,$4,'{"kind":"fixture"}')`,
        [randomUUID(), holder, randomUUID(), 'a'.repeat(64)],
      );
      await pool.query(
        `INSERT INTO refresh_sessions(id,user_id,family_id,token_hash,expires_at)
      VALUES ($1,$2,$3,$4,now() + interval '1 day')`,
        [randomUUID(), holder, randomUUID(), 'c'.repeat(64)],
      );
      for (const sql of migrations.slice(1)) await pool.query(sql);
      const request = randomUUID();
      await pool.query(
        `INSERT INTO account_deletion_tombstones(holder_id,request_id,accepted_at,completed_at)
      VALUES ($1,$2,now(),now())`,
        [deletedHolder, request],
      );
      await pool.query(
        `INSERT INTO account_deletion_requests(request_id,lookup_proof_hash,status,
      data_status,provider_status,provider_required,accepted_at,updated_at,terminal_at)
      VALUES ($1,$2,'completed','complete','not_applicable',false,now(),now(),now())`,
        [request, 'b'.repeat(64)],
      );

      await pool.query('CHECKPOINT');
      const position = await provenance();
      const occurredAt = new Date().toISOString();
      await store.append({
        ...position,
        occurredAt,
        eventId: 'synthetic-suppression',
        eventType: 'IDENTITY_SUPPRESSED',
        holderRef: hmacRecoveryReference(deletedHolder, referenceKey),
        identityRef: verifiedIdentityReference(
          'password',
          'deleted@example.test',
          referenceKey,
        ),
        suppressionUntil: new Date(Date.now() + 7 * 86_400_000).toISOString(),
      });
      const seal = await store.append({
        ...position,
        occurredAt,
        eventId: 'synthetic-seal',
        eventType: 'COVERAGE_SEAL',
        writerCoverageDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
      });
      cut = {
        ...position,
        environmentId: 'inventory-lab',
        restoreId: 'lab-restore',
        schemaChecksum: digestDocument(migrations),
        evidenceDigest: seal.digest,
        evidenceSequence: seal.sequence,
        referenceKeyId: inventoryReferenceKeyId(referenceKey),
      };
      reference = await capture('reference');
    });

    afterAll(async () => {
      await pool?.end();
      await destinationPool?.end();
      if (directory) await rm(directory, { recursive: true, force: true });
    });

    async function provenance(): Promise<InventoryPosition> {
      return readPostgresRecoveryProvenance(pool);
    }

    function capture(
      side: SignedRecoveryInventory['side'],
      suppliedCut = cut,
      source: Parameters<
        typeof capturePostgresRecoveryInventory
      >[0]['pool'] = pool,
    ) {
      return capturePostgresRecoveryInventory({
        pool: source,
        evidenceStore: store,
        privateKey,
        publicKey,
        referenceKey,
        cut: suppliedCut,
        side,
      });
    }

    function compare(
      destination: SignedRecoveryInventory,
      expectedDestination = destination.observation,
    ) {
      return reconcileRecoveryInventories({
        reference,
        destination,
        publicKey,
        expectedCut: cut,
        expectedDestination,
      });
    }

    it('seals ten classes, preserves empty datasets, and emits only opaque references and digests', async () => {
      const destination = await capture('destination');
      expect(
        Object.fromEntries(
          Object.entries(reference.classes).map(([name, value]) => [
            name,
            value.count,
          ]),
        ),
      ).toEqual({
        accounts: 1,
        canonical_receipts: 1,
        deletion_requests: 1,
        financial_effects: 1,
        identities: 1,
        identity_suppression: 1,
        intents: 0,
        provider_revocations: 0,
        sessions: 1,
        tombstones: 1,
      });
      expect(destination.inventoryDigest).toBe(reference.inventoryDigest);
      expect(compare(destination)).toEqual({
        environmentBlocked: false,
        blockedHolders: [],
        findings: [],
      });
      expect(reference.classes.deletion_requests.holders[0].holderRef).toBe(
        hmacRecoveryReference(deletedHolder, referenceKey),
      );
      expect(JSON.stringify(reference)).not.toMatch(
        /holder@example\.test|deleted@example\.test|Synthetic account|"expense"|cccccccccccccccc/,
      );
    });

    it('detects signature tampering, missing datasets with a valid signature, and mismatched destination provenance', async () => {
      const destination = await capture('destination');
      const tampered = structuredClone(destination);
      tampered.classes.accounts.count++;
      expect(verifyRecoveryInventory(tampered, publicKey)).toBe(false);
      const { signature, ...body } = structuredClone(destination);
      expect(signature).toBeTruthy();
      delete body.classes.tombstones.datasets.account_deletion_tombstones;
      const incomplete = signDocument(
        { ...body, inventoryDigest: digestDocument(body.classes) },
        privateKey,
      );
      expect(compare(incomplete)).toMatchObject({
        environmentBlocked: true,
        findings: [{ state: 'INCONCLUSIVE' }],
      });
      expect(
        compare(destination, {
          ...destination.observation,
          sourceGeneration: 'other-generation',
        }),
      ).toMatchObject({ environmentBlocked: true });
      const { signature: originalSignature, ...destinationBody } = destination;
      expect(originalSignature).toBeTruthy();
      const incompatibleSchema = signDocument(
        { ...destinationBody, schemaDigest: 'f'.repeat(64) },
        privateKey,
      );
      expect(compare(incompatibleSchema)).toMatchObject({
        environmentBlocked: true,
      });
      await expect(
        capture('destination', { ...cut, evidenceDigest: '0'.repeat(64) }),
      ).rejects.toThrow('no verified evidence seal');
    });

    it('uses one repeatable-read snapshot, then reports a changed account and a confirmed lost session', async () => {
      const changed = 'Synthetic updated account';
      let wrote = false;
      const snapshotPool = {
        connect: async () => {
          const client = await pool.connect();
          return {
            query: async <Row extends QueryResultRow>(
              sql: string,
              args?: unknown[],
            ) => {
              const result = await client.query<Row>(sql, args);
              if (!wrote && sql.includes('FROM public.accounts r')) {
                wrote = true;
                await pool.query(
                  'UPDATE accounts SET name = $1 WHERE id = $2',
                  [changed, account],
                );
                await pool.query(
                  'DELETE FROM refresh_sessions WHERE user_id = $1',
                  [holder],
                );
              }
              return result;
            },
            release: (destroy?: boolean) => client.release(destroy),
          };
        },
      };
      const duringWrite = await capture('destination', cut, snapshotPool);
      expect(wrote).toBe(true);
      expect(duringWrite.inventoryDigest).toBe(reference.inventoryDigest);
      const afterWrite = await capture('destination');
      expect(compare(afterWrite)).toMatchObject({
        environmentBlocked: false,
        blockedHolders: [hmacRecoveryReference(holder, referenceKey)],
        findings: [
          { dataset: 'accounts', state: 'DIVERGENT' },
          { dataset: 'refresh_sessions', state: 'CONFIRMED_LOST' },
        ],
      });
    });

    it('cannot clear an inconclusive intent or scope a resurrected identity only to the deleted holder', async () => {
      await pool.query(
        `INSERT INTO mvp_write_intents(holder,intent_key,operation,target_id,request_hash,
      terms,reserved_at,expires_at) VALUES ($1,$2,'transactions.create',$3,$4,'{}',now(),now() + interval '720 hours')`,
        [holder, randomUUID(), account, 'd'.repeat(64)],
      );
      const pendingRevocation = randomUUID();
      await pool.query(
        `INSERT INTO account_deletion_tombstones(holder_id,request_id,accepted_at)
         VALUES ($1,$2,now())`,
        [randomUUID(), pendingRevocation],
      );
      await pool.query(
        `INSERT INTO account_deletion_requests(request_id,lookup_proof_hash,status,
           data_status,provider_status,provider_required,accepted_at,updated_at)
         VALUES ($1,$2,'accepted','pending','pending',true,now(),now())`,
        [pendingRevocation, 'e'.repeat(64)],
      );
      await pool.query(
        "INSERT INTO users(id,email,password_hash) VALUES ($1,'deleted@example.test','fixture-hash')",
        [randomUUID()],
      );
      const destination = await capture('destination');
      expect(destination.classes.intents.count).toBe(1);
      expect(
        destination.classes.provider_revocations.datasets
          .provider_revocation_state.rows,
      ).toMatchObject([{ pending: true }]);
      const result = compare(destination);
      expect(result.environmentBlocked).toBe(true);
      expect(result.findings).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            dataset: 'identity_suppression_evidence',
            state: 'DIVERGENT',
            holderRef: undefined,
          }),
          expect.objectContaining({
            dataset: 'mvp_write_intents',
            blocked: true,
          }),
        ]),
      );
    });
    it('keeps identical inventories blocked for a covered reservation with no terminal, even without a local row', async () => {
      await pool.query('CHECKPOINT');
      const position = await provenance();
      const occurredAt = new Date().toISOString();
      await store.append({
        ...position,
        occurredAt,
        eventId: 'unresolved-reservation',
        eventType: 'INTENT_RESERVED',
        holderRef: hmacRecoveryReference(holder, referenceKey),
        operationRef: 'synthetic-reservation',
        requestDigest: hmacRecoveryReference('synthetic-request', referenceKey),
      });
      const seal = await store.append({
        ...position,
        occurredAt,
        eventId: 'synthetic-seal-2',
        eventType: 'COVERAGE_SEAL',
        writerCoverageDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
      });
      const newCut = {
        ...cut,
        ...position,
        evidenceSequence: seal.sequence,
        evidenceDigest: seal.digest,
      };
      const source = await capture('reference', newCut);
      const destination = await capture('destination', newCut);
      expect(source.inventoryDigest).toBe(destination.inventoryDigest);
      expect(source.eventLinks).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            eventId: 'unresolved-reservation',
            state: 'INCONCLUSIVE',
            rows: [],
          }),
        ]),
      );
      const reconciliation = reconcileRecoveryInventories({
        reference: source,
        destination,
        publicKey,
        expectedCut: newCut,
        expectedDestination: destination.observation,
      });
      expect(reconciliation.findings).toContainEqual(
        expect.objectContaining({
          dataset: 'intent_evidence',
          state: 'INCONCLUSIVE',
        }),
      );
    });

    it('produces linked observations for distinct PostgreSQL generations and rejects mismatched bindings', async () => {
      const target = new URL(
        process.env.TEST_INVENTORY_DESTINATION_DATABASE_URL ?? '',
      );
      const origin = new URL(url!);
      if (
        target.hostname !== '127.0.0.1' ||
        target.port === origin.port ||
        target.pathname !== '/lenver_inventory_test' ||
        target.password ||
        target.search
      )
        throw new Error('Use a separate disposable local inventory cluster');
      destinationPool = new Pool({ connectionString: target.href });
      await destinationPool.query(
        'DROP SCHEMA public CASCADE; CREATE SCHEMA public',
      );
      for (const sql of migrations) await destinationPool.query(sql);

      const identity = randomUUID();
      const accountId = randomUUID();
      const receiptKey = randomUUID();
      const requestHash = 'd'.repeat(64);
      const createdAt = '2026-01-01T00:00:00.000000Z';
      const response = {
        id: accountId,
        name: 'Fixture for V6B',
        currency: 'BRL',
        createdAt,
      };
      const receiptId = randomUUID();
      const movementKey = randomUUID();
      const movementId = randomUUID();
      const movement = {
        id: movementId,
        accountId,
        categoryId: null,
        type: 'expense',
        amountMinor: '300',
        currency: 'BRL',
        description: null,
        occurredAt: createdAt,
        createdAt,
      };
      const requestId = randomUUID();
      const acceptedAt = '2026-01-01T00:00:00.000Z';
      const identityOperation = `auth.login:${'a'.repeat(64)}`;
      const identityRequest = `auth.authority_request:${'b'.repeat(64)}`;
      const identityEffect = `auth.authority_effect:${'c'.repeat(64)}`;
      for (const client of [pool, destinationPool]) {
        await client.query(
          "INSERT INTO users(id,email,password_hash,created_at) VALUES ($1,'linked@example.test','fixture-hash',$2)",
          [identity, createdAt],
        );
        await client.query(
          "INSERT INTO accounts(id,user_id,name,currency,created_at) VALUES ($1,$2,$3,'BRL',$4)",
          [accountId, identity, response.name, createdAt],
        );
        await client.query(
          `INSERT INTO account_creation_receipts(user_id,idempotency_key,account_id,request_hash,response)
          VALUES ($1,$2,$3,$4,$5)`,
          [identity, receiptKey, accountId, requestHash, response],
        );
        await client.query(
          `INSERT INTO transactions(id,user_id,account_id,type,amount_minor,currency,occurred_at,created_at)
          VALUES ($1,$2,$3,'expense',300,'BRL',$4,$4)`,
          [movementId, identity, accountId, createdAt],
        );
        await client.query(
          `INSERT INTO mvp_write_intents(holder,intent_key,operation,target_id,request_hash,terms,reserved_at,expires_at)
          VALUES ($1,$2,'transactions.create',$3,$4,'{}',now(),now() + interval '720 hours')`,
          [identity, movementKey, accountId, requestHash],
        );
        await client.query(
          `INSERT INTO idempotency_keys(id,user_id,idempotency_key,request_hash,response)
          VALUES ($1,$2,$3,$4,$5)`,
          [receiptId, identity, movementKey, requestHash, movement],
        );
        await client.query(
          `INSERT INTO identity_recovery_receipts(operation_ref,user_id,request_ref,effect_ref)
          VALUES ($1,$2,$3,$4)`,
          [identityOperation, identity, identityRequest, identityEffect],
        );
      }
      const purgedHolder = randomUUID();
      for (const client of [pool, destinationPool]) {
        await client.query(
          `INSERT INTO account_deletion_tombstones(holder_id,request_id,accepted_at,completed_at,purge_evidence_recorded_at)
          VALUES ($1,$2,$3,$3,$3)`,
          [purgedHolder, requestId, acceptedAt],
        );
        await client.query(
          `INSERT INTO account_deletion_requests(request_id,lookup_proof_hash,status,
          data_status,provider_status,provider_required,accepted_at,updated_at,terminal_at)
          VALUES ($1,$2,'completed','complete','not_applicable',false,$3,$3,$3)`,
          [requestId, 'a'.repeat(64), acceptedAt],
        );
      }
      const storeForObservation = new LocalRecoveryEvidenceStore({
        evidencePath: join(directory, 'observer', 'records.jsonl'),
        trustedHeadPath: join(directory, 'observer-trust', 'head.json'),
        pinnedHeadPath: join(directory, 'observer-pin', 'head.json'),
        environmentId: cut.environmentId,
        privateKey,
        publicKey,
        pinnedHeadPrivateKey: pinned.privateKey,
        pinnedHeadPublicKey: pinned.publicKey,
      });
      const hmac = (value: string) =>
        hmacRecoveryReference(value, referenceKey);
      const digest = (value: unknown) => hmac(canonicalJson(value));
      await pool.query('CHECKPOINT');
      const position = await provenance();
      const common = { ...position, occurredAt: createdAt };
      const operations = [
        {
          operationRef: `accounts.create.v2:${receiptKey}`,
          receipt: response,
          effect: response,
        },
        {
          operationRef: `transactions.create:${movementKey}`,
          receipt: movement,
          effect: {
            id: movementId,
            accountId,
            categoryId: null,
            type: 'expense',
            amountMinor: '300',
            currency: 'BRL',
            description: null,
            occurredAt: createdAt,
          },
        },
      ];
      for (const op of operations) {
        const event = {
          ...common,
          operationRef: op.operationRef,
          holderRef: hmac(identity),
          requestDigest: hmac(requestHash),
        };
        await storeForObservation.append({
          ...event,
          eventId: randomUUID(),
          eventType: 'INTENT_RESERVED',
        });
        await storeForObservation.append({
          ...event,
          eventId: randomUUID(),
          eventType: 'EFFECT_COMMITTED',
          effectDigest: digest(op.effect),
          receiptDigest: digest(op.receipt),
        });
      }
      const witness = {
        ...common,
        operationRef: identityOperation,
        holderRef: hmac(identity),
        requestDigest: hmac(identityRequest),
      };
      await storeForObservation.append({
        ...witness,
        eventId: randomUUID(),
        eventType: 'INTENT_RESERVED',
      });
      await storeForObservation.append({
        ...witness,
        eventId: randomUUID(),
        eventType: 'EFFECT_COMMITTED',
        effectDigest: digest(identityEffect),
        receiptDigest: digest({
          operationRef: identityOperation,
          effectRef: identityEffect,
        }),
      });
      const deletion = {
        ...common,
        operationRef: `deletions.accept:${digest([purgedHolder, requestId]).split(':').at(-1)}`,
        holderRef: hmac(purgedHolder),
        requestDigest: hmac(JSON.stringify(['delete_account', requestId])),
      };
      for (const [eventType, effect] of [
        ['DELETION_REQUEST_PREPARED', []],
        ['DELETION_ACCEPTED', { acceptedAt, providerRequired: false }],
        ['SESSION_REVOKED', { acceptedAt, scope: 'all-families' }],
        [
          'DELETION_PURGE_PREPARED',
          { providerRequired: false, localPurge: true },
        ],
        [
          'DELETION_DATA_PURGED',
          {
            dataStatus: 'complete',
            providerStatus: 'not_applicable',
            providerEvidencePreserved: false,
            remainingData: 0,
            liveSessions: 0,
            tombstoneCompleted: true,
          },
        ],
      ] as const)
        await storeForObservation.append({
          ...deletion,
          eventId: randomUUID(),
          eventType,
          effectDigest: digest(effect),
        });
      const head = await storeForObservation.append({
        ...common,
        eventId: randomUUID(),
        eventType: 'COVERAGE_SEAL',
        writerCoverageDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
      });
      const destination = await readPostgresRecoveryProvenance(destinationPool);
      expect(destination.sourceGeneration).not.toBe(position.sourceGeneration);
      const checkpoint: VerifiedRecoveryCheckpoint = {
        environmentId: cut.environmentId,
        restoreId: 'two-generation-fixture',
        restoreDetected: true,
        originId: 'synthetic-origin',
        destinationId: 'synthetic-logical-copy',
        evidenceRef: 'synthetic-quiescent-cut-fixture',
        schemaChecksum: cut.schemaChecksum,
        reference: position,
        destination,
        forkPosition: position.sourcePosition,
        evidenceSequence: head.sequence,
        evidenceDigest: head.digest,
        lineage: [{ ...position, throughSequence: head.sequence }],
      };
      const observe = (binding = checkpoint) =>
        observeRecoveryCheckpoint({
          verifyCheckpoint: () =>
            Promise.resolve({
              checkpoint: binding,
              origin: pool,
              destination: destinationPool!,
            }),
          evidenceStore: storeForObservation,
          referenceKey,
          privateKey,
          publicKey,
        });
      const result = await observe();
      expect(result.events).toHaveLength(11);
      expect(result.events.every((event) => event.state === 'PRESERVED')).toBe(
        true,
      );
      expect(result.observation).toMatchObject({
        restoreDetected: true,
        checkpoint,
        referenceInventoryDigest: digestDocument(result.referenceInventory),
        destinationInventoryDigest: digestDocument(result.destinationInventory),
      });
      await expect(
        observe({ ...checkpoint, evidenceDigest: '0'.repeat(64) }),
      ).rejects.toThrow('watermark');
      await expect(
        observe({
          ...checkpoint,
          lineage: [{ ...destination, throughSequence: head.sequence }],
        }),
      ).rejects.toThrow('watermark');
      await expect(
        observe({ ...checkpoint, destination: position }),
      ).rejects.toThrow('changed');
      await expect(
        observeRecoveryCheckpoint({
          verifyCheckpoint: () => Promise.resolve(undefined),
          evidenceStore: storeForObservation,
          referenceKey,
          privateKey,
          publicKey,
        }),
      ).rejects.toThrow('unavailable');

      await destinationPool.query(
        'UPDATE account_creation_receipts SET response = response || $2::jsonb WHERE idempotency_key=$1',
        [receiptKey, { name: 'divergent' }],
      );
      const otherHolder = randomUUID();
      await destinationPool.query(
        "INSERT INTO users(id,email,password_hash) VALUES ($1,'crossed@example.test','fixture-hash')",
        [otherHolder],
      );
      await destinationPool.query(
        'UPDATE identity_recovery_receipts SET user_id=$1 WHERE operation_ref=$2',
        [otherHolder, identityOperation],
      );
      const mismatched = await observe({
        ...checkpoint,
        destination: await readPostgresRecoveryProvenance(destinationPool),
      });
      expect(
        mismatched.events.filter((event) => event.state === 'DIVERGENT'),
      ).toHaveLength(4);
    });
  },
);
