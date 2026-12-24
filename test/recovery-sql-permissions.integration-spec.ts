import { randomBytes, randomUUID } from 'node:crypto';
import { Client, Pool, type PoolClient } from 'pg';
import { createRecoveryWriterFixture } from './recovery-writer.fixture';
import { DatabaseService } from '../src/common/database/database.service';
import { digestDocument } from '../src/modules/recovery/recovery-evidence';
import { recoveryReplayDigest } from '../src/modules/recovery/recovery-epoch-replay';
import { readPostgresRecoveryProvenance } from '../src/modules/recovery/recovery-postgres-observer';
import { REQUIRED_RECOVERY_WRITER_DIGEST } from '../src/modules/recovery/recovery-writers';

const ownerUrl = process.env.TEST_RECOVERY_SQL_DATABASE_URL;
const describeWithDatabase = ownerUrl ? describe : describe.skip;
const databaseName = 'lenver_recovery_sql_test';
const runtimeLogins = [
  'finance_login',
  'identity_login',
  'proof_issuer_login',
  'deletion_worker_login',
] as const;
const retiredLogin = 'lenver_v1_test_runtime';

describeWithDatabase('J/K direct SQL inventory and local quiescence', () => {
  let admin: Client;
  let owner: Client;
  let evidenceFixture: ReturnType<typeof createRecoveryWriterFixture>;
  let epochBinding:
    | {
        epoch: string;
        sourceGeneration: string;
        schemaMarker: string;
        replayDigest: string;
      }
    | undefined;
  const runtimePasswords = new Map(
    [...runtimeLogins, retiredLogin].map((login) => [
      login,
      randomBytes(32).toString('hex'),
    ]),
  );

  function connectionString(role: string) {
    const url = new URL(ownerUrl!);
    url.username = role;
    const password = runtimePasswords.get(role);
    if (password) url.password = password;
    return url.href;
  }

  function connectAs(role: string) {
    return new Client({ connectionString: connectionString(role) });
  }

  async function bindRecoveryEpoch(client: Client | PoolClient) {
    if (!epochBinding) throw new Error('Synthetic recovery epoch unavailable');
    await client.query('SELECT public.bind_recovery_epoch($1,$2,$3,$4)', [
      epochBinding.epoch,
      epochBinding.sourceGeneration,
      epochBinding.schemaMarker,
      epochBinding.replayDigest,
    ]);
  }

  async function expectRuntimeDenied(
    client: Client,
    statement: string,
    values: unknown[] = [],
  ) {
    await client.query('BEGIN');
    try {
      await bindRecoveryEpoch(client);
      await expect(client.query(statement, values)).rejects.toMatchObject({
        code: '42501',
      });
    } finally {
      await client.query('ROLLBACK');
    }
  }

  beforeAll(async () => {
    const url = new URL(ownerUrl!);
    if (
      url.pathname !== `/${databaseName}` ||
      !['127.0.0.1', 'localhost'].includes(url.hostname) ||
      url.username !== 'lenver_sql_fixture_owner' ||
      url.password ||
      url.search
    ) {
      throw new Error('Use the dedicated disposable local SQL writer fixture');
    }

    owner = new Client({ connectionString: url.href });
    url.pathname = '/postgres';
    admin = new Client({ connectionString: url.href });
    await owner.connect();
    await admin.connect();
    await owner.query(`CREATE ROLE ${retiredLogin} NOLOGIN`);
    for (const [login, password] of runtimePasswords) {
      await owner.query(`ALTER ROLE ${login} PASSWORD '${password}'`);
    }
    const financialWriterKey = randomBytes(32);
    await owner.query(
      'INSERT INTO public.financial_writer_evidence_key(key_bytes) VALUES ($1)',
      [financialWriterKey],
    );
    evidenceFixture = createRecoveryWriterFixture(
      undefined,
      financialWriterKey,
    );
    const provenance = await readPostgresRecoveryProvenance(owner);
    const seal = await evidenceFixture.append({
      ...provenance,
      eventId: randomUUID(),
      eventType: 'COVERAGE_SEAL',
      writerCoverageDigest: REQUIRED_RECOVERY_WRITER_DIGEST,
      occurredAt: new Date().toISOString(),
    });
    const replayPlan = {
      tombstones: [],
      blockedHolders: [],
      revokedAppleMethods: [],
    };
    const previousEpoch = await owner.query<{ epoch: string }>(
      'SELECT epoch::text FROM public.recovery_epoch_projection WHERE singleton',
    );
    const epoch = previousEpoch.rows.length
      ? (BigInt(previousEpoch.rows[0].epoch) + 1n).toString()
      : '41';
    const replayDigest = recoveryReplayDigest(
      {
        epoch,
        sourceGeneration: provenance.sourceGeneration,
        schemaMarker: provenance.schemaMarker,
      },
      { evidenceDigest: seal.digest, ...replayPlan },
    );
    await owner.query(
      'SELECT public.reapply_recovery_epoch($1,$2,$3,$4,$5,$6,$7)',
      [
        epoch,
        provenance.sourceGeneration,
        provenance.schemaMarker,
        replayDigest,
        '[]',
        [],
        [],
      ],
    );
    const releaseDigest = digestDocument({
      kind: 'synthetic-recovery-sql-epoch-release',
      epoch,
      sourceGeneration: provenance.sourceGeneration,
      schemaMarker: provenance.schemaMarker,
      replayDigest,
      evidenceDigest: seal.digest,
    });
    await owner.query('SELECT public.release_recovery_marker($1,$2,$3,$4,$5)', [
      epoch,
      provenance.sourceGeneration,
      provenance.schemaMarker,
      replayDigest,
      releaseDigest,
    ]);
    epochBinding = {
      epoch,
      sourceGeneration: provenance.sourceGeneration,
      schemaMarker: provenance.schemaMarker,
      replayDigest,
    };
  });

  afterAll(async () => {
    await evidenceFixture?.close();
    await owner?.query(`DROP ROLE IF EXISTS ${retiredLogin}`);
    await Promise.all([owner?.end(), admin?.end()]);
  });

  it('classifies every login and excludes undeclared role escalation and database jobs', async () => {
    const logins = await owner.query<{ rolname: string }>(
      'SELECT rolname FROM pg_roles WHERE rolcanlogin ORDER BY rolname',
    );
    expect(logins.rows.map((row) => row.rolname)).toEqual([
      'deletion_worker_login',
      'finance_login',
      'identity_login',
      'lenver_sql_fixture_owner',
      'proof_issuer_login',
    ]);

    const memberships = await owner.query<{
      principal: string;
      granted: string;
    }>(
      `SELECT r.rolname AS principal, g.rolname AS granted
       FROM pg_roles r CROSS JOIN pg_roles g
       WHERE r.rolname = ANY($1::name[]) AND g.oid <> r.oid
         AND (pg_has_role(r.oid, g.oid, 'SET') OR pg_has_role(r.oid, g.oid, 'USAGE'))
       ORDER BY principal, granted`,
      [[...runtimeLogins, retiredLogin]],
    );
    expect(memberships.rows).toEqual([
      { principal: 'deletion_worker_login', granted: 'lenver_deletion_worker' },
      { principal: 'finance_login', granted: 'lenver_finance' },
      { principal: 'identity_login', granted: 'lenver_identity' },
      { principal: 'proof_issuer_login', granted: 'lenver_proof_issuer' },
    ]);

    const privileged = await owner.query(
      `SELECT rolname FROM pg_roles WHERE rolname = ANY($1::name[])
        AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)`,
      [[...runtimeLogins, retiredLogin]],
    );
    expect(privileged.rows).toEqual([]);
    const extensions = await owner.query(
      'SELECT extname FROM pg_extension ORDER BY extname',
    );
    expect(extensions.rows).toEqual([
      { extname: 'pgcrypto' },
      { extname: 'plpgsql' },
      { extname: 'unaccent' },
    ]);
    const subscriptions = await owner.query('SELECT 1 FROM pg_subscription');
    expect(subscriptions.rows).toEqual([]);
    const authRules = await owner.query(
      `SELECT DISTINCT auth_method FROM pg_hba_file_rules
       WHERE type LIKE 'host%' AND ('all' = ANY(user_name) OR user_name && $1::text[])
         AND ('all' = ANY(database) OR $2 = ANY(database))`,
      [[...runtimeLogins, retiredLogin], databaseName],
    );
    expect(authRules.rows).toEqual([{ auth_method: 'scram-sha-256' }]);
    const preload = await owner.query('SHOW shared_preload_libraries');
    expect(preload.rows).toEqual([{ shared_preload_libraries: '' }]);

    const requestId = randomUUID();
    for (const role of runtimeLogins) {
      const database = new (class extends DatabaseService {
        protected override connectionUrl() {
          return connectionString(role);
        }
      })();
      const group = {
        finance_login: 'lenver_finance',
        identity_login: 'lenver_identity',
        proof_issuer_login: 'lenver_proof_issuer',
        deletion_worker_login: 'lenver_deletion_worker',
      } as const;
      try {
        await expect(database.authority(group[role])).resolves.toMatch(
          /^[a-f0-9-]{36}$/,
        );
      } finally {
        await database.onModuleDestroy();
      }
      const runtime = connectAs(role);
      try {
        await runtime.connect();
        for (const sql of [
          'INSERT INTO public.mvp_contextual_authorizations (id) VALUES ($1)',
          "SELECT public.issue_attested_contextual_proof('mvp.audit.confirm:' || $1::uuid::text,$1,$1,$1,'password',$1,1,NULL,NULL,NULL,NULL,NULL,NULL)",
          "SELECT public.apply_mvp_contextual_authorization($1,$1,$1,'password',$1,1,NULL,NULL)",
          "SELECT public.apply_mvp_contextual_authorization($1,$1,$1,'password',$1,1,NULL,NULL,NULL,NULL,NULL)",
          "SELECT public.accept_account_deletion($1,$1,'password',$1,$1,NULL,NULL)",
          "SELECT public.accept_account_deletion($1,$1,'password',$1,$1,NULL,NULL,NULL,NULL,NULL)",
          'SELECT public.insert_authorized_transaction_row(NULL,$1,NULL,NULL,NULL,NULL,NULL,NULL,NULL)',
          'SELECT public.apply_attested_finance_command(NULL,$1,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)',
          'SELECT public.apply_attested_identity_command(NULL,$1,NULL,NULL,NULL,NULL,NULL)',
          'SELECT public.reserve_attested_mvp_write_intent($1,$1,NULL,$1,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)',
          'SELECT public.apply_attested_mvp_intent_terminal($1,$1,NULL,$1,NULL,NULL,NULL,NULL,NULL)',
          'SELECT public.reserve_mvp_write_intent($1,$1,NULL,$1,NULL,NULL,NULL,NULL,NULL)',
          'SELECT public.close_mvp_write_intent($1,$1,NULL,$1)',
          'SELECT public.acknowledge_mvp_write_intent($1,$1,NULL,$1)',
          'SELECT public.process_account_deletion($1)',
          'SELECT public.acknowledge_account_deletion_purge($1)',
          'SELECT public.complete_account_deletion_status($1)',
          'SELECT public.purge_expired_account_deletion_status() WHERE $1::uuid IS NOT NULL',
          'SELECT public.purge_expired_account_deletion_statuses(ARRAY[$1::uuid])',
          'SELECT public.acknowledge_account_deletion_status_expiry(ARRAY[$1::uuid])',
          "SELECT public.defer_account_deletion($1, 'processing_unavailable')",
        ]) {
          await expectRuntimeDenied(runtime, sql, [requestId]);
        }
        await expect(
          runtime.query(
            'SELECT key_bytes FROM public.deletion_worker_evidence_key',
          ),
        ).rejects.toMatchObject({ code: '42501' });
        await expect(
          runtime.query(
            'SELECT key_bytes FROM public.financial_writer_evidence_key',
          ),
        ).rejects.toMatchObject({ code: '42501' });
        await expectRuntimeDenied(
          runtime,
          'SELECT public.insert_authorized_transaction($1,$2,$3,$4,NULL,NULL,NULL,NULL,NULL)',
          [`transactions.create:${requestId}`, requestId, '0'.repeat(64), {}],
        );
        await expectRuntimeDenied(
          runtime,
          "SELECT public.apply_account_deletion_worker_step($1,$1,'purge',NULL,NULL,NULL,NULL)",
          [requestId],
        );
      } finally {
        await runtime.end();
      }
    }

    const retired = connectAs(retiredLogin);
    try {
      await expect(retired.connect()).rejects.toMatchObject({ code: '28000' });
    } finally {
      await retired.end();
    }
  });

  it('enumerates direct DML including column grants and rules out direct writes by the retired login', async () => {
    const result = await owner.query<{
      principal: string;
      grants: string[];
    }>(
      `SELECT r.rolname AS principal,
              array_agg(c.relname || ':' || op ORDER BY c.relname, op) AS grants
       FROM pg_roles r CROSS JOIN pg_class c
       CROSS JOIN unnest(ARRAY['DELETE','INSERT','REFERENCES','TRIGGER','TRUNCATE','UPDATE']) op
       WHERE r.rolname = ANY($1::name[]) AND c.relnamespace = 'public'::regnamespace
         AND c.relkind IN ('r','p','v','m','f')
         AND CASE WHEN op IN ('INSERT','UPDATE','REFERENCES') THEN has_any_column_privilege(r.oid,c.oid,op)
                  ELSE has_table_privilege(r.oid,c.oid,op) END
       GROUP BY principal ORDER BY principal`,
      [[...runtimeLogins, retiredLogin]],
    );
    expect(result.rows).toEqual([]);

    const schemaGrants = await owner.query<{
      principal: string;
      usage: boolean;
    }>(
      `SELECT rolname AS principal, has_schema_privilege(oid, 'public', 'USAGE') AS usage
       FROM pg_roles WHERE rolname = $1 OR (
         rolname = ANY($2::name[]) AND has_schema_privilege(oid, 'public', 'CREATE')
       ) ORDER BY principal`,
      [retiredLogin, runtimeLogins],
    );
    expect(schemaGrants.rows).toEqual([
      { principal: retiredLogin, usage: false },
    ]);

    const privilegedRoutines = await owner.query<{
      principal: string;
      routines: string[];
    }>(
      `SELECT r.rolname AS principal, array_agg(p.proname::text ORDER BY p.proname) AS routines
       FROM pg_roles r CROSS JOIN pg_proc p
       WHERE r.rolname = ANY($1::name[]) AND p.pronamespace = 'public'::regnamespace
         AND p.prosecdef AND has_function_privilege(r.oid,p.oid,'EXECUTE')
       GROUP BY principal ORDER BY principal`,
      [[...runtimeLogins, retiredLogin]],
    );
    expect(privilegedRoutines.rows).toEqual([
      {
        principal: 'deletion_worker_login',
        routines: [
          'apply_account_deletion_worker_step',
          'bind_recovery_epoch',
          'lenver_contextual_environment',
        ],
      },
      {
        principal: 'finance_login',
        routines: [
          'apply_attested_finance_command',
          'apply_attested_mvp_intent_terminal',
          'apply_mvp_contextual_authorization',
          'bind_recovery_epoch',
          'claim_mvp_write_intent',
          'insert_authorized_transaction',
          'inspect_mvp_intent_reservation',
          'inspect_mvp_intent_terminal',
          'lenver_contextual_environment',
          'lenver_lock_holder',
          'lenver_recovery_provenance',
          'lenver_session_authority',
          'list_mvp_write_intents',
          'recover_mvp_contextual_receipt',
          'recovery_marker_released',
          'reserve_attested_mvp_write_intent',
        ],
      },
      {
        principal: 'identity_login',
        routines: [
          'accept_account_deletion',
          'account_deletion_acceptance_witness',
          'account_deletion_status',
          'account_deletion_worker_witness',
          'apply_attested_identity_command',
          'bind_recovery_epoch',
          'expired_account_deletion_status_candidates',
          'lenver_contextual_environment',
          'lenver_identity_suppression_refs',
          'lenver_lock_holder',
          'lenver_recovery_provenance',
          'lenver_session_authority',
          'next_account_deletion',
          'prepare_account_deletion_evidence',
        ],
      },
      {
        principal: 'proof_issuer_login',
        routines: [
          'bind_recovery_epoch',
          'issue_attested_contextual_proof',
          'latest_account_deletion_proof',
          'lenver_contextual_environment',
          'lenver_identity_suppression_refs',
          'lenver_lock_holder',
          'lenver_recovery_provenance',
          'lenver_session_authority',
        ],
      },
    ]);

    const writableColumns = await owner.query<{
      principal: string;
      columns: string[];
    }>(
      `SELECT r.rolname AS principal,
              array_agg(c.relname || '.' || a.attname ORDER BY c.relname, a.attname) AS columns
       FROM pg_roles r CROSS JOIN pg_class c JOIN pg_attribute a ON a.attrelid = c.oid
       WHERE r.rolname = ANY($1::name[]) AND c.relnamespace = 'public'::regnamespace
         AND c.relkind IN ('r','p','v','m','f') AND a.attnum > 0 AND NOT a.attisdropped
         AND has_column_privilege(r.oid,c.oid,a.attnum,'UPDATE')
       GROUP BY principal ORDER BY principal`,
      [[...runtimeLogins, retiredLogin]],
    );
    expect(writableColumns.rows).toEqual([]);
  });

  it('drains runtime SQL while retaining one trusted operator session', async () => {
    const holder = randomUUID();
    const account = randomUUID();
    const family = randomUUID();
    const operator = await owner.query<{ pid: number }>(
      'SELECT pg_backend_pid() AS pid',
    );
    const operatorPid = operator.rows[0].pid;
    await owner.query('BEGIN');
    await bindRecoveryEpoch(owner);
    await owner.query(
      'INSERT INTO public.users(id, email, password_hash, email_verified_at) VALUES ($1, $2, $3, now())',
      [holder, `${holder}@example.test`, 'synthetic-fixture-hash'],
    );

    await owner.query(
      `INSERT INTO public.refresh_sessions (id,user_id,family_id,token_hash,expires_at,family_expires_at)
       VALUES (gen_random_uuid(),$1,$2,$3,now()+interval '1 day',now()+interval '1 day')`,
      [holder, family, randomUUID()],
    );
    await owner.query('COMMIT');
    const fixture = evidenceFixture;
    const financePool = new Pool({
      connectionString: connectionString('finance_login'),
    });
    const finance = await financePool.connect();
    finance.on('error', () => undefined);
    const runtimeConnections = runtimeLogins.slice(1).map(connectAs);
    const newConnections = [...runtimeLogins, 'lenver_sql_fixture_owner'].map(
      connectAs,
    );
    try {
      for (const client of runtimeConnections) {
        client.on('error', () => undefined);
        await client.connect();
      }
      await finance.query('BEGIN');
      await bindRecoveryEpoch(finance);
      const key = randomUUID();
      const operationRef = `accounts.create.v2:${key}`;
      const hash = '0'.repeat(64);
      const args = [account, 'Synthetic SQL fixture', 'BRL'];
      await fixture.evidence.reserve(
        operationRef,
        holder,
        hash,
        false,
        finance,
      );
      const attestation = await fixture.evidence.authorizeFinancialMutation(
        finance,
        operationRef,
        holder,
        hash,
        ['finance', 'account', args],
        family,
        'password',
      );
      const sql =
        'SELECT public.apply_attested_finance_command($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)';
      const request = [
        operationRef,
        holder,
        hash,
        'account',
        JSON.stringify(args),
        family,
        'password',
        attestation.termsDigest,
        attestation.expires,
        attestation.mac,
      ];
      const separate = connectAs('finance_login');
      try {
        await separate.connect();
        await separate.query('BEGIN');
        await bindRecoveryEpoch(separate);
        await expect(separate.query(sql, request)).rejects.toMatchObject({
          code: '42501',
        });
        await separate.query('ROLLBACK');
      } finally {
        await separate.end();
      }

      await finance.query('SAVEPOINT scoped_terms');
      const changed = [...request];
      changed[4] = JSON.stringify([account, 'Different terms', 'BRL']);
      await expect(finance.query(sql, changed)).rejects.toMatchObject({
        code: '42501',
      });
      await finance.query('ROLLBACK TO SAVEPOINT scoped_terms');
      await finance.query(sql, request);

      const preparedTransactions = await admin.query(
        'SHOW max_prepared_transactions',
      );
      expect(preparedTransactions.rows).toEqual([
        { max_prepared_transactions: '0' },
      ]);
      await admin.query(
        `ALTER DATABASE ${databaseName} ALLOW_CONNECTIONS false`,
      );
      const termination = await admin.query<{ terminated: boolean }>(
        `SELECT pg_terminate_backend(pid, 5000) AS terminated
         FROM pg_stat_activity
         WHERE datname = $1 AND backend_type = 'client backend' AND pid <> $2`,
        [databaseName, operatorPid],
      );
      expect(termination.rows).toEqual(
        runtimeLogins.map(() => ({ terminated: true })),
      );
      for (const client of newConnections) {
        await expect(client.connect()).rejects.toMatchObject({ code: '55000' });
      }
      const remaining = await admin.query(
        'SELECT pid, usename FROM pg_stat_activity WHERE datname = $1',
        [databaseName],
      );
      expect(remaining.rows).toEqual([
        { pid: operatorPid, usename: 'lenver_sql_fixture_owner' },
      ]);
      const prepared = await admin.query(
        'SELECT 1 FROM pg_prepared_xacts WHERE database = $1',
        [databaseName],
      );
      expect(prepared.rows).toEqual([]);

      const rolledBack = await owner.query(
        'SELECT 1 FROM public.accounts WHERE id = $1',
        [account],
      );
      expect(rolledBack.rows).toEqual([]);
      const receipt = await owner.query(
        'SELECT 1 FROM public.account_creation_receipts WHERE user_id = $1 AND idempotency_key = $2',
        [holder, key],
      );
      expect(receipt.rows).toEqual([]);
    } finally {
      try {
        finance.release(true);
        await financePool.end();
        await Promise.all(
          [...runtimeConnections, ...newConnections].map((client) =>
            client.end(),
          ),
        );
      } finally {
        await admin.query(
          `ALTER DATABASE ${databaseName} ALLOW_CONNECTIONS true`,
        );
        await owner.query(
          'DELETE FROM public.refresh_sessions WHERE user_id = $1',
          [holder],
        );
        await owner.query('DELETE FROM public.financial_writer_evidence_key');
        await owner.query('DELETE FROM public.users WHERE id = $1', [holder]);
      }
    }
  }, 15000);
});
