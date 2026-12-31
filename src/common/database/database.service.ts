import {
  beginAuthorizedTransaction,
  commitTransaction,
  recoveryEpochContext,
  releaseTransactionClient,
  rollbackTransaction,
} from './recovery-epoch-context';
import { Injectable, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { readFileSync } from 'node:fs';
import { checkServerIdentity } from 'node:tls';
import { COMPATIBILITY_SCHEMA_VERSION } from './schema-compatibility';
import {
  Pool,
  QueryResult,
  QueryResultRow,
  type PoolClient,
  type PoolConfig,
} from 'pg';
import {
  assertSyntheticStagingDatabaseConnection,
  syntheticStagingRequested,
} from '../synthetic-staging';

@Injectable()
export class DatabaseService implements OnModuleDestroy {
  private pool?: Pool;

  constructor() {
    const connectionUrl = this.connectionUrl();
    if (
      syntheticStagingRequested() &&
      !connectionUrl &&
      this.optionalWhenSyntheticStaging()
    )
      return;
    assertSyntheticStagingDatabaseConnection(
      this.constructor.name,
      connectionUrl,
    );
    this.pool = this.createPool(connectionUrl);
  }

  protected connectionUrl(): string | undefined {
    return process.env.DATABASE_URL;
  }

  protected optionalWhenSyntheticStaging(): boolean {
    return false;
  }

  private requirePool(): Pool {
    if (!this.pool) throw new Error('Database connection is not configured');
    return this.pool;
  }

  private createPool(connectionString?: string): Pool {
    const connectionUrl = connectionString
      ? new URL(connectionString)
      : undefined;
    const sslMode = connectionUrl?.searchParams.get('sslmode');
    const tlsHostname = connectionUrl?.hostname.replace(/^\[|\]$/g, '');
    let poolConnectionString = connectionString;
    let ssl: PoolConfig['ssl'];
    if (sslMode === 'verify-full' && connectionUrl) {
      const rootCertificate = connectionUrl.searchParams.get('sslrootcert');
      const clientCertificate = connectionUrl.searchParams.get('sslcert');
      const clientKey = connectionUrl.searchParams.get('sslkey');
      ssl = {
        rejectUnauthorized: true,
        checkServerIdentity: (
          _servername: string,
          certificate: Parameters<typeof checkServerIdentity>[1],
        ) => checkServerIdentity(tlsHostname ?? '', certificate),
        ...(rootCertificate ? { ca: readFileSync(rootCertificate) } : {}),
        ...(clientCertificate ? { cert: readFileSync(clientCertificate) } : {}),
        ...(clientKey ? { key: readFileSync(clientKey) } : {}),
      };
      for (const parameter of [
        'sslmode',
        'sslrootcert',
        'sslcert',
        'sslkey',
        'ssl',
        'channel_binding',
      ]) {
        connectionUrl.searchParams.delete(parameter);
      }
      poolConnectionString = connectionUrl.toString();
    } else if (sslMode === 'require') {
      ssl = { rejectUnauthorized: false };
    }
    return new Pool({
      connectionString: poolConnectionString,
      ...(ssl ? { ssl } : {}),
      ...(ssl ? { enableChannelBinding: true } : {}),
      connectionTimeoutMillis: process.env.LENVER_PORTFOLIO_MODE === 'postgres-v1' ? 15_000 : 5_000,
    });
  }

  async query<T extends QueryResultRow = QueryResultRow>(
    text: string,
    params?: unknown[],
  ): Promise<QueryResult<T>> {
    if (!recoveryEpochContext.getStore())
      return this.requirePool().query(text, params);
    return this.scopedQuery<T>(text, params);
  }

  async queryWithTimeout<T extends QueryResultRow = QueryResultRow>(
    text: string,
    timeoutMilliseconds: number,
  ): Promise<QueryResult<T>> {
    if (
      !Number.isSafeInteger(timeoutMilliseconds) ||
      timeoutMilliseconds < 1 ||
      timeoutMilliseconds > 30_000
    ) {
      throw new RangeError(
        'Query timeout must be between 1 and 30000 milliseconds',
      );
    }

    return this.scopedQuery<T>(text, undefined, timeoutMilliseconds);
  }

  private async scopedQuery<T extends QueryResultRow>(
    text: string,
    params?: unknown[],
    timeoutMilliseconds?: number,
  ): Promise<QueryResult<T>> {
    const client = await this.requirePool().connect();
    try {
      await beginAuthorizedTransaction(client);
      if (timeoutMilliseconds !== undefined)
        await client.query("SELECT set_config('statement_timeout', $1, true)", [
          `${timeoutMilliseconds}ms`,
        ]);
      const result = await client.query<T>(text, params);
      await commitTransaction(client);
      return result;
    } catch (error) {
      await rollbackTransaction(client);
      throw error;
    } finally {
      releaseTransactionClient(client);
    }
  }

  async getClient(): Promise<PoolClient> {
    return this.requirePool().connect();
  }

  async authority(
    role:
      | 'lenver_finance'
      | 'lenver_identity'
      | 'lenver_proof_issuer'
      | 'lenver_deletion_worker',
  ) {
    const result = await this.queryWithTimeout<{
      environment: string;
      version: string;
      valid: boolean;
      recoveryCapable: boolean;
    }>(
      `SELECT public.lenver_contextual_environment() AS environment,
         (SELECT version FROM public.lenver_schema_version WHERE singleton) AS version,
         to_regclass('public.recovery_epoch_projection') IS NOT NULL
           AND to_regclass('public.recovery_blocked_holders') IS NOT NULL
           AND to_regprocedure('public.bind_recovery_epoch(text,text,text,text)') IS NOT NULL
           AND to_regprocedure('public.current_bound_recovery_epoch()') IS NOT NULL
           AND to_regprocedure('public.require_recovery_epoch()') IS NOT NULL
           AND to_regprocedure('public.stamp_session_recovery_epoch()') IS NOT NULL
           AND to_regprocedure('public.reapply_recovery_epoch(bigint,text,text,text,jsonb,uuid[],uuid[])') IS NOT NULL
           AND to_regprocedure('public.release_recovery_marker(text,text,text,text,text)') IS NOT NULL
           AND to_regprocedure('public.recovery_marker_released(text,text,text,text,text)') IS NOT NULL
           AND to_regprocedure('public.rearm_recovery_marker(text,text,text,text)') IS NOT NULL
           AND to_regprocedure('public.invalidate_recovery_release()') IS NOT NULL
           AND EXISTS (SELECT FROM pg_attribute WHERE attrelid = to_regclass('public.recovery_epoch_projection')
             AND attname = 'release_digest' AND NOT attisdropped)
           AND EXISTS (SELECT FROM pg_trigger WHERE tgrelid = to_regclass('public.recovery_epoch_projection')
             AND tgname = 'invalidate_recovery_release' AND NOT tgisinternal)
           AND EXISTS (SELECT FROM pg_roles WHERE rolname = 'lenver_recovery_release_operator' AND NOT rolcanlogin)
           AND EXISTS (SELECT FROM pg_attribute WHERE attrelid = 'public.refresh_sessions'::regclass
             AND attname = 'authority_epoch' AND NOT attisdropped) AS "recoveryCapable",
         NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
           AND r.rolcanlogin AND session_user = current_user
           AND EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid
             WHERE m.member = r.oid AND g.rolname = '${role}' AND m.inherit_option AND NOT m.admin_option)
           AND (SELECT count(*) FROM pg_auth_members WHERE member = r.oid) = 1
           AND NOT EXISTS (
             SELECT 1 FROM pg_roles authority
             WHERE authority.rolname IN ('lenver_finance', 'lenver_identity', 'lenver_proof_issuer', 'lenver_deletion_worker', 'lenver_protected_effect')
               AND (authority.rolcanlogin OR authority.rolsuper OR authority.rolcreatedb OR authority.rolcreaterole
                 OR authority.rolreplication OR authority.rolbypassrls
                 OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member = authority.oid)
                 OR (authority.rolname = 'lenver_protected_effect'
                   AND EXISTS (SELECT 1 FROM pg_auth_members WHERE roleid = authority.oid))
                 OR (authority.rolname <> 'lenver_protected_effect'
                   AND EXISTS (SELECT 1 FROM pg_shdepend WHERE refobjid = authority.oid
                     AND refclassid = 'pg_authid'::regclass AND deptype = 'o')))
           )
           AND NOT has_schema_privilege(r.oid, 'public', 'CREATE')
           AND NOT EXISTS (
             SELECT 1 FROM pg_class c
             WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r','p','v','m','f')
               AND (has_any_column_privilege(r.oid, c.oid, 'INSERT,UPDATE,REFERENCES')
                 OR has_table_privilege(r.oid, c.oid, 'DELETE,TRUNCATE,TRIGGER'))
           )
           AND NOT has_any_column_privilege(r.oid, 'public.financial_writer_evidence_key', 'SELECT')
           AND COALESCE(has_function_privilege(r.oid, to_regprocedure(
             'public.issue_attested_contextual_proof(text,uuid,uuid,uuid,text,uuid,bigint,text,jsonb,bigint,text,bigint,bytea)'
           ), 'EXECUTE'), false) = ('${role}' = 'lenver_proof_issuer')
           AND NOT has_any_column_privilege(r.oid, 'public.mvp_contextual_authorizations', 'UPDATE')
           AND NOT has_table_privilege(r.oid, 'public.mvp_contextual_authorizations', 'SELECT,DELETE,TRUNCATE')
           AND NOT has_table_privilege(r.oid, 'public.mvp_write_intents', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
           AND NOT has_any_column_privilege(r.oid, 'public.mvp_write_intents', 'SELECT,INSERT,UPDATE,REFERENCES')
           AND NOT has_column_privilege(r.oid, 'public.mvp_contextual_authorizations', 'environment', 'INSERT')
           AND NOT has_column_privilege(r.oid, 'public.mvp_contextual_authorizations', 'issued_at', 'INSERT')
           AND NOT has_any_column_privilege(r.oid, 'public.mvp_protected_receipt_anchors', 'INSERT,UPDATE')
           AND NOT has_table_privilege(r.oid, 'public.mvp_protected_receipt_anchors', 'SELECT,DELETE,TRUNCATE')
           AND NOT has_function_privilege(r.oid,
             'public.apply_mvp_contextual_authorization(uuid,uuid,uuid,text,uuid,bigint,text,jsonb)', 'EXECUTE')
           AND NOT has_function_privilege(r.oid,
             'public.accept_account_deletion(uuid,uuid,text,uuid,uuid,text,text)', 'EXECUTE')
           AND COALESCE(has_function_privilege(r.oid, to_regprocedure(
             'public.apply_mvp_contextual_authorization(uuid,uuid,uuid,text,uuid,bigint,text,jsonb,text,bigint,bytea)'
           ), 'EXECUTE'), false) = ('${role}' = 'lenver_finance')
           AND COALESCE(has_function_privilege(r.oid, to_regprocedure(
             'public.accept_account_deletion(uuid,uuid,text,uuid,uuid,text,text,text,bigint,bytea)'
           ), 'EXECUTE'), false) = ('${role}' = 'lenver_identity')
           AND NOT COALESCE(has_function_privilege(r.oid, to_regprocedure(
             'public.insert_authorized_transaction_row(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)'
           ), 'EXECUTE'), false)
           AND NOT pg_has_role(r.oid, 'lenver_protected_effect', 'MEMBER')
           AND NOT has_function_privilege(r.oid, 'public.reserve_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb)', 'EXECUTE')
           AND NOT has_function_privilege(r.oid, 'public.close_mvp_write_intent(uuid,uuid,text,uuid)', 'EXECUTE')
           AND NOT has_function_privilege(r.oid, 'public.acknowledge_mvp_write_intent(uuid,uuid,text,uuid)', 'EXECUTE')
           AND COALESCE(has_function_privilege(r.oid, to_regprocedure(
             'public.apply_attested_finance_command(text,uuid,text,text,jsonb,uuid,text,text,bigint,bytea)'
           ), 'EXECUTE'), false) = ('${role}' = 'lenver_finance')
           AND COALESCE(has_function_privilege(r.oid, to_regprocedure(
             'public.reserve_attested_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb,text,text,bigint,bytea)'
           ), 'EXECUTE'), false) = ('${role}' = 'lenver_finance')
           AND COALESCE(has_function_privilege(r.oid, to_regprocedure(
             'public.apply_attested_mvp_intent_terminal(uuid,uuid,text,uuid,text,text,text,bigint,bytea)'
           ), 'EXECUTE'), false) = ('${role}' = 'lenver_finance')
           AND COALESCE(has_function_privilege(r.oid, to_regprocedure(
             'public.apply_attested_identity_command(text,uuid,text,jsonb,text,bigint,bytea)'
           ), 'EXECUTE'), false) = ('${role}' = 'lenver_identity')
           AND COALESCE(has_function_privilege(r.oid, to_regprocedure(
             'public.recovery_marker_released(text,text,text,text,text)'
           ), 'EXECUTE'), false) = ('${role}' = 'lenver_finance')
           AND has_function_privilege(r.oid, 'public.claim_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb)', 'EXECUTE')
             = ('${role}' = 'lenver_finance')
           AND has_function_privilege(r.oid, 'public.list_mvp_write_intents(uuid,uuid,text)', 'EXECUTE')
             = ('${role}' = 'lenver_finance')
           AND (to_regprocedure('public.apply_apple_account_deletion_step(uuid,uuid,text,bigint,text,bytea)') IS NULL OR (
             has_function_privilege(r.oid, to_regprocedure('public.apply_apple_account_deletion_step(uuid,uuid,text,bigint,text,bytea)'), 'EXECUTE')
               = ('${role}' = 'lenver_deletion_worker')
             AND has_function_privilege(r.oid, to_regprocedure('public.due_apple_account_deletions()'), 'EXECUTE')
               = ('${role}' = 'lenver_deletion_worker')
           ))
           AND ('${role}' <> 'lenver_deletion_worker' OR (
             has_function_privilege(r.oid,
               'public.apply_account_deletion_worker_step(uuid,uuid,text,bigint,bigint,text,bytea)', 'EXECUTE')
             AND has_function_privilege(r.oid, 'public.lenver_contextual_environment()', 'EXECUTE')
             AND (SELECT count(*) FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace
               AND p.prosecdef AND has_function_privilege(r.oid, p.oid, 'EXECUTE')) =
               (CASE WHEN to_regprocedure('public.bind_recovery_epoch(text,text,text,text)') IS NULL THEN 2 ELSE 3 END
                 + CASE WHEN to_regprocedure('public.apply_apple_account_deletion_step(uuid,uuid,text,bigint,text,bytea)') IS NULL THEN 0 ELSE 2 END)
             AND NOT has_any_column_privilege(r.oid, 'public.deletion_worker_evidence_key', 'SELECT,INSERT,UPDATE')
             AND NOT has_table_privilege(r.oid, 'public.deletion_worker_evidence_key', 'DELETE,TRUNCATE')
             AND NOT has_any_column_privilege(r.oid, 'public.account_deletion_requests', 'SELECT,INSERT,UPDATE')
             AND NOT has_table_privilege(r.oid, 'public.account_deletion_requests', 'DELETE,TRUNCATE')
             AND NOT has_any_column_privilege(r.oid, 'public.account_deletion_tombstones', 'SELECT,INSERT,UPDATE')
             AND NOT has_table_privilege(r.oid, 'public.account_deletion_tombstones', 'DELETE,TRUNCATE')
           ))
           AND NOT pg_has_role(r.oid, d.datdba, 'MEMBER')
           AND NOT EXISTS (SELECT 1 FROM pg_shdepend s WHERE s.refobjid = r.oid
             AND s.refclassid = 'pg_authid'::regclass AND s.deptype IN ('a', 'o')) AS valid
       FROM pg_roles r CROSS JOIN pg_database d
       WHERE r.rolname = session_user AND d.datname = current_database()`,
      1500,
    );
    const record = result.rows[0];
    if (
      !record?.valid ||
      !record.recoveryCapable ||
      record.version !== COMPATIBILITY_SCHEMA_VERSION
    ) {
      throw new Error('Database authority is not ready');
    }
    return record.environment;
  }

  async onModuleDestroy() {
    await this.pool?.end();
  }
}

@Injectable()
export class IdentityDatabaseService extends DatabaseService {
  protected override connectionUrl() {
    return process.env.IDENTITY_DATABASE_URL;
  }
}

@Injectable()
export class ProofIssuerDatabaseService extends DatabaseService {
  protected override connectionUrl() {
    return process.env.PROOF_ISSUER_DATABASE_URL;
  }
}

@Injectable()
export class DeletionWorkerDatabaseService
  extends DatabaseService
  implements OnModuleInit
{
  protected override optionalWhenSyntheticStaging() {
    return true;
  }

  protected override connectionUrl() {
    return process.env.DELETION_WORKER_DATABASE_URL;
  }

  async onModuleInit() {
    if (syntheticStagingRequested()) return;
    if (
      process.env.NODE_ENV !== 'production' &&
      process.env.DELETION_WORKER_DATABASE_URL
    )
      await this.authority('lenver_deletion_worker');
  }
}
