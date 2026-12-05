import { Injectable, OnModuleDestroy } from '@nestjs/common';
import { COMPATIBILITY_SCHEMA_VERSION } from './schema-compatibility';
import { Pool, QueryResult, QueryResultRow } from 'pg';

@Injectable()
export class DatabaseService implements OnModuleDestroy {
  private pool: Pool;

  constructor() {
    this.pool = this.createPool(this.connectionUrl());
  }

  protected connectionUrl(): string | undefined {
    return process.env.DATABASE_URL;
  }

  private createPool(connectionString?: string): Pool {
    return new Pool({
      connectionString,
      connectionTimeoutMillis: 5_000,
    });
  }

  async query<T extends QueryResultRow = QueryResultRow>(
    text: string,
    params?: unknown[],
  ): Promise<QueryResult<T>> {
    return this.pool.query(text, params);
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

    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('statement_timeout', $1, true)", [
        `${timeoutMilliseconds}ms`,
      ]);
      const result = await client.query<T>(text);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }

  async getClient() {
    return this.pool.connect();
  }

  async authority(
    role: 'lenver_finance' | 'lenver_identity' | 'lenver_proof_issuer',
  ) {
    const result = await this.queryWithTimeout<{
      environment: string;
      version: string;
      valid: boolean;
    }>(
      `SELECT public.lenver_contextual_environment() AS environment,
         (SELECT version FROM public.lenver_schema_version WHERE singleton) AS version,
         NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
           AND r.rolcanlogin AND session_user = current_user
           AND EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid
             WHERE m.member = r.oid AND g.rolname = '${role}' AND m.inherit_option AND NOT m.admin_option)
           AND (SELECT count(*) FROM pg_auth_members WHERE member = r.oid) = 1
           AND NOT EXISTS (
             SELECT 1 FROM pg_roles authority
             WHERE authority.rolname IN ('lenver_finance', 'lenver_identity', 'lenver_proof_issuer', 'lenver_protected_effect')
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
           AND ('${role}' = 'lenver_identity' OR (
             NOT has_any_column_privilege(r.oid, 'public.users', 'INSERT,UPDATE')
             AND NOT has_any_column_privilege(r.oid, 'public.auth_identities', 'INSERT,UPDATE')
             AND NOT has_any_column_privilege(r.oid, 'public.refresh_sessions', 'INSERT,UPDATE')
             AND NOT has_table_privilege(r.oid, 'public.users', 'DELETE,TRUNCATE')
             AND NOT has_table_privilege(r.oid, 'public.auth_identities', 'DELETE,TRUNCATE')
             AND NOT has_table_privilege(r.oid, 'public.refresh_sessions', 'DELETE,TRUNCATE')
           ))
           AND ('${role}' = 'lenver_proof_issuer'
             OR NOT has_any_column_privilege(r.oid, 'public.mvp_contextual_authorizations', 'INSERT'))
           AND NOT has_any_column_privilege(r.oid, 'public.mvp_contextual_authorizations', 'UPDATE')
           AND NOT has_table_privilege(r.oid, 'public.mvp_contextual_authorizations', 'SELECT,DELETE,TRUNCATE')
           AND NOT has_table_privilege(r.oid, 'public.mvp_write_intents', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
           AND NOT has_any_column_privilege(r.oid, 'public.mvp_write_intents', 'SELECT,INSERT,UPDATE,REFERENCES')
           AND NOT has_column_privilege(r.oid, 'public.mvp_contextual_authorizations', 'environment', 'INSERT')
           AND NOT has_column_privilege(r.oid, 'public.mvp_contextual_authorizations', 'issued_at', 'INSERT')
           AND NOT has_any_column_privilege(r.oid, 'public.mvp_protected_receipt_anchors', 'INSERT,UPDATE')
           AND NOT has_table_privilege(r.oid, 'public.mvp_protected_receipt_anchors', 'SELECT,DELETE,TRUNCATE')
           AND ('${role}' = 'lenver_finance' OR (
             NOT has_any_column_privilege(r.oid, 'public.mvp_accounts', 'INSERT,UPDATE')
             AND NOT has_any_column_privilege(r.oid, 'public.mvp_balance_checks', 'INSERT,UPDATE')
             AND NOT has_any_column_privilege(r.oid, 'public.mvp_movement_versions', 'INSERT,UPDATE')
             AND NOT has_any_column_privilege(r.oid, 'public.mvp_check_replacements', 'INSERT,UPDATE')
             AND NOT has_any_column_privilege(r.oid, 'public.mvp_base_versions', 'INSERT,UPDATE')
             AND NOT has_any_column_privilege(r.oid, 'public.idempotency_keys', 'INSERT,UPDATE')
             AND NOT has_function_privilege(r.oid,
               'public.apply_mvp_contextual_authorization(uuid,uuid,uuid,text,uuid,bigint,text,jsonb)', 'EXECUTE')
           ))
           AND NOT pg_has_role(r.oid, 'lenver_protected_effect', 'MEMBER')
           AND ('${role}' <> 'lenver_finance' OR (
             has_function_privilege(r.oid, 'public.reserve_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb)', 'EXECUTE')
             AND has_function_privilege(r.oid, 'public.claim_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb)', 'EXECUTE')
             AND has_function_privilege(r.oid, 'public.close_mvp_write_intent(uuid,uuid,text,uuid)', 'EXECUTE')
             AND has_function_privilege(r.oid, 'public.list_mvp_write_intents(uuid,uuid,text)', 'EXECUTE')
             AND has_function_privilege(r.oid, 'public.acknowledge_mvp_write_intent(uuid,uuid,text,uuid)', 'EXECUTE')
           ))
           AND ('${role}' = 'lenver_finance' OR (
             NOT has_function_privilege(r.oid, 'public.reserve_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb)', 'EXECUTE')
             AND NOT has_function_privilege(r.oid, 'public.claim_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb)', 'EXECUTE')
             AND NOT has_function_privilege(r.oid, 'public.close_mvp_write_intent(uuid,uuid,text,uuid)', 'EXECUTE')
             AND NOT has_function_privilege(r.oid, 'public.list_mvp_write_intents(uuid,uuid,text)', 'EXECUTE')
             AND NOT has_function_privilege(r.oid, 'public.acknowledge_mvp_write_intent(uuid,uuid,text,uuid)', 'EXECUTE')
           ))
           AND NOT pg_has_role(r.oid, d.datdba, 'MEMBER')
           AND NOT EXISTS (SELECT 1 FROM pg_shdepend s WHERE s.refobjid = r.oid
             AND s.refclassid = 'pg_authid'::regclass AND s.deptype IN ('a', 'o')) AS valid
       FROM pg_roles r CROSS JOIN pg_database d
       WHERE r.rolname = session_user AND d.datname = current_database()`,
      1500,
    );
    const record = result.rows[0];
    if (!record?.valid || record.version !== COMPATIBILITY_SCHEMA_VERSION) {
      throw new Error('Database authority is not ready');
    }
    return record.environment;
  }

  async onModuleDestroy() {
    await this.pool.end();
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
