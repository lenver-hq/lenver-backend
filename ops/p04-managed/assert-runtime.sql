DO $$
DECLARE
  runtime name;
  group_name name;
  group_oid oid;
  login_oid oid;
BEGIN
  IF (SELECT rolcanlogin FROM pg_roles WHERE rolname='fixture_legacy')
     OR has_database_privilege('fixture_legacy', current_database(), 'CONNECT') THEN
    RAISE EXCEPTION 'Legacy login still active';
  END IF;
  IF NOT has_table_privilege('fixture_managed_maintenance', 'public.transactions', 'UPDATE') THEN
    RAISE EXCEPTION 'Managed capability fixture was not reproduced';
  END IF;

  FOREACH group_name IN ARRAY ARRAY['finance', 'identity', 'proof_issuer', 'deletion_worker']::name[]
  LOOP
    runtime := 'fixture_' || group_name;
    SELECT oid INTO STRICT login_oid FROM pg_roles WHERE rolname = runtime
      AND rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls);
    SELECT oid INTO STRICT group_oid FROM pg_roles WHERE rolname = 'lenver_' || group_name AND NOT rolcanlogin;
    IF pg_has_role(login_oid, 'fixture_managed_admin', 'MEMBER') THEN
      RAISE EXCEPTION 'Runtime can assume administration';
    END IF;
    IF NOT has_database_privilege(login_oid, current_database(), 'CONNECT')
      OR has_database_privilege(login_oid, current_database(), 'CREATE')
      OR has_schema_privilege(login_oid, 'public', 'CREATE')
      OR NOT pg_has_role(login_oid, group_oid, 'USAGE')
      OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member = login_oid
        AND (roleid <> group_oid OR admin_option OR set_option))
      OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member = group_oid)
      OR EXISTS (SELECT 1 FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace
        AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
        AND (has_any_column_privilege(login_oid, c.oid, 'INSERT,UPDATE,REFERENCES')
          OR has_table_privilege(login_oid, c.oid, 'DELETE,TRUNCATE,TRIGGER'))
      ) THEN
      RAISE EXCEPTION 'Unsafe runtime authority';
    END IF;
    IF has_function_privilege(login_oid, 'public.due_apple_account_deletions()', 'EXECUTE')
        <> (group_name = 'deletion_worker')
      OR has_function_privilege(login_oid, 'public.issue_attested_contextual_proof(text,uuid,uuid,uuid,text,uuid,bigint,text,jsonb,bigint,text,bigint,bytea)', 'EXECUTE')
        <> (group_name = 'proof_issuer')
      OR has_function_privilege(login_oid, 'public.apply_attested_finance_command(text,uuid,text,text,jsonb,uuid,text,text,bigint,bytea)', 'EXECUTE')
        <> (group_name = 'finance')
      OR has_function_privilege(login_oid, 'public.apply_attested_identity_command(text,uuid,text,jsonb,text,bigint,bytea)', 'EXECUTE')
        <> (group_name = 'identity') THEN
      RAISE EXCEPTION 'Unexpected cross-authority execute';
    END IF;
  END LOOP;
END
$$;
