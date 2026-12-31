-- Prototype. Run only under the same approved, fenced migrator, after the
-- versioned chain and before provisioning runtime logins or unblocking ingress.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

REVOKE CREATE ON SCHEMA public FROM lenver_protected_effect;
DO $$
DECLARE
  migration_admin name := session_user;
BEGIN
  IF current_user <> session_user OR
    NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lenver_p04_temporary_creator'
      AND rolcreaterole AND NOT (rolcanlogin OR rolsuper OR rolinherit
        OR rolcreatedb OR rolreplication OR rolbypassrls)) OR
    NOT pg_has_role(session_user, 'lenver_p04_temporary_creator', 'SET')
 THEN
    RAISE EXCEPTION 'Unexpected temporary migration authority' USING ERRCODE = '42501';
  END IF;

  SET LOCAL ROLE lenver_p04_temporary_creator;
  EXECUTE format('REVOKE lenver_protected_effect FROM %I', migration_admin);
  RESET ROLE;
  IF EXISTS (
    SELECT 1 FROM pg_shdepend
    WHERE refclassid = 'pg_authid'::regclass
      AND refobjid = 'lenver_p04_temporary_creator'::regrole
      -- DROP ROLE removes the role's own temporary membership edges.
      AND classid <> 'pg_auth_members'::regclass AND deptype IN ('o', 'a')
  ) THEN
    RAISE EXCEPTION 'Temporary migration creator still owns or was granted database objects' USING ERRCODE = '42501';
  END IF;
  DROP ROLE lenver_p04_temporary_creator;
  IF EXISTS (
    SELECT 1 FROM pg_auth_members
    WHERE roleid = 'lenver_protected_effect'::regrole OR member = 'lenver_protected_effect'::regrole
  ) OR has_schema_privilege('lenver_protected_effect', 'public', 'CREATE') THEN
    RAISE EXCEPTION 'Protected ownership remains reachable' USING ERRCODE = '42501';
  END IF;
END
$$;
COMMIT;
