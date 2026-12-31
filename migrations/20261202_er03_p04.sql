-- ER03-P04.1/P04.2 authority split. Run as the schema owner after quiescing the legacy runtime.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

-- This pin is supplied by the operator after verifying the external approval,
-- the destination, and the disposition of every role. Never derive it from
-- the target at application time. A trusted migrator remains a precondition.
DO $$
DECLARE
  expected text := current_setting('lenver_p04.approved_catalog_sha256', true);
  actual text;
BEGIN
  IF session_user <> current_user OR expected IS NULL OR expected !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'Approved authority catalog is required' USING ERRCODE = '42501';
  END IF;
  SELECT catalog_digest INTO STRICT actual FROM (
    -- PostgreSQL >=16. No password verifier, secret, or customer row is read.
    SELECT encode(sha256(convert_to(jsonb_build_object(
      'database', (SELECT jsonb_build_array(oid, datname, datdba, datacl, datallowconn)
        FROM pg_catalog.pg_database WHERE datname = current_database()),
      'session_user', session_user,
      'effective_role', current_user,
      'server_version_num', current_setting('server_version_num'),
      'roles', (SELECT jsonb_agg(jsonb_build_array(oid, rolname, rolsuper, rolinherit, rolcreaterole,
        rolcreatedb, rolcanlogin, rolreplication, rolbypassrls, rolconnlimit,
        extract(epoch FROM rolvaliduntil)::text, rolconfig) ORDER BY oid)
        FROM pg_catalog.pg_roles),
      'memberships', (SELECT coalesce(jsonb_agg(jsonb_build_array(roleid, member, grantor,
        admin_option, inherit_option, set_option) ORDER BY roleid, member, grantor), '[]'::jsonb)
        FROM pg_catalog.pg_auth_members),
      'public_schema', (SELECT jsonb_build_array(oid, nspowner, nspacl)
        FROM pg_catalog.pg_namespace WHERE nspname = 'public'),
      'role_overrides', (SELECT coalesce(jsonb_agg(jsonb_build_array(setdatabase, setrole, setconfig) ORDER BY setdatabase, setrole), '[]'::jsonb)
        FROM pg_catalog.pg_db_role_setting
        WHERE setdatabase IN (0, (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database()))),
      'public_acl', jsonb_build_object(
        'tables', (SELECT jsonb_agg(jsonb_build_array(oid, relowner, relacl, relrowsecurity, relforcerowsecurity) ORDER BY oid)
          FROM pg_catalog.pg_class WHERE relnamespace = 'public'::regnamespace),
        'columns', (SELECT jsonb_agg(jsonb_build_array(attrelid, attnum, attacl) ORDER BY attrelid, attnum)
          FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
          WHERE c.relnamespace = 'public'::regnamespace AND a.attacl IS NOT NULL),
        'routines', (SELECT jsonb_agg(jsonb_build_array(oid, proowner, proacl, prosecdef, proconfig) ORDER BY oid)
          FROM pg_catalog.pg_proc WHERE pronamespace = 'public'::regnamespace),
        'defaults', (SELECT jsonb_agg(jsonb_build_array(oid, defaclrole, defaclnamespace, defaclobjtype, defaclacl) ORDER BY oid)
          FROM pg_catalog.pg_default_acl WHERE defaclnamespace IN (0, 'public'::regnamespace))
      ),
      'role_dependencies', (SELECT coalesce(jsonb_agg(jsonb_build_array(dbid, classid, objid, objsubid, refobjid, deptype)
        ORDER BY dbid, classid, objid, objsubid, refobjid, deptype), '[]'::jsonb)
        FROM pg_catalog.pg_shdepend
        WHERE refclassid = 'pg_catalog.pg_authid'::regclass
          AND dbid IN (0, (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())))
    )::text, 'UTF8')), 'hex') AS catalog_digest
  ) AS snapshot;
  IF actual IS DISTINCT FROM expected THEN
    RAISE EXCEPTION 'Unapproved authority catalog or destination' USING ERRCODE = '42501';
  END IF;
END
$$;

-- Groups are cluster-wide. Reuse an existing group only before any login has been provisioned.
DO $$
DECLARE
  role_name name;
  migration_admin name := current_user;
BEGIN
  FOREACH role_name IN ARRAY ARRAY[
    'lenver_finance', 'lenver_identity', 'lenver_proof_issuer', 'lenver_protected_effect'
  ] LOOP
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = role_name) THEN
      IF role_name = 'lenver_protected_effect' THEN
        CREATE ROLE lenver_p04_temporary_creator NOLOGIN CREATEROLE NOINHERIT
          NOSUPERUSER NOCREATEDB NOREPLICATION NOBYPASSRLS;
        EXECUTE format('GRANT lenver_p04_temporary_creator TO %I WITH SET TRUE, INHERIT FALSE', migration_admin);
        SET LOCAL ROLE lenver_p04_temporary_creator;
        CREATE ROLE lenver_protected_effect NOLOGIN;
        EXECUTE format('GRANT lenver_protected_effect TO %I WITH ADMIN TRUE, SET TRUE, INHERIT TRUE', migration_admin);
        RESET ROLE;
      ELSE
        EXECUTE format('CREATE ROLE %I NOLOGIN', role_name);
      END IF;
    ELSIF EXISTS (
      SELECT FROM pg_roles r WHERE r.rolname = role_name
        AND (r.rolcanlogin OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication
          OR r.rolbypassrls OR r.rolconfig IS NOT NULL OR EXISTS (
            SELECT FROM pg_auth_members WHERE member = r.oid OR roleid = r.oid
          ))
    ) THEN
      RAISE EXCEPTION 'An existing Lenver authority group is not isolated';
    END IF;
  END LOOP;
END
$$;

DO $$
DECLARE
  legacy name := NULLIF(current_setting('lenver_p04.legacy_runtime', true), '');
  legacy_oid oid;
  granted_role name;
  column_grant record;
BEGIN
  IF (SELECT version FROM public.lenver_schema_version WHERE singleton)
      IS DISTINCT FROM '20261130_v4_contextual_reauth_guard' THEN
    RAISE EXCEPTION 'ER03-P04 requires the V4 contextual guard schema';
  END IF;
  IF legacy = current_user THEN
    RAISE EXCEPTION 'The migration owner cannot be retired as an application login';
  END IF;
  IF legacy IS NULL THEN
    RETURN;
  END IF;
  -- The administrator must quiesce and prevent new legacy connections during cutover.
  IF EXISTS (SELECT 1 FROM pg_stat_activity WHERE usename = legacy) THEN
    RAISE EXCEPTION 'Disconnect legacy runtime sessions before installing the authority split';
  END IF;
  SELECT oid INTO STRICT legacy_oid FROM pg_roles
    WHERE rolname = legacy AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls);
  IF EXISTS (
    SELECT 1 FROM pg_shdepend WHERE refclassid = 'pg_authid'::regclass
      AND refobjid = legacy_oid AND deptype = 'o'
  ) THEN
    RAISE EXCEPTION 'Transfer legacy runtime ownership before installing the authority split';
  END IF;
  EXECUTE format('ALTER ROLE %I NOLOGIN', legacy);
  FOR granted_role IN
    SELECT r.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid
    WHERE m.member = legacy_oid
  LOOP
    EXECUTE format('REVOKE %I FROM %I CASCADE', granted_role, legacy);
  END LOOP;

  EXECUTE format('REVOKE ALL ON DATABASE %I FROM %I CASCADE', current_database(), legacy);
  EXECUTE format('REVOKE ALL ON SCHEMA public FROM %I CASCADE', legacy);
  EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %I CASCADE', legacy);
  EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %I CASCADE', legacy);
  EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA public FROM %I CASCADE', legacy);
  -- Table-level REVOKE leaves independent column ACL entries.
  FOR column_grant IN
    SELECT c.relname, a.attname
    FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
    WHERE c.relnamespace = 'public'::regnamespace AND a.attnum > 0
      AND EXISTS (SELECT 1 FROM aclexplode(a.attacl) x WHERE x.grantee = legacy_oid)
  LOOP
    EXECUTE format('REVOKE ALL (%I) ON public.%I FROM %I CASCADE',
      column_grant.attname, column_grant.relname, legacy);
  END LOOP;

  -- Fail closed for grants outside the known layout or granted by another owner.
  IF EXISTS (
    SELECT 1 FROM pg_shdepend WHERE refclassid = 'pg_authid'::regclass
      AND refobjid = legacy_oid AND deptype = 'a'
      AND dbid IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))
  ) OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member = legacy_oid) THEN
    RAISE EXCEPTION 'Unexpected legacy privileges remain after revocation';
  END IF;
END
$$;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
DO $$
DECLARE
  column_grant record;
BEGIN
  FOR column_grant IN
    SELECT c.relname, a.attname
    FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
    WHERE c.relnamespace = 'public'::regnamespace AND a.attnum > 0
      AND EXISTS (SELECT 1 FROM aclexplode(a.attacl) x WHERE x.grantee = 0)
  LOOP
    EXECUTE format('REVOKE ALL (%I) ON public.%I FROM PUBLIC CASCADE',
      column_grant.attname, column_grant.relname);
  END LOOP;
END
$$;
REVOKE EXECUTE ON FUNCTION public.track_mvp_check_resolution() FROM PUBLIC;

-- Refuse a cutover with unclassified owners or direct grants, including an omitted legacy login.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = current_database()
      AND datdba = (current_user::regrole)::oid)
    OR NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'public'
      AND nspowner IN ((current_user::regrole)::oid, ('pg_database_owner'::regrole)::oid))
    OR EXISTS (
      SELECT 1 FROM pg_default_acl d CROSS JOIN LATERAL aclexplode(d.defaclacl) x
      WHERE d.defaclrole = (current_user::regrole)::oid
        AND d.defaclnamespace IN (0, 'public'::regnamespace::oid)
        AND d.defaclobjtype IN ('r', 'S', 'f')
        AND x.grantee <> d.defaclrole
    )
    OR EXISTS (
      SELECT 1 FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace
      AND (c.relowner <> (current_user::regrole)::oid OR EXISTS (
        SELECT 1 FROM aclexplode(c.relacl) x WHERE x.grantee <> c.relowner
      ))
    ) OR EXISTS (
      SELECT 1 FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
      WHERE c.relnamespace = 'public'::regnamespace
        AND EXISTS (SELECT 1 FROM aclexplode(a.attacl) x WHERE x.grantee <> c.relowner)
    ) OR EXISTS (
      SELECT 1 FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace
      AND (p.proowner <> (current_user::regrole)::oid OR EXISTS (
        SELECT 1 FROM aclexplode(p.proacl) x WHERE x.grantee <> 0 AND x.grantee <> p.proowner
      ))
    ) OR EXISTS (
      SELECT 1 FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) x
      WHERE n.nspname = 'public' AND x.grantee <> n.nspowner
    ) THEN
    RAISE EXCEPTION 'Unclassified ownership or grants in the Lenver schema';
  END IF;
END
$$;


GRANT SELECT ON public.lenver_schema_version TO lenver_identity, lenver_proof_issuer;
GRANT USAGE ON SCHEMA public TO lenver_finance, lenver_identity, lenver_proof_issuer, lenver_protected_effect;

GRANT SELECT, INSERT ON public.users, public.auth_identities, public.refresh_sessions,
  public.identity_method_receipts TO lenver_identity;
GRANT SELECT, INSERT, DELETE ON public.identity_email_proofs, public.identity_password_changes TO lenver_identity;
GRANT UPDATE (email, password_hash, email_verified_at) ON public.users TO lenver_identity;
GRANT UPDATE (provider_email, is_private_email, provider_refresh_token_ciphertext,
  last_provider_validation_at, revoked_at, unlinked_at) ON public.auth_identities TO lenver_identity;
GRANT UPDATE (revoked_at) ON public.refresh_sessions TO lenver_identity;
GRANT UPDATE (email, proof_hash, family_id, expires_at, consumed_at, attempts) ON public.identity_email_proofs TO lenver_identity;
GRANT UPDATE (committed_at) ON public.identity_password_changes TO lenver_identity;

-- Issuance rechecks the same identity inside the transaction that inserts the proof.
GRANT SELECT (id, password_hash, email_verified_at) ON public.users TO lenver_proof_issuer;
GRANT SELECT (id, user_id, provider, provider_subject, revoked_at, unlinked_at)
  ON public.auth_identities TO lenver_proof_issuer;
GRANT SELECT (user_id, family_id, auth_identity_id, revoked_at)
  ON public.refresh_sessions TO lenver_proof_issuer;

GRANT SELECT ON public.categories, public.lenver_schema_version, public.mvp_effective_movements,
  public.mvp_check_resolution_state, public.mvp_check_resolution_events, public.mvp_check_replacements TO lenver_finance;
GRANT SELECT, INSERT ON public.accounts, public.transactions, public.idempotency_keys,
  public.mvp_accounts, public.mvp_balance_checks, public.mvp_expense_recoveries,
  public.mvp_movement_versions, public.mvp_base_versions, public.mvp_attribution_versions TO lenver_finance;
GRANT UPDATE (name) ON public.accounts TO lenver_finance;
GRANT UPDATE (created_at) ON public.idempotency_keys TO lenver_finance;
GRANT UPDATE (revision) ON public.mvp_accounts TO lenver_finance;

CREATE OR REPLACE FUNCTION public.lenver_lock_holder(holder uuid) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT NULL::void FROM public.users WHERE id = holder FOR UPDATE
$$;
REVOKE ALL ON FUNCTION public.lenver_lock_holder(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.lenver_lock_holder(uuid) TO lenver_finance, lenver_identity, lenver_proof_issuer, lenver_protected_effect;

CREATE OR REPLACE FUNCTION public.lenver_session_authority(holder uuid, family uuid, method text)
RETURNS TABLE(email text, password_verified boolean, has_password boolean, has_apple boolean, financial_access boolean)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH locked_session AS MATERIALIZED (
    SELECT u.email::text AS email,
      u.email_verified_at IS NOT NULL AS password_verified,
      u.password_hash IS NOT NULL AS has_password,
      EXISTS (SELECT 1 FROM public.auth_identities a
        WHERE a.user_id = u.id AND a.revoked_at IS NULL AND a.unlinked_at IS NULL) AS has_apple,
      method = 'apple' OR u.email_verified_at IS NOT NULL AS financial_access,
      LEAST(s.expires_at, s.family_expires_at) AS deadline
    FROM public.refresh_sessions s
    JOIN public.users u ON u.id = s.user_id
    WHERE s.user_id = holder AND s.family_id = family AND s.revoked_at IS NULL
      AND clock_timestamp() < LEAST(s.expires_at, s.family_expires_at)
      AND s.family_expires_at IS NOT NULL
      AND ((method = 'password' AND s.auth_identity_id IS NULL AND u.password_hash IS NOT NULL)
        OR (method = 'apple' AND EXISTS (
          SELECT 1 FROM public.auth_identities i
          WHERE i.id = s.auth_identity_id AND i.user_id = u.id AND i.revoked_at IS NULL AND i.unlinked_at IS NULL
          FOR SHARE
        )))
    ORDER BY deadline DESC, s.id
    LIMIT 1 FOR SHARE OF s
  )
  SELECT s.email, s.password_verified, s.has_password, s.has_apple, s.financial_access
  FROM locked_session s WHERE clock_timestamp() < s.deadline
$$;
REVOKE ALL ON FUNCTION public.lenver_session_authority(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.lenver_session_authority(uuid, uuid, text) TO lenver_finance, lenver_identity, lenver_proof_issuer, lenver_protected_effect;

CREATE TABLE public.lenver_environment (
  singleton boolean PRIMARY KEY CHECK (singleton),
  authority_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid()
);
INSERT INTO public.lenver_environment (singleton) VALUES (true);
CREATE FUNCTION public.lenver_contextual_environment() RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT authority_id FROM public.lenver_environment WHERE singleton
$$;
REVOKE ALL ON FUNCTION public.lenver_contextual_environment() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.lenver_contextual_environment() TO lenver_finance, lenver_identity, lenver_proof_issuer, lenver_protected_effect;

CREATE TABLE public.mvp_contextual_authorizations (
  id uuid PRIMARY KEY,
  holder uuid NOT NULL REFERENCES public.users(id),
  family uuid NOT NULL,
  method text NOT NULL CHECK (method IN ('password', 'apple')),
  environment uuid NOT NULL DEFAULT public.lenver_contextual_environment(),
  session_expires_at timestamptz NOT NULL,
  intent uuid NOT NULL,
  revision bigint NOT NULL CHECK (revision > 0),
  request_hash text NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
  terms jsonb NOT NULL CHECK (terms->>'action' IN ('correct', 'invalidate', 'replace_check', 'suspend_base', 'correct_base')),
  issued_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
GRANT INSERT (id, holder, family, method, intent, revision, request_hash, terms, session_expires_at)
  ON public.mvp_contextual_authorizations TO lenver_proof_issuer;
GRANT SELECT, DELETE ON public.mvp_contextual_authorizations TO lenver_protected_effect;
GRANT SELECT ON public.mvp_effective_movements TO lenver_protected_effect;
GRANT SELECT, INSERT ON public.mvp_balance_checks, public.mvp_movement_versions, public.mvp_base_versions,
  public.mvp_check_replacements, public.idempotency_keys TO lenver_protected_effect;
GRANT SELECT ON public.mvp_accounts TO lenver_protected_effect;
GRANT UPDATE (revision, base_minor, coverage_start, confirmed_at, base_suspended) ON public.mvp_accounts TO lenver_protected_effect;

CREATE FUNCTION public.guard_protected_receipt() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NEW.response->>'action' IN ('correct', 'invalidate', 'replace_check', 'suspend_base', 'correct_base')
    AND current_user <> 'lenver_protected_effect' THEN
    RAISE EXCEPTION 'Contextual authorization is required for this receipt' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER mvp_protected_receipt BEFORE INSERT OR UPDATE OF response ON public.idempotency_keys
FOR EACH ROW EXECUTE FUNCTION public.guard_protected_receipt();


CREATE OR REPLACE FUNCTION public.write_mvp_movement_version()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active public.mvp_accounts%ROWTYPE;
  movement public.mvp_effective_movements%ROWTYPE;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'Movement versions are immutable' USING ERRCODE = '23514';
  END IF;
  IF NEW.action IN ('correct', 'invalidate') AND current_user <> 'lenver_protected_effect' THEN
    RAISE EXCEPTION 'Contextual authorization required' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO STRICT active FROM public.mvp_accounts
    WHERE user_id = NEW.user_id AND account_id = NEW.account_id FOR NO KEY UPDATE;
  SELECT * INTO STRICT movement FROM public.mvp_effective_movements
    WHERE user_id = NEW.user_id AND account_id = NEW.account_id AND id = NEW.transaction_id;
  IF active.revision + 1 <> NEW.mvp_revision OR movement.invalidated THEN
    RAISE EXCEPTION 'Movement version is stale or invalidated' USING ERRCODE = '23514';
  END IF;
  IF active.base_suspended AND NEW.action <> 'refine_occurrence' THEN
    RAISE EXCEPTION 'Base is suspended' USING ERRCODE = '23514', CONSTRAINT = 'mvp_base_suspended';
  END IF;
  IF NEW.action = 'refine_occurrence' THEN
    IF movement.latest_occurrence_at IS NULL OR NEW.occurrence_day IS NOT NULL
       OR NEW.occurred_at NOT BETWEEN movement.occurred_at AND movement.latest_occurrence_at
       OR (NEW.amount_minor, NEW.description) IS DISTINCT FROM (movement.amount_minor, movement.description) THEN
      RAISE EXCEPTION 'Refinement requires an instant within the original day' USING ERRCODE = '23514';
    END IF;
  ELSIF NEW.action = 'invalidate' THEN
    NEW.amount_minor := movement.amount_minor;
    NEW.description := movement.description;
    NEW.occurred_at := movement.occurred_at;
  ELSIF (NEW.amount_minor <> movement.amount_minor AND NEW.amount_minor > 999999999)
    OR (NEW.occurred_at IS DISTINCT FROM movement.occurred_at
      AND NEW.occurred_at NOT BETWEEN active.coverage_start AND statement_timestamp()) THEN
    RAISE EXCEPTION 'Correction is outside supported coverage or amount' USING ERRCODE = '23514';
  END IF;
  IF NEW.action = 'invalidate' OR
     (NEW.occurred_at = movement.occurred_at AND NEW.occurrence_day IS NOT NULL) THEN
    NEW.occurrence_day := movement.occurrence_day;
    NEW.occurrence_zone := movement.occurrence_zone;
    NEW.latest_occurrence_at := movement.latest_occurrence_at;
  ELSE
    NEW.occurrence_day := NULL;
    NEW.occurrence_zone := NULL;
    NEW.latest_occurrence_at := NULL;
  END IF;
  IF NEW.action = 'correct' AND ROW(NEW.amount_minor, NEW.description, NEW.occurred_at, NEW.occurrence_day)
     IS NOT DISTINCT FROM ROW(movement.amount_minor, movement.description, movement.occurred_at, movement.occurrence_day) THEN
    RAISE EXCEPTION 'Correction does not change the movement' USING ERRCODE = '23514';
  END IF;
  NEW.created_at := statement_timestamp();
  UPDATE public.mvp_accounts SET revision = NEW.mvp_revision WHERE user_id = NEW.user_id;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.guard_mvp_check_replacement()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active bigint;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'Check replacements are immutable' USING ERRCODE = '23514';
  END IF;
  IF current_user <> 'lenver_protected_effect' THEN
    RAISE EXCEPTION 'Contextual authorization required' USING ERRCODE = '42501';
  END IF;
  SELECT revision INTO STRICT active FROM public.mvp_accounts
    WHERE user_id = NEW.user_id AND account_id = NEW.account_id FOR NO KEY UPDATE;
  IF NOT EXISTS (SELECT 1 FROM public.mvp_balance_checks n JOIN public.mvp_balance_checks o
    ON o.id = NEW.original_id AND o.user_id = n.user_id AND o.account_id = n.account_id
    WHERE n.id = NEW.replacement_id AND n.user_id = NEW.user_id AND n.account_id = NEW.account_id
      AND n.mvp_revision = active AND o.mvp_revision < n.mvp_revision
      AND (n.reference_at, n.observed_minor) IS DISTINCT FROM (o.reference_at, o.observed_minor)) THEN
    RAISE EXCEPTION 'Replacement requires a newly confirmed observation' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.write_mvp_base_version()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active public.mvp_accounts%ROWTYPE;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'Base versions are immutable' USING ERRCODE = '23514';
  END IF;
  IF NEW.action IN ('correct_base', 'suspend_base') AND current_user <> 'lenver_protected_effect' THEN
    RAISE EXCEPTION 'Base changes require approved contextual reauthentication'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_base_reauthentication_required';
  END IF;
  SELECT * INTO STRICT active FROM public.mvp_accounts
    WHERE user_id = NEW.user_id AND account_id = NEW.account_id FOR NO KEY UPDATE;
  IF NEW.action = 'original' AND NEW.revision = 1 AND NEW.id = active.account_id
      AND (NEW.base_minor, NEW.coverage_start, NEW.reference_zone, NEW.created_at)
          = (active.base_minor, active.coverage_start, active.reference_zone, active.confirmed_at) THEN
    RETURN NEW;
  END IF;
  IF NEW.action = 'original' OR NEW.revision - 1 <> active.revision THEN
    RAISE EXCEPTION 'Base version is stale' USING ERRCODE = '23514';
  END IF;
  NEW.created_at := statement_timestamp();
  NEW.reference_zone := active.reference_zone;
  IF NEW.action = 'suspend_base' THEN
    IF active.base_suspended THEN
      RAISE EXCEPTION 'Base is already suspended' USING ERRCODE = '23514';
    END IF;
    NEW.base_minor := active.base_minor;
    NEW.coverage_start := active.coverage_start;
  ELSIF NEW.coverage_start > statement_timestamp() OR cardinality(public.mvp_coverage_ambiguities(NEW.user_id, NEW.account_id, NEW.coverage_start)) > 0
     OR (NOT active.base_suspended AND (NEW.base_minor, NEW.coverage_start) = (active.base_minor, active.coverage_start)) THEN
    RAISE EXCEPTION 'Resolve coverage ambiguities and provide a changed base' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.guard_mvp_base_update()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF (NEW.user_id, NEW.account_id, NEW.currency, NEW.reference_zone)
       IS DISTINCT FROM (OLD.user_id, OLD.account_id, OLD.currency, OLD.reference_zone) THEN
    RAISE EXCEPTION 'Account identity and reference zone are immutable'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_account_identity_immutable';
  END IF;
  IF NEW.revision < OLD.revision
     OR (NEW.revision > OLD.revision
         AND NEW.revision::numeric <> OLD.revision::numeric + 1) THEN
    RAISE EXCEPTION 'Account revision must advance one step at a time'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_account_revision_monotonic';
  END IF;
  IF (NEW.base_minor, NEW.coverage_start, NEW.confirmed_at, NEW.base_suspended)
       IS DISTINCT FROM (OLD.base_minor, OLD.coverage_start, OLD.confirmed_at, OLD.base_suspended)
     AND current_user <> 'lenver_protected_effect' THEN
    RAISE EXCEPTION 'Base changes require approved contextual reauthentication'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_base_reauthentication_required';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.track_mvp_check_resolution() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active public.mvp_accounts%ROWTYPE;
  observation record;
  prior public.mvp_check_resolution_state%ROWTYPE;
  next_status text;
  next_resolution text;
  prior_status text;
  prior_resolution text;
  calculated numeric;
  remaining numeric;
BEGIN
  SELECT * INTO STRICT active FROM public.mvp_accounts
  WHERE user_id = NEW.user_id AND account_id = NEW.account_id;
  IF active.revision <> NEW.revision THEN
    RAISE EXCEPTION 'A financial request must produce one tracked account revision'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_check_resolution_revision_gap';
  END IF;
  IF NOT (
    EXISTS (SELECT 1 FROM public.transactions t
      WHERE t.user_id = NEW.user_id AND t.account_id = NEW.account_id AND t.mvp_revision = NEW.revision)
    OR EXISTS (SELECT 1 FROM public.mvp_balance_checks c
      WHERE c.user_id = NEW.user_id AND c.account_id = NEW.account_id AND c.mvp_revision = NEW.revision)
    OR EXISTS (SELECT 1 FROM public.mvp_expense_recoveries r
      WHERE r.user_id = NEW.user_id AND r.account_id = NEW.account_id AND r.mvp_revision = NEW.revision)
    OR EXISTS (SELECT 1 FROM public.mvp_movement_versions v
      WHERE v.user_id = NEW.user_id AND v.account_id = NEW.account_id AND v.mvp_revision = NEW.revision)
    OR EXISTS (SELECT 1 FROM public.mvp_attribution_versions v
      WHERE v.user_id = NEW.user_id AND v.account_id = NEW.account_id AND v.revision = NEW.revision)
    OR EXISTS (SELECT 1 FROM public.mvp_base_versions v
      WHERE v.user_id = NEW.user_id AND v.account_id = NEW.account_id AND v.revision = NEW.revision)
  ) THEN
    RAISE EXCEPTION 'Account revisions require a persisted operation'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_account_revision_without_operation';
  END IF;

  FOR observation IN
    SELECT c.id, c.mvp_revision, c.reference_at, c.observed_minor, c.original_difference_minor
    FROM public.mvp_balance_checks c
    WHERE c.user_id = NEW.user_id AND c.account_id = NEW.account_id
      AND c.mvp_revision <= active.revision
  LOOP
    calculated := NULL;
    IF NOT active.base_suspended AND observation.reference_at >= active.coverage_start THEN
      calculated := public.mvp_balance_at(
        active.user_id, active.account_id, active.base_minor, active.coverage_start, observation.reference_at
      );
    END IF;
    IF calculated IS NULL THEN
      next_status := 'unavailable';
    ELSE
      remaining := calculated - observation.observed_minor;
      next_status := public.mvp_recovery_status(
        observation.original_difference_minor, remaining,
        public.mvp_recovery_delta(observation.id, observation.mvp_revision)
      );
    END IF;

    SELECT * INTO prior FROM public.mvp_check_resolution_state s
    WHERE s.account_id = active.account_id AND s.check_id = observation.id;
    IF NOT FOUND THEN
      next_resolution := next_status;
      INSERT INTO public.mvp_check_resolution_state (
        user_id, account_id, check_id, history_complete, last_revision, status, resolution_status
      ) VALUES (
        active.user_id, active.account_id, observation.id,
        observation.mvp_revision = active.revision, active.revision, next_status, next_resolution
      );
      INSERT INTO public.mvp_check_resolution_events (
        user_id, account_id, check_id, revision, status, resolution_status
      ) VALUES (
        active.user_id, active.account_id, observation.id, active.revision, next_status, next_resolution
      );
      CONTINUE;
    END IF;

    next_resolution := next_status;
    IF prior.history_complete AND next_status IN ('open', 'partially_explained') THEN
      IF prior.status IN ('open', 'partially_explained') THEN
        IF prior.resolution_status IN ('reopened', 'after_numerical_match') THEN
          next_resolution := prior.resolution_status;
        END IF;
      ELSIF prior.status = 'resolved' THEN
        next_resolution := 'reopened';
      ELSIF prior.status = 'coincident' THEN
        next_resolution := 'after_numerical_match';
      ELSIF prior.status = 'unavailable' THEN
        SELECT e.status, e.resolution_status INTO prior_status, prior_resolution
        FROM public.mvp_check_resolution_events e
        WHERE e.account_id = active.account_id AND e.check_id = observation.id
          AND e.revision < active.revision AND e.status <> 'unavailable'
        ORDER BY e.revision DESC LIMIT 1;
        next_resolution := CASE
          WHEN prior_status = 'resolved' THEN 'reopened'
          WHEN prior_status = 'coincident' THEN 'after_numerical_match'
          WHEN prior_resolution IN ('reopened', 'after_numerical_match') THEN prior_resolution
          ELSE next_status
        END;
      END IF;
    END IF;

    IF (prior.status, prior.resolution_status) IS DISTINCT FROM (next_status, next_resolution) THEN
      INSERT INTO public.mvp_check_resolution_events (
        user_id, account_id, check_id, revision, status, resolution_status
      ) VALUES (
        active.user_id, active.account_id, observation.id, active.revision, next_status, next_resolution
      );
    END IF;
    UPDATE public.mvp_check_resolution_state
    SET history_complete = history_complete OR next_status IN ('resolved', 'coincident'),
        last_revision = active.revision, status = next_status, resolution_status = next_resolution
    WHERE account_id = active.account_id AND check_id = observation.id;
  END LOOP;
  RETURN NULL;
END;
$$;

CREATE FUNCTION public.lenver_receipt_timestamp(value timestamptz) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT to_char(value AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
$$;

-- Runtime readers recover only an anchored receipt whose body matches the immutable effect.
CREATE VIEW public.mvp_protected_receipt_effects AS
SELECT effect.*,
  details || jsonb_build_object('id', effect_id, 'accountId', account_id, 'authorId', holder,
    'action', action, 'reason', reason, 'revision', revision::text,
    'createdAt', public.lenver_receipt_timestamp(created_at)) AS receipt
FROM (
  SELECT v.user_id AS holder, v.account_id, v.mvp_write_key AS intent, v.id AS effect_id,
    v.transaction_id AS target_id, v.action, v.mvp_revision AS revision, v.reason, v.created_at,
    jsonb_build_object('transactionId', v.transaction_id) AS details,
    CASE WHEN v.action = 'correct' THEN jsonb_build_object('amountMinor', v.amount_minor::text,
      'description', COALESCE(v.description, ''),
      'occurredAt', public.lenver_receipt_timestamp(v.occurred_at)) ELSE '{}'::jsonb END AS effect_terms
  FROM public.mvp_movement_versions v WHERE v.action IN ('correct', 'invalidate')
  UNION ALL
  SELECT c.user_id, c.account_id, c.mvp_write_key, c.id, r.original_id,
    'replace_check', c.mvp_revision, r.reason, c.created_at,
    jsonb_build_object('replacesCheckId', r.original_id,
      'referenceAt', public.lenver_receipt_timestamp(c.reference_at),
      'baseConfirmedAt', public.lenver_receipt_timestamp(c.base_confirmed_at),
      'observedMinor', c.observed_minor::text,
      'originalCalculatedMinor', c.original_calculated_minor::text,
      'originalDifferenceMinor', c.original_difference_minor::text),
    jsonb_build_object('observedMinor', c.observed_minor::text,
      'referenceAt', public.lenver_receipt_timestamp(c.reference_at))
  FROM public.mvp_check_replacements r JOIN public.mvp_balance_checks c
    ON (c.user_id, c.account_id, c.id) = (r.user_id, r.account_id, r.replacement_id)
  UNION ALL
  SELECT v.user_id, v.account_id, v.write_key, v.id, v.account_id, v.action, v.revision, v.reason, v.created_at,
    jsonb_build_object('baseMinor', v.base_minor::text, 'referenceZone', v.reference_zone,
      'coverageStart', public.lenver_receipt_timestamp(v.coverage_start)),
    CASE WHEN v.action = 'correct_base' THEN jsonb_build_object('baseMinor', v.base_minor::text,
      'coverageStart', public.lenver_receipt_timestamp(v.coverage_start)) ELSE '{}'::jsonb END
  FROM public.mvp_base_versions v WHERE v.action IN ('correct_base', 'suspend_base')
) effect;

CREATE TABLE public.mvp_protected_receipt_anchors (
  holder uuid NOT NULL,
  intent uuid NOT NULL,
  environment uuid NOT NULL DEFAULT public.lenver_contextual_environment(),
  effect_id uuid NOT NULL,
  request_hash text NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
  terms jsonb,
  PRIMARY KEY (holder, intent),
  FOREIGN KEY (holder, intent) REFERENCES public.idempotency_keys (user_id, idempotency_key)
);
GRANT SELECT ON public.mvp_protected_receipt_effects TO lenver_protected_effect;
GRANT SELECT, INSERT ON public.mvp_protected_receipt_anchors TO lenver_protected_effect;

-- Import only legacy receipts corroborated by exactly one persisted protected effect.
-- Legacy records never stored the reviewed terms. Preserve their original hash and scope.
INSERT INTO public.mvp_protected_receipt_anchors (holder, intent, effect_id, request_hash)
SELECT k.user_id, k.idempotency_key, e.effect_id, k.request_hash
FROM public.idempotency_keys k JOIN public.mvp_protected_receipt_effects e
  ON (e.holder, e.intent) = (k.user_id, k.idempotency_key)
WHERE k.response = e.receipt AND k.request_hash ~ '^[0-9a-f]{64}$'
  AND 1 = (SELECT count(*) FROM public.mvp_protected_receipt_effects other
    WHERE (other.holder, other.intent) = (e.holder, e.intent));

CREATE FUNCTION public.require_lenver_read_committed() RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Contextual commands require READ COMMITTED' USING ERRCODE = '25000';
  END IF;
END
$$;
REVOKE ALL ON FUNCTION public.require_lenver_read_committed() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.require_lenver_read_committed() TO lenver_protected_effect;

CREATE FUNCTION public.recover_mvp_contextual_receipt(
  holder_id uuid, family_id uuid, session_method text, intent_id uuid,
  expected_revision bigint, expected_hash text, expected_terms jsonb
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  receipt jsonb;
BEGIN
  PERFORM public.require_lenver_read_committed();
  PERFORM public.lenver_lock_holder(holder_id);
  IF NOT EXISTS (SELECT 1 FROM public.lenver_session_authority(holder_id, family_id, session_method) a WHERE a.financial_access) THEN
    RAISE EXCEPTION 'Current financial authorization required' USING ERRCODE = '42501';
  END IF;

  SELECT e.receipt INTO receipt FROM public.mvp_protected_receipt_anchors a
  JOIN public.mvp_protected_receipt_effects e
    ON (e.holder, e.intent, e.effect_id) = (a.holder, a.intent, a.effect_id)
  JOIN public.idempotency_keys k
    ON (k.user_id, k.idempotency_key, k.request_hash, k.response) = (a.holder, a.intent, a.request_hash, e.receipt)
  WHERE a.holder = holder_id AND a.intent = intent_id AND a.request_hash = expected_hash
    AND a.environment = public.lenver_contextual_environment()
    AND e.account_id = (expected_terms->>'accountId')::uuid
    AND e.target_id = (expected_terms->>'targetId')::uuid
    AND e.action = expected_terms->>'action' AND e.reason = expected_terms->>'reason'
    AND e.revision = expected_revision + 1
    AND (a.terms = expected_terms OR (
      a.terms IS NULL
      AND e.effect_terms @> (expected_terms - ARRAY['accountId', 'targetId', 'action', 'reason'])
      AND CASE e.action
        WHEN 'correct' THEN expected_terms ?| ARRAY['amountMinor', 'description', 'occurredAt']
        WHEN 'replace_check' THEN expected_terms ?& ARRAY['observedMinor', 'referenceAt']
        WHEN 'correct_base' THEN expected_terms ? 'baseMinor'
        ELSE true
      END
    ));
  RETURN receipt;
END
$$;
REVOKE ALL ON FUNCTION public.recover_mvp_contextual_receipt(uuid,uuid,text,uuid,bigint,text,jsonb) FROM PUBLIC;
GRANT CREATE ON SCHEMA public TO lenver_protected_effect;
ALTER FUNCTION public.recover_mvp_contextual_receipt(uuid,uuid,text,uuid,bigint,text,jsonb) OWNER TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.recover_mvp_contextual_receipt(uuid,uuid,text,uuid,bigint,text,jsonb) TO lenver_finance;

CREATE FUNCTION public.apply_mvp_contextual_authorization(
  proof_id uuid, holder_id uuid, family_id uuid, session_method text, intent_id uuid,
  expected_revision bigint, expected_hash text, expected_terms jsonb
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET timezone = 'UTC'
SET datestyle = 'ISO, YMD'
AS $$
<<contextual>>
DECLARE
  proof public.mvp_contextual_authorizations%ROWTYPE;
  active public.mvp_accounts%ROWTYPE;
  scope_account_id uuid := (expected_terms->>'accountId')::uuid;
  target_id uuid := (expected_terms->>'targetId')::uuid;
  change_id uuid := gen_random_uuid();
  action text := expected_terms->>'action';
  reason text := expected_terms->>'reason';
  receipt jsonb;
BEGIN
  PERFORM public.require_lenver_read_committed();
  PERFORM public.lenver_lock_holder(holder_id);
  SELECT a.* INTO STRICT active FROM public.mvp_accounts a
    WHERE a.user_id = holder_id AND a.account_id = scope_account_id FOR NO KEY UPDATE;
  IF active.revision <> expected_revision THEN
    RAISE EXCEPTION 'Account revision changed' USING ERRCODE = '23514', CONSTRAINT = 'mvp_contextual_stale';
  END IF;

  DELETE FROM public.mvp_contextual_authorizations p WHERE p.id = proof_id
    AND p.holder = holder_id AND p.family = family_id AND p.method = session_method
    AND p.environment = public.lenver_contextual_environment() AND p.intent = intent_id
    AND p.revision = expected_revision AND p.request_hash = expected_hash AND p.terms = expected_terms
    RETURNING p.* INTO proof;
  IF NOT FOUND OR clock_timestamp() >= proof.issued_at + interval '5 minutes'
     OR clock_timestamp() >= proof.session_expires_at
     OR NOT EXISTS (SELECT 1 FROM public.lenver_session_authority(holder_id, family_id, session_method) a WHERE a.financial_access) THEN
    RAISE EXCEPTION 'Valid contextual authorization required' USING ERRCODE = '42501', CONSTRAINT = 'mvp_contextual_authorization_required';
  END IF;
  -- The protected command uses only the terms selected from the authorization.
  IF action IN ('correct', 'invalidate') THEN
    INSERT INTO public.mvp_movement_versions
      (id,user_id,account_id,transaction_id,mvp_revision,mvp_write_key,reason,action,amount_minor,description,occurred_at,occurrence_day)
    SELECT change_id,holder_id,scope_account_id,target_id,proof.revision + 1,proof.intent,reason,action,
      COALESCE((proof.terms->>'amountMinor')::int,t.amount_minor),
      CASE WHEN proof.terms ? 'description' THEN NULLIF(proof.terms->>'description','') ELSE t.description END,
      COALESCE((proof.terms->>'occurredAt')::timestamptz,t.occurred_at),
      CASE WHEN NOT proof.terms ? 'occurredAt' THEN t.occurrence_day END
    FROM public.mvp_effective_movements t WHERE t.user_id = holder_id AND t.account_id = scope_account_id AND t.id = target_id;
  ELSIF action = 'replace_check' THEN
    INSERT INTO public.mvp_balance_checks (id,user_id,account_id,observed_minor,reference_at,mvp_revision,mvp_write_key)
    VALUES (change_id,holder_id,scope_account_id,(proof.terms->>'observedMinor')::bigint,
      (proof.terms->>'referenceAt')::timestamptz,proof.revision + 1,proof.intent);
    INSERT INTO public.mvp_check_replacements (user_id,account_id,original_id,replacement_id,reason)
    VALUES (holder_id,scope_account_id,target_id,change_id,reason);
  ELSIF action IN ('correct_base', 'suspend_base') AND target_id = scope_account_id THEN
    INSERT INTO public.mvp_base_versions (id,user_id,account_id,revision,action,base_minor,coverage_start,reason,write_key)
    VALUES (change_id,holder_id,scope_account_id,proof.revision + 1,action,
      COALESCE((proof.terms->>'baseMinor')::bigint,active.base_minor),
      COALESCE((proof.terms->>'coverageStart')::timestamptz,active.coverage_start),reason,proof.intent);
  ELSE
    RAISE EXCEPTION 'Invalid contextual authorization scope' USING ERRCODE = '42501';
  END IF;
  SELECT e.receipt INTO STRICT receipt FROM public.mvp_protected_receipt_effects e
    WHERE (e.holder, e.intent, e.effect_id, e.account_id, e.target_id, e.action, e.revision)
      = (holder_id, proof.intent, change_id, scope_account_id, contextual.target_id, contextual.action, proof.revision + 1);
  INSERT INTO public.idempotency_keys (id, user_id, idempotency_key, request_hash, response)
  VALUES (gen_random_uuid(), holder_id, proof.intent, proof.request_hash, receipt);
  INSERT INTO public.mvp_protected_receipt_anchors (holder, intent, effect_id, request_hash, terms)
  VALUES (holder_id, proof.intent, change_id, proof.request_hash, proof.terms);
  IF clock_timestamp() >= LEAST(proof.issued_at + interval '5 minutes', proof.session_expires_at)
     OR NOT EXISTS (SELECT 1 FROM public.lenver_session_authority(holder_id, family_id, session_method) a WHERE a.financial_access) THEN
    RAISE EXCEPTION 'Valid contextual authorization required' USING ERRCODE = '42501', CONSTRAINT = 'mvp_contextual_authorization_required';
  END IF;
  RETURN receipt;
END
$$;
REVOKE ALL ON FUNCTION public.apply_mvp_contextual_authorization(uuid,uuid,uuid,text,uuid,bigint,text,jsonb) FROM PUBLIC;
ALTER FUNCTION public.apply_mvp_contextual_authorization(uuid,uuid,uuid,text,uuid,bigint,text,jsonb) OWNER TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.apply_mvp_contextual_authorization(uuid,uuid,uuid,text,uuid,bigint,text,jsonb) TO lenver_finance;


UPDATE public.lenver_schema_version
SET version = '20261202_er03_p04', recorded_at = statement_timestamp()
WHERE singleton;

COMMIT;
