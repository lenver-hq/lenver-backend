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
)::text, 'UTF8')), 'hex') AS catalog_digest;
