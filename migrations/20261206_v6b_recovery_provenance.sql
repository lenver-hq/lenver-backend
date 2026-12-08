BEGIN;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lenver_recovery_observer') THEN
    CREATE ROLE lenver_recovery_observer
      NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END;
$$;

GRANT pg_monitor TO lenver_recovery_observer;
GRANT USAGE ON SCHEMA public TO lenver_recovery_observer;
GRANT CREATE ON SCHEMA public TO lenver_recovery_observer;
GRANT SELECT ON public.lenver_schema_version TO lenver_recovery_observer;

CREATE OR REPLACE FUNCTION public.lenver_recovery_provenance()
RETURNS TABLE (
  system_identifier text,
  timeline_id text,
  source_position text,
  schema_marker text
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT
    (SELECT system_identifier::pg_catalog.text FROM pg_catalog.pg_control_system()),
    (SELECT timeline_id::pg_catalog.text FROM pg_catalog.pg_control_checkpoint()),
    CASE WHEN pg_catalog.pg_is_in_recovery()
      THEN pg_catalog.pg_last_wal_replay_lsn()::pg_catalog.text
      ELSE pg_catalog.pg_current_wal_lsn()::pg_catalog.text
    END,
    (SELECT version FROM public.lenver_schema_version WHERE singleton = true)
$$;

ALTER FUNCTION public.lenver_recovery_provenance() OWNER TO lenver_recovery_observer;
REVOKE CREATE ON SCHEMA public FROM lenver_recovery_observer;
REVOKE ALL ON FUNCTION public.lenver_recovery_provenance() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.lenver_recovery_provenance() TO lenver_finance, lenver_identity;

COMMIT;
