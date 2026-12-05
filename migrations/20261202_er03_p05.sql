BEGIN;

CREATE EXTENSION IF NOT EXISTS unaccent WITH SCHEMA public;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_extension e
    JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
    WHERE e.extname = 'unaccent' AND n.nspname = 'public'
  ) THEN
    RAISE EXCEPTION 'ER03-P05 requires unaccent in the public schema'
      USING ERRCODE = '55000';
  END IF;
END
$$;

DO $$
DECLARE current_version text;
BEGIN
  SELECT version INTO STRICT current_version
  FROM public.lenver_schema_version
  WHERE singleton
  FOR UPDATE;

  IF current_version NOT IN ('20261202_er03_p04', '20261202_er03_p05') THEN
    RAISE EXCEPTION 'ER03-P05 requires schema 20261202_er03_p04'
      USING ERRCODE = '55000';
  END IF;

  UPDATE public.lenver_schema_version
  SET version = '20261202_er03_p05', recorded_at = statement_timestamp()
  WHERE singleton;
END
$$;

COMMIT;
