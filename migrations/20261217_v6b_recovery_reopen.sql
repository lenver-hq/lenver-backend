BEGIN;

ALTER TABLE public.recovery_epoch_projection
  ADD COLUMN release_digest text CHECK (release_digest ~ '^[0-9a-f]{64}$');

-- Replaying an epoch always invalidates any previous release approval,
-- including an idempotent retry of the same signed replay.
CREATE FUNCTION public.invalidate_recovery_release() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  NEW.release_digest := NULL;
  RETURN NEW;
END
$$;
CREATE TRIGGER invalidate_recovery_release BEFORE UPDATE OF epoch ON public.recovery_epoch_projection
FOR EACH ROW EXECUTE FUNCTION public.invalidate_recovery_release();
REVOKE ALL ON FUNCTION public.invalidate_recovery_release() FROM PUBLIC;

DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'lenver_recovery_release_operator') THEN
    CREATE ROLE lenver_recovery_release_operator NOLOGIN;
  END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO lenver_recovery_release_operator;
GRANT UPDATE (reconciliation_required) ON public.lenver_environment TO lenver_protected_effect;

CREATE FUNCTION public.release_recovery_marker(
  expected_epoch text, expected_generation text, expected_schema text,
  expected_replay_digest text, expected_release_digest text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET lock_timeout = '1500ms' AS $$
DECLARE
  previous text;
  fenced boolean;
BEGIN
  PERFORM pg_advisory_xact_lock(311061702, 5);

  SELECT p.release_digest INTO previous FROM public.recovery_epoch_projection p
    CROSS JOIN public.lenver_recovery_provenance() observed
    WHERE p.singleton AND p.epoch::text = expected_epoch AND p.generation = expected_generation
      AND p.schema_marker = expected_schema AND p.replay_digest = expected_replay_digest
      AND p.database_name = current_database()
      AND observed.system_identifier || ':' || observed.timeline_id = p.generation
      AND observed.schema_marker = p.schema_marker AND NOT pg_is_in_recovery()
    FOR UPDATE OF p;
  IF NOT FOUND OR expected_release_digest IS NULL OR expected_release_digest !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'Recovery release projection mismatch' USING ERRCODE = '55000';
  END IF;

  SELECT e.reconciliation_required INTO fenced
    FROM public.lenver_environment e WHERE e.singleton FOR UPDATE;
  IF fenced IS FALSE AND previous = expected_release_digest THEN RETURN; END IF;
  IF fenced IS DISTINCT FROM TRUE OR previous IS NOT NULL THEN
    RAISE EXCEPTION 'Recovery release marker mismatch' USING ERRCODE = '55000';
  END IF;

  UPDATE public.recovery_epoch_projection SET release_digest = expected_release_digest WHERE singleton;
  UPDATE public.lenver_environment SET reconciliation_required = false WHERE singleton;
END
$$;
ALTER FUNCTION public.release_recovery_marker(text,text,text,text,text) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.release_recovery_marker(text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.release_recovery_marker(text,text,text,text,text)
  TO lenver_recovery_release_operator;

CREATE FUNCTION public.recovery_marker_released(
  expected_epoch text, expected_generation text, expected_schema text,
  expected_replay_digest text, expected_release_digest text
) RETURNS boolean LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (
    SELECT FROM public.recovery_epoch_projection p
    CROSS JOIN public.lenver_recovery_provenance() observed
    WHERE p.singleton AND p.epoch::text = expected_epoch AND p.generation = expected_generation
      AND p.schema_marker = expected_schema AND p.replay_digest = expected_replay_digest
      AND p.release_digest = expected_release_digest AND p.database_name = current_database()
      AND observed.system_identifier || ':' || observed.timeline_id = p.generation
      AND observed.schema_marker = p.schema_marker AND NOT pg_is_in_recovery()
      AND (SELECT reconciliation_required FROM public.lenver_environment WHERE singleton) IS FALSE
  )
$$;
ALTER FUNCTION public.recovery_marker_released(text,text,text,text,text) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.recovery_marker_released(text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.recovery_marker_released(text,text,text,text,text)
  TO lenver_finance;

CREATE FUNCTION public.rearm_recovery_marker(
  expected_epoch text, expected_generation text, expected_schema text,
  expected_replay_digest text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET lock_timeout = '1500ms' AS $$
DECLARE
  matching_projection boolean;
BEGIN
  PERFORM pg_advisory_xact_lock(311061702, 5);
  SELECT EXISTS (
    SELECT FROM public.recovery_epoch_projection p
    CROSS JOIN public.lenver_recovery_provenance() observed
    WHERE p.singleton AND p.epoch::text = expected_epoch
      AND p.generation = expected_generation
      AND p.schema_marker = expected_schema
      AND p.replay_digest = expected_replay_digest
      AND p.database_name = current_database()
      AND observed.system_identifier || ':' || observed.timeline_id = p.generation
      AND observed.schema_marker = p.schema_marker AND NOT pg_is_in_recovery()
  ) INTO matching_projection;
  IF NOT matching_projection THEN
    RAISE EXCEPTION 'Recovery rearm projection mismatch' USING ERRCODE = '55000';
  END IF;
  UPDATE public.lenver_environment SET reconciliation_required = true
    WHERE singleton;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Recovery environment is missing' USING ERRCODE = '55000';
  END IF;
  UPDATE public.recovery_epoch_projection SET release_digest = NULL
    WHERE singleton;
END
$$;
ALTER FUNCTION public.rearm_recovery_marker(text,text,text,text) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.rearm_recovery_marker(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rearm_recovery_marker(text,text,text,text)
  TO lenver_recovery_release_operator;

COMMIT;
