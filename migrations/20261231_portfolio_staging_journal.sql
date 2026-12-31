-- Staging portfolio only. No automatic release or runtime table privileges.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

-- The trigger reads a table owned by the protected role. Its definer must
-- retain that access after the temporary migration membership is removed.
ALTER FUNCTION public.prevent_tombstoned_holder_reuse() OWNER TO lenver_protected_effect;
ALTER FUNCTION public.lenver_lock_holder(uuid) OWNER TO lenver_protected_effect;
ALTER FUNCTION public.lenver_session_authority(uuid,uuid,text) OWNER TO lenver_protected_effect;
GRANT SELECT (id, user_id, family_id, auth_identity_id, revoked_at, expires_at,
  family_expires_at, authority_epoch) ON public.refresh_sessions TO lenver_protected_effect;
GRANT SELECT (id, email, password_hash, email_verified_at, deletion_requested_at)
  ON public.users TO lenver_protected_effect;

CREATE TABLE public.portfolio_staging_journal (
  sequence bigint PRIMARY KEY CHECK (sequence > 0),
  event_id text NOT NULL UNIQUE,
  digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
  record jsonb NOT NULL CHECK (jsonb_typeof(record) = 'object' AND octet_length(record::text) <= 8192)
);
REVOKE ALL ON public.portfolio_staging_journal FROM PUBLIC;

CREATE FUNCTION public.portfolio_staging_binding()
RETURNS TABLE (environment_id uuid, epoch text, generation text, schema_marker text,
  baseline_digest text, release_digest text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT e.authority_id, p.epoch::text, p.generation, p.schema_marker,
    p.replay_digest, p.release_digest
  FROM public.recovery_epoch_projection p CROSS JOIN public.lenver_environment e
  WHERE p.singleton AND e.singleton AND NOT e.reconciliation_required
    AND p.database_name = current_database() AND p.release_digest IS NOT NULL
    AND NOT pg_is_in_recovery()
$$;
REVOKE ALL ON FUNCTION public.portfolio_staging_binding() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.portfolio_staging_binding() TO lenver_finance;

CREATE FUNCTION public.portfolio_staging_journal_read()
RETURNS TABLE (record jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT j.record FROM public.portfolio_staging_journal j ORDER BY j.sequence LIMIT 10001
$$;
REVOKE ALL ON FUNCTION public.portfolio_staging_journal_read() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.portfolio_staging_journal_read() TO lenver_finance;

CREATE FUNCTION public.portfolio_staging_journal_append(item jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET lock_timeout = '1500ms' AS $$
DECLARE
  p public.recovery_epoch_projection%ROWTYPE;
  previous public.portfolio_staging_journal%ROWTYPE;
  n bigint;
BEGIN
  PERFORM pg_advisory_xact_lock(311061702, 11);
  SELECT * INTO p FROM public.recovery_epoch_projection WHERE singleton FOR SHARE;
  IF NOT FOUND OR p.database_name <> current_database()
    OR p.epoch::text IS DISTINCT FROM current_setting('lenver.authority_epoch', true)
    OR p.replay_digest IS DISTINCT FROM current_setting('lenver.authority_replay_digest', true)
    OR (SELECT reconciliation_required FROM public.lenver_environment WHERE singleton) IS DISTINCT FROM false
    OR pg_is_in_recovery()
  THEN
    RAISE EXCEPTION 'Portfolio staging is fenced' USING ERRCODE = '55000';
  END IF;
  SELECT * INTO previous FROM public.portfolio_staging_journal ORDER BY sequence DESC LIMIT 1;
  n := coalesce(previous.sequence, 0) + 1;
  IF n > 10000 OR (item->>'sequence') IS DISTINCT FROM n::text
    OR (item->>'previousDigest') IS DISTINCT FROM coalesce(previous.digest, repeat('0', 64))
    OR (item->>'sourceGeneration') IS DISTINCT FROM p.generation
    OR (item->>'schemaMarker') IS DISTINCT FROM p.schema_marker
    OR (item->>'digest') !~ '^[0-9a-f]{64}$'
    OR (item->>'eventId') IS NULL
  THEN
    RAISE EXCEPTION 'Portfolio journal conflict' USING ERRCODE = '55000';
  END IF;
  INSERT INTO public.portfolio_staging_journal(sequence, event_id, digest, record)
    VALUES (n, item->>'eventId', item->>'digest', item);
END
$$;
REVOKE ALL ON FUNCTION public.portfolio_staging_journal_append(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.portfolio_staging_journal_append(jsonb) TO lenver_finance;

-- Avoid polling an idle Neon compute. The worker receives only the next time.
-- Install before the P04 managed-close step removes the temporary ownership path.
CREATE FUNCTION public.portfolio_staging_next_work_at()
RETURNS timestamptz LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
  SELECT min(work_at) FROM (
    SELECT next_attempt_at AS work_at FROM public.account_deletion_requests
      WHERE status IN ('accepted', 'processing', 'partial')
    UNION ALL
    SELECT terminal_at + interval '30 days' FROM public.account_deletion_requests
      WHERE status = 'completed'
    UNION ALL
    SELECT clock_timestamp() FROM public.account_deletion_tombstones
      WHERE status_expired_at IS NOT NULL AND status_expiry_recorded_at IS NULL
  ) pending
$$;
ALTER FUNCTION public.portfolio_staging_next_work_at() OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.portfolio_staging_next_work_at() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.portfolio_staging_next_work_at() TO lenver_identity;
COMMIT;
