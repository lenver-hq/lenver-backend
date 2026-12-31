BEGIN;

DO $$
BEGIN
  IF (SELECT version FROM public.lenver_schema_version WHERE singleton)
      IS DISTINCT FROM '20261205_v6a_coordinated_deletion'
     OR to_regclass('public.mvp_ofx_identities') IS NULL
     OR to_regprocedure('public.bind_recovery_epoch(text,text,text,text)') IS NULL THEN
    RAISE EXCEPTION 'Apple deletion requires coordinated deletion, recovery epoch and OFX';
  END IF;
END
$$;

-- The SQL JSON receipt feeds recovery evidence. Keep its timestamp encoding
-- independent of connection time zone and preserve PostgreSQL precision.
ALTER FUNCTION public.account_deletion_status(uuid,text) SET TimeZone = 'UTC';

ALTER TABLE public.account_deletion_requests
  DROP CONSTRAINT account_deletion_requests_provider_status_check,
  -- The V6A unnamed three-column partial-state constraint.
  DROP CONSTRAINT account_deletion_requests_check2,
  ADD CONSTRAINT account_deletion_requests_provider_status_v2 CHECK (provider_status IN (
    'pending', 'simulated', 'not_applicable', 'temporary_failure', 'indeterminate',
    'revoked', 'no_credential', 'unconfirmed'
  )),
  ADD CONSTRAINT account_deletion_requests_provider_partial_v2 CHECK (
    status <> 'partial' OR (data_status = 'complete'
      AND provider_status IN ('pending', 'temporary_failure', 'indeterminate'))
  ),
  ADD CONSTRAINT account_deletion_requests_provider_terminal_v2 CHECK (
    provider_status NOT IN ('revoked', 'no_credential', 'unconfirmed')
    OR (provider_required AND status = 'completed'
      AND provider_refresh_token_ciphertext IS NULL
      AND provider_refresh_token_identity_id IS NULL)
  );

-- The lookup row expires. The tombstone keeps only the outcome, time and
-- digest of the corresponding event in the independent evidence chain.
ALTER TABLE public.account_deletion_tombstones
  ADD COLUMN apple_provider_status text,
  ADD COLUMN apple_provider_terminal_at timestamptz,
  ADD COLUMN apple_provider_event_digest text,
  ADD COLUMN apple_provider_had_credential boolean,
  ADD CONSTRAINT account_deletion_tombstones_apple_result CHECK (
    (apple_provider_status IS NULL AND apple_provider_terminal_at IS NULL
      AND apple_provider_event_digest IS NULL AND apple_provider_had_credential IS NULL)
    OR (apple_provider_status IS NOT NULL
      AND apple_provider_status IN ('revoked', 'no_credential', 'unconfirmed')
      AND apple_provider_terminal_at IS NOT NULL
      AND apple_provider_event_digest IS NOT NULL
      AND apple_provider_event_digest ~ '^[a-f0-9]{64}$'
      AND apple_provider_had_credential IS NOT NULL
      AND apple_provider_had_credential = (apple_provider_status <> 'no_credential')
      AND completed_at IS NOT NULL AND purge_evidence_recorded_at IS NOT NULL)
  );

CREATE FUNCTION public.due_apple_account_deletions() RETURNS TABLE(request_id uuid, holder_id uuid)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT r.request_id, t.holder_id FROM public.account_deletion_requests r
  JOIN public.account_deletion_tombstones t USING (request_id)
  WHERE r.provider_required AND r.status = 'partial'
    AND r.provider_status IN ('pending', 'temporary_failure', 'indeterminate')
    AND r.data_status = 'complete' AND t.purge_evidence_recorded_at IS NOT NULL
    AND (r.next_attempt_at <= clock_timestamp()
      OR t.purge_evidence_recorded_at + interval '24 hours' <= clock_timestamp())
  ORDER BY r.next_attempt_at, r.request_id LIMIT 16
$$;
ALTER FUNCTION public.due_apple_account_deletions() OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.due_apple_account_deletions() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.due_apple_account_deletions() TO lenver_deletion_worker;

CREATE FUNCTION public.apply_apple_account_deletion_step(
  p_request uuid, p_holder uuid, p_step text, p_expires_ms bigint, p_digest text, p_mac bytea
) RETURNS TABLE(ciphertext text, identity_id uuid, deadline_passed boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  verifier_key bytea;
  signed_message text;
  item public.account_deletion_requests%ROWTYPE;
  result_status text;
  at_time timestamptz;
  deadline timestamptz;
BEGIN
  PERFORM public.require_lenver_read_committed();
  PERFORM public.require_recovery_epoch();
  SELECT k.key_bytes INTO verifier_key FROM public.deletion_worker_evidence_key k;
  -- Keep the original worker attestation protocol. The new step names are
  -- disjoint from the legacy function's named steps.
  signed_message := concat_ws('|', 'lenver-deletion-worker-v1', current_database(),
    extract(epoch FROM pg_postmaster_start_time())::text, pg_backend_pid(), pg_current_xact_id(),
    p_request, p_holder, p_step, '', p_expires_ms, p_digest);
  IF verifier_key IS NULL OR p_request IS NULL OR p_holder IS NULL
    OR p_step IS NULL OR p_expires_ms IS NULL OR p_digest IS NULL OR p_mac IS NULL
    OR p_digest !~ '^[a-f0-9]{64}$' OR octet_length(p_mac) <> 32
    OR p_expires_ms NOT BETWEEN extract(epoch FROM clock_timestamp()) * 1000
      AND extract(epoch FROM clock_timestamp()) * 1000 + 30000
    OR public.hmac(p_mac, verifier_key, 'sha256') IS DISTINCT FROM
      public.hmac(public.hmac(convert_to(signed_message, 'UTF8'), verifier_key, 'sha256'),
        verifier_key, 'sha256') THEN
    RAISE EXCEPTION 'Apple deletion worker evidence is required' USING ERRCODE = '42501';
  END IF;

  -- Concurrency is per request. The worker holds this lock across the bounded
  -- HTTP exchange and terminal evidence write. A lost connection releases it.
  SELECT r.* INTO item FROM public.account_deletion_requests r
  JOIN public.account_deletion_tombstones t USING (request_id)
  WHERE r.request_id = p_request AND t.holder_id = p_holder
    AND t.purge_evidence_recorded_at IS NOT NULL AND t.apple_provider_status IS NULL
    AND r.holder_id IS NULL AND r.provider_required AND r.status = 'partial'
    AND r.provider_status IN ('pending', 'temporary_failure', 'indeterminate')
    AND r.data_status = 'complete'
    AND (r.next_attempt_at <= clock_timestamp()
      OR t.purge_evidence_recorded_at + interval '24 hours' <= clock_timestamp())
  FOR UPDATE OF r SKIP LOCKED;
  IF NOT FOUND THEN RETURN; END IF;
  IF p_expires_ms < extract(epoch FROM clock_timestamp()) * 1000 THEN
    RAISE EXCEPTION 'Apple deletion worker evidence expired' USING ERRCODE = '42501';
  END IF;
  at_time := clock_timestamp();
  SELECT t.purge_evidence_recorded_at + interval '24 hours' INTO STRICT deadline
  FROM public.account_deletion_tombstones t WHERE t.request_id = p_request;
  IF p_step = 'apple_claim' THEN
    RETURN QUERY SELECT item.provider_refresh_token_ciphertext,
      item.provider_refresh_token_identity_id, deadline <= at_time;
    RETURN;
  END IF;

  result_status := CASE p_step
    WHEN 'apple_temporary_failure' THEN 'temporary_failure'
    WHEN 'apple_indeterminate' THEN 'indeterminate'
    WHEN 'apple_revoked' THEN 'revoked'
    WHEN 'apple_no_credential' THEN 'no_credential'
    WHEN 'apple_unconfirmed' THEN 'unconfirmed'
    ELSE NULL END;
  IF result_status IS NULL
    OR (result_status = 'no_credential') <> (item.provider_refresh_token_ciphertext IS NULL)
    OR (result_status = 'unconfirmed' AND deadline > at_time) THEN
    RAISE EXCEPTION 'Invalid Apple deletion worker transition' USING ERRCODE = '42501';
  END IF;

  IF result_status IN ('temporary_failure', 'indeterminate') THEN
    UPDATE public.account_deletion_requests r SET provider_status = result_status,
      attempts = r.attempts + 1, updated_at = at_time,
      next_attempt_at = least(deadline,
        at_time + make_interval(secs => least(1800, 60 * power(2, least(5, r.attempts)))::integer))
    WHERE r.request_id = p_request;
  ELSE
    UPDATE public.account_deletion_tombstones t SET
      apple_provider_status = result_status, apple_provider_terminal_at = at_time,
      apple_provider_event_digest = p_digest,
      apple_provider_had_credential = item.provider_refresh_token_ciphertext IS NOT NULL
    WHERE t.request_id = p_request;
    UPDATE public.account_deletion_requests r SET provider_status = result_status,
      status = 'completed', terminal_at = at_time, updated_at = at_time,
      provider_refresh_token_ciphertext = NULL, provider_refresh_token_identity_id = NULL,
      last_error_code = NULL
    WHERE r.request_id = p_request;
  END IF;
  -- A caller distinguishes a successful update from a skipped claim by row count.
  RETURN QUERY SELECT NULL::text, NULL::uuid, false;
END
$$;
ALTER FUNCTION public.apply_apple_account_deletion_step(uuid,uuid,text,bigint,text,bytea)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.apply_apple_account_deletion_step(uuid,uuid,text,bigint,text,bytea)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.apply_apple_account_deletion_step(uuid,uuid,text,bigint,text,bytea)
  TO lenver_deletion_worker;

CREATE OR REPLACE FUNCTION public.expired_account_deletion_status_candidates()
RETURNS TABLE (request_id uuid, holder_id uuid, terminal_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT r.request_id, t.holder_id, r.terminal_at
  FROM public.account_deletion_requests r
  JOIN public.account_deletion_tombstones t USING (request_id)
  WHERE r.status = 'completed'
    AND (r.provider_status = 'not_applicable' OR (
      t.apple_provider_status = r.provider_status AND t.apple_provider_terminal_at = r.terminal_at))
    AND r.terminal_at < clock_timestamp() - interval '30 days'
  UNION ALL
  SELECT t.request_id, t.holder_id, t.status_expired_at
  FROM public.account_deletion_tombstones t
  WHERE t.status_expired_at IS NOT NULL AND t.status_expiry_recorded_at IS NULL
  ORDER BY terminal_at, request_id
$$;

CREATE OR REPLACE FUNCTION public.purge_expired_account_deletion_statuses(p_request_ids uuid[])
RETURNS TABLE (request_id uuid, holder_id uuid, terminal_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH deleted AS (
    DELETE FROM public.account_deletion_requests r
    USING public.account_deletion_tombstones t
    WHERE r.request_id = ANY(p_request_ids)
      AND r.request_id = t.request_id AND t.status_expired_at IS NULL
      AND r.status = 'completed'
      AND (r.provider_status = 'not_applicable' OR (
        t.apple_provider_status = r.provider_status AND t.apple_provider_terminal_at = r.terminal_at))
      AND r.terminal_at < clock_timestamp() - interval '30 days'
    RETURNING r.request_id, r.terminal_at
  ), marked AS (
    UPDATE public.account_deletion_tombstones t
    SET status_expired_at = d.terminal_at
    FROM deleted d
    WHERE t.request_id = d.request_id AND t.status_expired_at IS NULL
    RETURNING t.request_id, t.holder_id, t.status_expired_at
  )
  SELECT * FROM marked
  UNION ALL
  SELECT t.request_id, t.holder_id, t.status_expired_at
  FROM public.account_deletion_tombstones t
  WHERE t.request_id = ANY(p_request_ids)
    AND t.status_expired_at IS NOT NULL AND t.status_expiry_recorded_at IS NULL
$$;

COMMIT;
