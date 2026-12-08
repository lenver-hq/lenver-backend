BEGIN;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lenver_deletion_worker') THEN
    CREATE ROLE lenver_deletion_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  ELSIF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lenver_deletion_worker'
    AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) THEN
    RAISE EXCEPTION 'Unsafe deletion worker role';
  END IF;
END
$$;

GRANT SELECT (singleton, version) ON public.lenver_schema_version TO lenver_deletion_worker;
GRANT USAGE ON SCHEMA public TO lenver_deletion_worker;
GRANT EXECUTE ON FUNCTION public.lenver_contextual_environment() TO lenver_deletion_worker;

ALTER TABLE public.account_deletion_requests
  ADD COLUMN provider_refresh_token_ciphertext text,
  ADD COLUMN provider_refresh_token_identity_id uuid,
  ADD CHECK ((provider_refresh_token_ciphertext IS NULL) =
    (provider_refresh_token_identity_id IS NULL));
ALTER TABLE public.account_deletion_tombstones
  ADD COLUMN status_expired_at timestamptz,
  ADD COLUMN status_expiry_recorded_at timestamptz,
  ADD COLUMN purge_evidence_recorded_at timestamptz;

GRANT SELECT (id) ON public.users TO lenver_protected_effect;
GRANT SELECT (provider_refresh_token_ciphertext) ON public.auth_identities TO lenver_protected_effect;
GRANT SELECT (user_id) ON
  public.auth_identities,
  public.refresh_sessions,
  public.identity_email_proofs,
  public.identity_password_changes,
  public.identity_method_receipts,
  public.identity_recovery_receipts,
  public.accounts,
  public.account_creation_receipts,
  public.transactions,
  public.categories,
  public.idempotency_keys,
  public.mvp_accounts,
  public.mvp_balance_checks,
  public.mvp_check_resolution_state,
  public.mvp_check_resolution_events,
  public.mvp_check_replacements,
  public.mvp_attribution_versions,
  public.mvp_movement_versions,
  public.mvp_base_versions,
  public.mvp_expense_recoveries
TO lenver_protected_effect;
GRANT SELECT (holder) ON
  public.mvp_protected_receipt_anchors,
  public.mvp_write_intents,
  public.mvp_contextual_authorizations
TO lenver_protected_effect;

DROP FUNCTION public.next_account_deletion();
CREATE FUNCTION public.next_account_deletion(p_after uuid) RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT request_id FROM public.account_deletion_requests
  WHERE status IN ('accepted', 'processing', 'partial')
    AND next_attempt_at <= clock_timestamp()
    AND (p_after IS NULL OR (accepted_at, request_id) > (
      SELECT earlier.accepted_at, earlier.request_id
      FROM public.account_deletion_requests earlier WHERE earlier.request_id = p_after
    ))
    AND (data_status = 'pending' OR (NOT provider_required AND data_status = 'complete')
      OR (provider_required AND data_status = 'complete' AND EXISTS (
        SELECT 1 FROM public.account_deletion_tombstones t
        WHERE t.request_id = account_deletion_requests.request_id
          AND t.purge_evidence_recorded_at IS NULL
      )))
  ORDER BY accepted_at, request_id LIMIT 1
$$;
ALTER FUNCTION public.next_account_deletion(uuid) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.next_account_deletion(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.next_account_deletion(uuid) TO lenver_identity;

CREATE FUNCTION public.account_deletion_worker_witness(p_request_id uuid)
RETURNS TABLE (
  holder_id uuid,
  provider_required boolean,
  data_status text,
  provider_status text,
  status text,
  provider_evidence_preserved boolean,
  holder_present boolean,
  live_sessions bigint,
  remaining_data bigint,
  tombstone_completed boolean
)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT t.holder_id, r.provider_required, r.data_status, r.provider_status, r.status,
    r.provider_refresh_token_ciphertext IS NOT NULL
      AND r.provider_refresh_token_identity_id IS NOT NULL,
    EXISTS (SELECT 1 FROM public.users u WHERE u.id = t.holder_id),
    (SELECT count(*) FROM public.refresh_sessions s WHERE s.user_id = t.holder_id AND s.revoked_at IS NULL),
    (SELECT count(*) FROM (
      SELECT 1 FROM public.users WHERE id = t.holder_id
      UNION ALL SELECT 1 FROM public.auth_identities WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.refresh_sessions WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.identity_email_proofs WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.identity_password_changes WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.identity_method_receipts WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.identity_recovery_receipts WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.accounts WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.account_creation_receipts WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.transactions WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.categories WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.idempotency_keys WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.mvp_accounts WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.mvp_balance_checks WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.mvp_check_resolution_state WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.mvp_check_resolution_events WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.mvp_check_replacements WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.mvp_attribution_versions WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.mvp_movement_versions WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.mvp_base_versions WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.mvp_expense_recoveries WHERE user_id = t.holder_id
      UNION ALL SELECT 1 FROM public.mvp_protected_receipt_anchors WHERE holder = t.holder_id
      UNION ALL SELECT 1 FROM public.mvp_write_intents WHERE holder = t.holder_id
      UNION ALL SELECT 1 FROM public.mvp_contextual_authorizations WHERE holder = t.holder_id
    ) AS remaining),
    t.completed_at IS NOT NULL
  FROM public.account_deletion_requests r
  JOIN public.account_deletion_tombstones t ON t.request_id = r.request_id
  WHERE r.request_id = p_request_id
$$;
ALTER FUNCTION public.account_deletion_worker_witness(uuid) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.account_deletion_worker_witness(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.account_deletion_worker_witness(uuid) TO lenver_identity;

CREATE FUNCTION public.expired_account_deletion_status_candidates()
RETURNS TABLE (request_id uuid, holder_id uuid, terminal_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT r.request_id, t.holder_id, r.terminal_at
  FROM public.account_deletion_requests r
  JOIN public.account_deletion_tombstones t ON t.request_id = r.request_id
  WHERE r.status = 'completed' AND r.provider_status = 'not_applicable'
    AND r.terminal_at < clock_timestamp() - interval '30 days'
  UNION ALL
  SELECT t.request_id, t.holder_id, t.status_expired_at
  FROM public.account_deletion_tombstones t
  WHERE t.status_expired_at IS NOT NULL AND t.status_expiry_recorded_at IS NULL
  ORDER BY terminal_at, request_id
$$;
ALTER FUNCTION public.expired_account_deletion_status_candidates() OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.expired_account_deletion_status_candidates() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.expired_account_deletion_status_candidates() TO lenver_identity;

CREATE FUNCTION public.purge_expired_account_deletion_statuses(p_request_ids uuid[])
RETURNS TABLE (request_id uuid, holder_id uuid, terminal_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH deleted AS (
    DELETE FROM public.account_deletion_requests r
    WHERE r.request_id = ANY(p_request_ids)
      AND r.status = 'completed' AND r.provider_status = 'not_applicable'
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
ALTER FUNCTION public.purge_expired_account_deletion_statuses(uuid[]) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.purge_expired_account_deletion_statuses(uuid[]) FROM PUBLIC, lenver_finance, lenver_identity, lenver_proof_issuer;
REVOKE ALL ON FUNCTION public.purge_expired_account_deletion_status() FROM lenver_identity;

CREATE FUNCTION public.acknowledge_account_deletion_status_expiry(p_request_ids uuid[])
RETURNS integer LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH acknowledged AS (
    UPDATE public.account_deletion_tombstones
    SET status_expiry_recorded_at = clock_timestamp()
    WHERE request_id = ANY(p_request_ids) AND status_expired_at IS NOT NULL
      AND status_expiry_recorded_at IS NULL
    RETURNING 1
  ) SELECT count(*)::integer FROM acknowledged
$$;
ALTER FUNCTION public.acknowledge_account_deletion_status_expiry(uuid[]) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.acknowledge_account_deletion_status_expiry(uuid[]) FROM PUBLIC, lenver_finance, lenver_identity, lenver_proof_issuer;

CREATE OR REPLACE FUNCTION public.process_account_deletion(request_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE item public.account_deletion_requests%ROWTYPE; v_holder_id uuid;
BEGIN
  PERFORM public.require_lenver_read_committed();
  SELECT * INTO item FROM public.account_deletion_requests r
    WHERE r.request_id = process_account_deletion.request_id FOR UPDATE;
  IF NOT FOUND OR item.status = 'completed' OR item.next_attempt_at > clock_timestamp() THEN RETURN; END IF;
  IF item.data_status = 'complete' AND item.holder_id IS NULL THEN RETURN; END IF;
  v_holder_id := item.holder_id;

  UPDATE public.account_deletion_requests SET status = 'processing', attempts = attempts + 1,
    updated_at = clock_timestamp(), last_error_code = NULL
  WHERE account_deletion_requests.request_id = item.request_id;

  IF item.provider_required THEN
    UPDATE public.account_deletion_requests r
    SET (provider_refresh_token_ciphertext, provider_refresh_token_identity_id) = (
      SELECT i.provider_refresh_token_ciphertext, i.id FROM public.auth_identities i
      WHERE i.user_id = v_holder_id AND i.provider = 'apple'
        AND i.revoked_at IS NULL AND i.unlinked_at IS NULL
        AND i.provider_refresh_token_ciphertext IS NOT NULL
      ORDER BY i.id LIMIT 1
    )
    WHERE r.request_id = item.request_id AND r.provider_refresh_token_ciphertext IS NULL;
  END IF;

  DELETE FROM public.mvp_check_resolution_state WHERE user_id = v_holder_id;
  DELETE FROM public.mvp_check_resolution_events WHERE user_id = v_holder_id;
  DELETE FROM public.mvp_check_replacements WHERE user_id = v_holder_id;
  DELETE FROM public.mvp_attribution_versions WHERE user_id = v_holder_id;
  DELETE FROM public.mvp_movement_versions WHERE user_id = v_holder_id;
  DELETE FROM public.mvp_base_versions WHERE user_id = v_holder_id;
  DELETE FROM public.mvp_expense_recoveries WHERE user_id = v_holder_id;
  DELETE FROM public.mvp_balance_checks WHERE user_id = v_holder_id;
  DELETE FROM public.mvp_protected_receipt_anchors WHERE holder = v_holder_id;
  DELETE FROM public.mvp_accounts WHERE user_id = v_holder_id;
  DELETE FROM public.mvp_write_intents WHERE holder = v_holder_id;
  DELETE FROM public.mvp_contextual_authorizations WHERE holder = v_holder_id;
  DELETE FROM public.identity_email_proofs WHERE user_id = v_holder_id;
  DELETE FROM public.identity_password_changes WHERE user_id = v_holder_id;
  DELETE FROM public.identity_method_receipts WHERE user_id = v_holder_id;
  DELETE FROM public.refresh_sessions WHERE user_id = v_holder_id;
  DELETE FROM public.auth_identities WHERE user_id = v_holder_id;
  DELETE FROM public.transactions WHERE user_id = v_holder_id;
  DELETE FROM public.accounts WHERE user_id = v_holder_id;
  DELETE FROM public.categories WHERE user_id = v_holder_id;
  DELETE FROM public.idempotency_keys WHERE user_id = v_holder_id;
  DELETE FROM public.users WHERE id = v_holder_id;
  -- Check under the purge definer after removing both the identity and its user.
  SET CONSTRAINTS public.auth_identities_must_have_user_auth_method IMMEDIATE;
  UPDATE public.account_deletion_tombstones SET completed_at = COALESCE(completed_at, clock_timestamp())
  WHERE holder_id = v_holder_id;
  UPDATE public.account_deletion_requests SET holder_id = NULL, data_status = 'complete',
    provider_status = CASE WHEN item.provider_required THEN 'pending' ELSE 'not_applicable' END,
    status = CASE WHEN item.provider_required THEN 'partial' ELSE 'processing' END,
    terminal_at = NULL, updated_at = clock_timestamp(), last_error_code = NULL
  WHERE account_deletion_requests.request_id = item.request_id;
END
$$;
REVOKE ALL ON FUNCTION public.process_account_deletion(uuid) FROM PUBLIC, lenver_finance, lenver_identity, lenver_proof_issuer;

CREATE FUNCTION public.acknowledge_account_deletion_purge(p_request_id uuid) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  UPDATE public.account_deletion_tombstones t SET purge_evidence_recorded_at = clock_timestamp()
  FROM public.account_deletion_requests r
  WHERE r.request_id = p_request_id AND r.data_status = 'complete'
    AND t.request_id = r.request_id AND t.completed_at IS NOT NULL
    AND t.purge_evidence_recorded_at IS NULL
$$;
ALTER FUNCTION public.acknowledge_account_deletion_purge(uuid) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.acknowledge_account_deletion_purge(uuid) FROM PUBLIC, lenver_finance, lenver_identity, lenver_proof_issuer;

CREATE OR REPLACE FUNCTION public.defer_account_deletion(request_id uuid, error_code text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  UPDATE public.account_deletion_requests SET
    status = CASE WHEN data_status = 'complete' AND provider_required THEN 'partial'
      WHEN data_status = 'complete' THEN 'processing' ELSE 'accepted' END,
    attempts = attempts + 1, updated_at = clock_timestamp(),
    next_attempt_at = clock_timestamp() + interval '30 seconds',
    last_error_code = CASE WHEN error_code = 'database_retry_exhausted' THEN error_code ELSE 'processing_unavailable' END
  WHERE account_deletion_requests.request_id = defer_account_deletion.request_id
    AND status <> 'completed' AND next_attempt_at <= clock_timestamp()
    AND holder_id IS NOT NULL;
END
$$;
ALTER FUNCTION public.defer_account_deletion(uuid,text) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.defer_account_deletion(uuid,text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.defer_account_deletion(uuid,text) FROM lenver_identity;

CREATE FUNCTION public.complete_account_deletion_status(p_request_id uuid) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  UPDATE public.account_deletion_requests SET status = 'completed', terminal_at = clock_timestamp(),
    updated_at = clock_timestamp()
  WHERE request_id = p_request_id AND status = 'processing' AND data_status = 'complete'
    AND NOT provider_required AND provider_status = 'not_applicable'
    AND EXISTS (
      SELECT 1 FROM public.account_deletion_tombstones t
      WHERE t.request_id = p_request_id AND t.completed_at IS NOT NULL
        AND t.purge_evidence_recorded_at IS NOT NULL
    )
$$;
ALTER FUNCTION public.complete_account_deletion_status(uuid) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.complete_account_deletion_status(uuid) FROM PUBLIC, lenver_finance, lenver_identity, lenver_proof_issuer;

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;

-- Provision a lane-specific attestation key outside the migration. An empty table denies every step.
CREATE TABLE public.deletion_worker_evidence_key (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  key_bytes bytea NOT NULL CHECK (octet_length(key_bytes) = 32)
);
REVOKE ALL ON public.deletion_worker_evidence_key FROM PUBLIC;
GRANT SELECT (key_bytes) ON public.deletion_worker_evidence_key TO lenver_protected_effect;

CREATE FUNCTION public.apply_account_deletion_worker_step(
  p_request uuid, p_holder uuid, p_step text, p_terminal_ms bigint,
  p_expires_ms bigint, p_digest text, p_mac bytea
) RETURNS timestamptz LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  verifier_key bytea;
  signed_message text;
  verified_holder uuid;
  request_holder uuid;
  result timestamptz;
BEGIN
  PERFORM public.require_lenver_read_committed();
  SELECT k.key_bytes INTO verifier_key FROM public.deletion_worker_evidence_key k;
  signed_message := concat_ws('|', 'lenver-deletion-worker-v1', current_database(),
    extract(epoch FROM pg_postmaster_start_time())::text, pg_backend_pid(), pg_current_xact_id(),
    p_request, p_holder, p_step, coalesce(p_terminal_ms::text, ''), p_expires_ms, p_digest);
  IF verifier_key IS NULL OR p_request IS NULL OR p_holder IS NULL
    OR p_step IS NULL OR p_expires_ms IS NULL OR p_digest IS NULL OR p_mac IS NULL
    OR p_digest !~ '^[0-9a-f]{64}$' OR octet_length(p_mac) <> 32
    OR p_expires_ms NOT BETWEEN extract(epoch FROM clock_timestamp()) * 1000
      AND extract(epoch FROM clock_timestamp()) * 1000 + 30000
    OR public.hmac(p_mac, verifier_key, 'sha256') IS DISTINCT FROM
      public.hmac(public.hmac(convert_to(signed_message, 'UTF8'), verifier_key, 'sha256'),
        verifier_key, 'sha256') THEN
    RAISE EXCEPTION 'Deletion worker evidence is required' USING ERRCODE = '42501';
  END IF;

  SELECT t.holder_id INTO verified_holder FROM public.account_deletion_tombstones t
    WHERE t.request_id = p_request FOR UPDATE;
  SELECT r.holder_id INTO request_holder FROM public.account_deletion_requests r
    WHERE r.request_id = p_request FOR UPDATE;
  IF p_step = 'purge' AND verified_holder = p_holder AND request_holder = p_holder THEN
    PERFORM 1 FROM public.users u WHERE u.id = p_holder FOR UPDATE;
  END IF;
  IF verified_holder IS DISTINCT FROM p_holder
    OR (request_holder IS NOT NULL AND request_holder <> p_holder)
    OR p_expires_ms < extract(epoch FROM clock_timestamp()) * 1000
    OR (SELECT e.reconciliation_required FROM public.lenver_environment e WHERE e.singleton)
      IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'Deletion worker authority is unavailable' USING ERRCODE = '42501';
  END IF;

  CASE p_step
    WHEN 'purge' THEN
      PERFORM public.process_account_deletion(p_request);
    WHEN 'confirm_purge' THEN
      PERFORM public.acknowledge_account_deletion_purge(p_request);
      PERFORM public.complete_account_deletion_status(p_request);
    WHEN 'defer_deadlock' THEN
      PERFORM public.defer_account_deletion(p_request, 'database_retry_exhausted');
    WHEN 'defer_unavailable' THEN
      PERFORM public.defer_account_deletion(p_request, 'processing_unavailable');
    WHEN 'expire' THEN
      -- Bind the authorization to the same retention instant used in the evidence.
      IF NOT EXISTS (
        SELECT 1 FROM public.expired_account_deletion_status_candidates() c
        WHERE c.request_id = p_request AND floor(extract(epoch FROM c.terminal_at) * 1000) = p_terminal_ms
      ) THEN RETURN NULL; END IF;
      SELECT x.terminal_at INTO result FROM public.purge_expired_account_deletion_statuses(ARRAY[p_request]) x;
    WHEN 'confirm_expiry' THEN
      IF NOT EXISTS (
        SELECT 1 FROM public.account_deletion_tombstones t WHERE t.request_id = p_request
          AND floor(extract(epoch FROM t.status_expired_at) * 1000) = p_terminal_ms
      ) THEN
        RAISE EXCEPTION 'Deletion expiry evidence does not match' USING ERRCODE = '42501';
      END IF;
      PERFORM public.acknowledge_account_deletion_status_expiry(ARRAY[p_request]);
    ELSE
      RAISE EXCEPTION 'Invalid deletion worker step' USING ERRCODE = '42501';
  END CASE;
  RETURN result;
END
$$;
ALTER FUNCTION public.apply_account_deletion_worker_step(uuid,uuid,text,bigint,bigint,text,bytea)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.apply_account_deletion_worker_step(uuid,uuid,text,bigint,bigint,text,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.apply_account_deletion_worker_step(uuid,uuid,text,bigint,bigint,text,bytea)
  TO lenver_deletion_worker;

COMMIT;
