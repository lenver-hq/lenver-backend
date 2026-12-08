BEGIN;

DO $$
BEGIN
  IF (SELECT version FROM public.lenver_schema_version WHERE singleton)
      IS DISTINCT FROM '20261203_v44b_durable_intents' THEN
    RAISE EXCEPTION 'V6-A requires V4.4B schema';
  END IF;
END
$$;

ALTER TABLE public.users ADD COLUMN deletion_requested_at timestamptz;

ALTER TABLE public.mvp_contextual_authorizations
  DROP CONSTRAINT mvp_contextual_authorizations_terms_check;
ALTER TABLE public.mvp_contextual_authorizations
  ADD CONSTRAINT mvp_contextual_authorizations_terms_check
  CHECK (terms->>'action' IN ('correct', 'invalidate', 'replace_check', 'suspend_base', 'correct_base', 'delete_account'));

CREATE TABLE public.account_deletion_tombstones (
  holder_id uuid PRIMARY KEY,
  request_id uuid NOT NULL UNIQUE,
  accepted_at timestamptz NOT NULL,
  completed_at timestamptz,
  scope_version smallint NOT NULL DEFAULT 1 CHECK (scope_version = 1)
);

CREATE TABLE public.account_deletion_requests (
  request_id uuid PRIMARY KEY,
  holder_id uuid,
  lookup_proof_hash text NOT NULL CHECK (lookup_proof_hash ~ '^[0-9a-f]{64}$'),
  status text NOT NULL CHECK (status IN ('accepted', 'processing', 'partial', 'completed')),
  data_status text NOT NULL CHECK (data_status IN ('pending', 'complete')),
  provider_status text NOT NULL CHECK (provider_status IN ('pending', 'simulated', 'not_applicable')),
  provider_required boolean NOT NULL,
  accepted_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  terminal_at timestamptz,
  next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  last_error_code text CHECK (last_error_code IS NULL OR last_error_code IN ('database_retry_exhausted', 'processing_unavailable')),
  CHECK (status <> 'completed' OR (terminal_at IS NOT NULL AND data_status = 'complete' AND provider_status <> 'pending')),
  CHECK (status = 'completed' OR terminal_at IS NULL),
  CHECK (status <> 'partial' OR (data_status = 'complete' AND provider_status = 'pending'))
);
CREATE UNIQUE INDEX account_deletion_one_open_request
  ON public.account_deletion_requests(holder_id) WHERE holder_id IS NOT NULL;
CREATE INDEX account_deletion_work_queue
  ON public.account_deletion_requests(next_attempt_at, accepted_at)
  WHERE status IN ('accepted', 'processing', 'partial');

ALTER TABLE public.account_deletion_tombstones OWNER TO lenver_protected_effect;
ALTER TABLE public.account_deletion_requests OWNER TO lenver_protected_effect;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.account_deletion_requests TO lenver_protected_effect;
GRANT SELECT, INSERT, UPDATE ON public.account_deletion_tombstones TO lenver_protected_effect;
GRANT SELECT (id, email, deletion_requested_at) ON public.users TO lenver_protected_effect;
GRANT UPDATE (deletion_requested_at, email, password_hash, email_verified_at) ON public.users TO lenver_protected_effect;
GRANT DELETE ON public.users, public.refresh_sessions TO lenver_protected_effect;
GRANT SELECT (user_id, revoked_at) ON public.refresh_sessions TO lenver_protected_effect;
GRANT UPDATE (revoked_at) ON public.refresh_sessions TO lenver_protected_effect;
GRANT SELECT (id, user_id, revoked_at, unlinked_at) ON public.auth_identities TO lenver_protected_effect;
GRANT UPDATE (provider_subject, provider_email, is_private_email,
  provider_refresh_token_ciphertext, last_provider_validation_at, revoked_at, unlinked_at)
  ON public.auth_identities TO lenver_protected_effect;
GRANT SELECT ON public.identity_method_receipts, public.identity_email_proofs,
  public.identity_password_changes, public.accounts, public.categories, public.transactions,
  public.idempotency_keys, public.mvp_accounts, public.mvp_balance_checks,
  public.mvp_expense_recoveries, public.mvp_movement_versions, public.mvp_check_replacements,
  public.mvp_base_versions, public.mvp_attribution_versions, public.mvp_check_resolution_events,
  public.mvp_check_resolution_state, public.mvp_contextual_authorizations, public.mvp_write_intents,
  public.mvp_protected_receipt_anchors TO lenver_protected_effect;
GRANT DELETE ON public.auth_identities, public.refresh_sessions, public.identity_method_receipts,
  public.identity_email_proofs, public.identity_password_changes,
  public.accounts, public.categories, public.transactions, public.idempotency_keys,
  public.mvp_accounts, public.mvp_balance_checks, public.mvp_expense_recoveries,
  public.mvp_movement_versions, public.mvp_check_replacements, public.mvp_base_versions,
  public.mvp_attribution_versions, public.mvp_check_resolution_events,
  public.mvp_check_resolution_state, public.mvp_contextual_authorizations,
  public.mvp_write_intents, public.mvp_protected_receipt_anchors TO lenver_protected_effect;

CREATE FUNCTION public.allow_account_deletion_cleanup() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF current_user <> 'lenver_protected_effect' OR NOT EXISTS (
    SELECT 1 FROM public.account_deletion_tombstones t
    JOIN public.account_deletion_requests r ON r.request_id = t.request_id
    WHERE t.holder_id = OLD.user_id AND r.holder_id = OLD.user_id
      AND r.status IN ('accepted', 'processing', 'partial')
  ) THEN
    RAISE EXCEPTION 'Financial history can only be removed by an active account deletion'
      USING ERRCODE = '42501';
  END IF;
  RETURN OLD;
END
$$;

DROP TRIGGER mvp_base_version_write ON public.mvp_base_versions;
CREATE TRIGGER mvp_base_version_write BEFORE INSERT OR UPDATE ON public.mvp_base_versions
FOR EACH ROW EXECUTE FUNCTION public.write_mvp_base_version();
CREATE TRIGGER mvp_base_version_delete BEFORE DELETE ON public.mvp_base_versions
FOR EACH ROW EXECUTE FUNCTION public.allow_account_deletion_cleanup();

DROP TRIGGER mvp_check_write ON public.mvp_balance_checks;
CREATE TRIGGER mvp_check_write BEFORE INSERT OR UPDATE ON public.mvp_balance_checks
FOR EACH ROW EXECUTE FUNCTION public.write_mvp_balance_check();
CREATE TRIGGER mvp_check_delete BEFORE DELETE ON public.mvp_balance_checks
FOR EACH ROW EXECUTE FUNCTION public.allow_account_deletion_cleanup();

DROP TRIGGER mvp_expense_recovery_write ON public.mvp_expense_recoveries;
CREATE TRIGGER mvp_expense_recovery_write BEFORE INSERT OR UPDATE ON public.mvp_expense_recoveries
FOR EACH ROW EXECUTE FUNCTION public.write_mvp_expense_recovery();
CREATE TRIGGER mvp_expense_recovery_delete BEFORE DELETE ON public.mvp_expense_recoveries
FOR EACH ROW EXECUTE FUNCTION public.allow_account_deletion_cleanup();

DROP TRIGGER mvp_movement_version_write ON public.mvp_movement_versions;
CREATE TRIGGER mvp_movement_version_write BEFORE INSERT OR UPDATE ON public.mvp_movement_versions
FOR EACH ROW EXECUTE FUNCTION public.write_mvp_movement_version();
CREATE TRIGGER mvp_movement_version_delete BEFORE DELETE ON public.mvp_movement_versions
FOR EACH ROW EXECUTE FUNCTION public.allow_account_deletion_cleanup();

DROP TRIGGER mvp_check_replacement_write ON public.mvp_check_replacements;
CREATE TRIGGER mvp_check_replacement_write BEFORE INSERT OR UPDATE ON public.mvp_check_replacements
FOR EACH ROW EXECUTE FUNCTION public.guard_mvp_check_replacement();
CREATE TRIGGER mvp_check_replacement_delete BEFORE DELETE ON public.mvp_check_replacements
FOR EACH ROW EXECUTE FUNCTION public.allow_account_deletion_cleanup();

DROP TRIGGER guard_mvp_attribution_version ON public.mvp_attribution_versions;
CREATE TRIGGER guard_mvp_attribution_version BEFORE INSERT OR UPDATE ON public.mvp_attribution_versions
FOR EACH ROW EXECUTE FUNCTION public.guard_mvp_attribution_version();
CREATE TRIGGER mvp_attribution_version_delete BEFORE DELETE ON public.mvp_attribution_versions
FOR EACH ROW EXECUTE FUNCTION public.allow_account_deletion_cleanup();

CREATE OR REPLACE FUNCTION public.lenver_lock_holder(holder uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  deletion_at timestamptz;
BEGIN
  SELECT u.deletion_requested_at INTO deletion_at
  FROM public.users u WHERE u.id = holder FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;
  IF deletion_at IS NOT NULL OR EXISTS (
    SELECT 1 FROM public.account_deletion_tombstones t WHERE t.holder_id = holder
  ) THEN
    RAISE EXCEPTION 'Holder is fenced for coordinated deletion'
      USING ERRCODE = '23514', CONSTRAINT = 'account_deletion_fence';
  END IF;
END
$$;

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
    FROM public.refresh_sessions s JOIN public.users u ON u.id = s.user_id
    WHERE s.user_id = holder AND s.family_id = family AND s.revoked_at IS NULL
      AND u.deletion_requested_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM public.account_deletion_tombstones t WHERE t.holder_id = u.id)
      AND clock_timestamp() < LEAST(s.expires_at, s.family_expires_at)
      AND s.family_expires_at IS NOT NULL
      AND ((method = 'password' AND s.auth_identity_id IS NULL AND u.password_hash IS NOT NULL)
        OR (method = 'apple' AND EXISTS (
          SELECT 1 FROM public.auth_identities i
          WHERE i.id = s.auth_identity_id AND i.user_id = u.id AND i.revoked_at IS NULL AND i.unlinked_at IS NULL FOR SHARE
        )))
    ORDER BY deadline DESC, s.id LIMIT 1 FOR SHARE OF s
  )
  SELECT s.email, s.password_verified, s.has_password, s.has_apple, s.financial_access
  FROM locked_session s WHERE clock_timestamp() < s.deadline
$$;

CREATE OR REPLACE FUNCTION public.assert_user_has_auth_method(p_user_id uuid)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE has_auth_method boolean;
BEGIN
  PERFORM 1 FROM public.users WHERE id = p_user_id FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT u.password_hash IS NOT NULL OR EXISTS (
    SELECT 1 FROM public.auth_identities ai WHERE ai.user_id = u.id
  ) INTO has_auth_method FROM public.users u WHERE u.id = p_user_id;
  IF NOT COALESCE(has_auth_method, false) AND NOT EXISTS (
    SELECT 1 FROM public.users u WHERE u.id = p_user_id AND u.deletion_requested_at IS NOT NULL
  ) THEN
    RAISE EXCEPTION 'user must have a password or external identity'
      USING ERRCODE = '23514', CONSTRAINT = 'users_auth_method_check';
  END IF;
END
$$;

CREATE OR REPLACE FUNCTION public.lock_lenver_writer_holder() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE holder_id uuid;
BEGIN
  PERFORM public.require_lenver_read_committed();
  IF TG_OP = 'UPDATE' AND (to_jsonb(OLD)->>TG_ARGV[0]) IS DISTINCT FROM (to_jsonb(NEW)->>TG_ARGV[0]) THEN
    RAISE EXCEPTION 'Holder cannot change through a restricted writer' USING ERRCODE = '42501';
  END IF;
  holder_id := CASE WHEN TG_OP = 'DELETE' THEN (to_jsonb(OLD)->>TG_ARGV[0])::uuid
                    ELSE (to_jsonb(NEW)->>TG_ARGV[0])::uuid END;
  IF current_user = 'lenver_protected_effect' THEN
    PERFORM 1 FROM public.users WHERE id = holder_id FOR UPDATE;
  ELSE
    PERFORM public.lenver_lock_holder(holder_id);
  END IF;
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END
$$;

CREATE FUNCTION public.prevent_tombstoned_holder_reuse() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM public.account_deletion_tombstones t WHERE t.holder_id = NEW.id) THEN
    RAISE EXCEPTION 'Holder cannot be reactivated' USING ERRCODE = '23514', CONSTRAINT = 'account_deletion_fence';
  END IF;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION public.prevent_tombstoned_holder_reuse() FROM PUBLIC;
CREATE TRIGGER account_deletion_no_reactivation
BEFORE INSERT ON public.users
FOR EACH ROW EXECUTE FUNCTION public.prevent_tombstoned_holder_reuse();

CREATE OR REPLACE FUNCTION public.guard_user_deletion_fence() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF current_user <> 'lenver_protected_effect' THEN
    PERFORM public.lenver_lock_holder(OLD.id);
  END IF;
  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END
$$;
CREATE TRIGGER account_deletion_user_fence
BEFORE UPDATE OR DELETE ON public.users
FOR EACH ROW EXECUTE FUNCTION public.guard_user_deletion_fence();

CREATE FUNCTION public.accept_account_deletion(
  holder_id uuid, family_id uuid, session_method text, request_id uuid,
  proof_id uuid, proof_hash text, lookup_hash text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE has_apple boolean; proof public.mvp_contextual_authorizations%ROWTYPE;
        accepted timestamptz := clock_timestamp(); existing public.account_deletion_requests%ROWTYPE;
BEGIN
  PERFORM public.require_lenver_read_committed();
  SELECT * INTO existing FROM public.account_deletion_requests WHERE account_deletion_requests.request_id = accept_account_deletion.request_id;
  IF FOUND THEN
    IF existing.lookup_proof_hash <> lookup_hash OR existing.holder_id IS DISTINCT FROM accept_account_deletion.holder_id THEN
      RAISE EXCEPTION 'Deletion request key conflict' USING ERRCODE = '23505', CONSTRAINT = 'account_deletion_request_conflict';
    END IF;
    RETURN jsonb_build_object('requestId', existing.request_id, 'status', existing.status,
      'dataStatus', existing.data_status, 'providerStatus', existing.provider_status,
      'acceptedAt', existing.accepted_at, 'updatedAt', existing.updated_at,
      'completedAt', existing.terminal_at, 'errorCode', existing.last_error_code);
  END IF;
  PERFORM public.lenver_lock_holder(holder_id);
  IF NOT EXISTS (SELECT 1 FROM public.lenver_session_authority(holder_id, family_id, session_method)) THEN
    RAISE EXCEPTION 'Current session required' USING ERRCODE = '42501';
  END IF;
  DELETE FROM public.mvp_contextual_authorizations p WHERE p.id = proof_id
    AND p.holder = holder_id AND p.family = family_id AND p.method = session_method
    AND p.environment = public.lenver_contextual_environment() AND p.intent = request_id
    AND p.revision = 1 AND p.request_hash = proof_hash
    AND p.terms = jsonb_build_object('action', 'delete_account', 'requestId', request_id::text)
    AND clock_timestamp() < p.issued_at + interval '5 minutes'
    AND clock_timestamp() < p.session_expires_at
  RETURNING p.* INTO proof;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Valid deletion authorization required' USING ERRCODE = '42501', CONSTRAINT = 'account_deletion_proof_required';
  END IF;
  SELECT EXISTS (SELECT 1 FROM public.auth_identities i WHERE i.user_id = u.id AND i.revoked_at IS NULL AND i.unlinked_at IS NULL)
    INTO has_apple FROM public.users u WHERE u.id = holder_id;
  IF NOT EXISTS (SELECT 1 FROM public.lenver_session_authority(holder_id, family_id, session_method)) THEN
    RAISE EXCEPTION 'Current session required' USING ERRCODE = '42501';
  END IF;
  INSERT INTO public.account_deletion_requests
    (request_id, holder_id, lookup_proof_hash, status, data_status, provider_status,
     provider_required, accepted_at, updated_at)
  VALUES (request_id, holder_id, lookup_hash, 'accepted', 'pending',
    CASE WHEN has_apple THEN 'pending' ELSE 'not_applicable' END,
    has_apple, accepted, accepted);
  INSERT INTO public.account_deletion_tombstones(holder_id, request_id, accepted_at)
    VALUES (holder_id, request_id, accepted);
  UPDATE public.users SET deletion_requested_at = accepted WHERE id = holder_id;
  UPDATE public.refresh_sessions SET revoked_at = accepted WHERE user_id = holder_id AND revoked_at IS NULL;
  RETURN jsonb_build_object('requestId', request_id, 'status', 'accepted', 'dataStatus', 'pending',
    'providerStatus', CASE WHEN has_apple THEN 'pending' ELSE 'not_applicable' END,
    'acceptedAt', accepted, 'updatedAt', accepted, 'completedAt', NULL, 'errorCode', NULL);
END
$$;
REVOKE ALL ON FUNCTION public.accept_account_deletion(uuid,uuid,text,uuid,uuid,text,text) FROM PUBLIC;
ALTER FUNCTION public.accept_account_deletion(uuid,uuid,text,uuid,uuid,text,text) OWNER TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.accept_account_deletion(uuid,uuid,text,uuid,uuid,text,text) TO lenver_identity;

CREATE FUNCTION public.account_deletion_status(request_id uuid, lookup_hash text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE item public.account_deletion_requests%ROWTYPE;
BEGIN
  SELECT * INTO item FROM public.account_deletion_requests r
  WHERE r.request_id = account_deletion_status.request_id
    AND r.lookup_proof_hash = account_deletion_status.lookup_hash
    AND (r.terminal_at IS NULL OR r.terminal_at + interval '30 days' > clock_timestamp());
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN jsonb_build_object('requestId', item.request_id, 'status', item.status,
    'dataStatus', item.data_status, 'providerStatus', item.provider_status,
    'acceptedAt', item.accepted_at, 'updatedAt', item.updated_at,
    'completedAt', item.terminal_at, 'errorCode', item.last_error_code);
END
$$;
REVOKE ALL ON FUNCTION public.account_deletion_status(uuid,text) FROM PUBLIC;
ALTER FUNCTION public.account_deletion_status(uuid,text) OWNER TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.account_deletion_status(uuid,text) TO lenver_identity;

CREATE FUNCTION public.next_account_deletion() RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT request_id FROM public.account_deletion_requests
  WHERE status IN ('accepted', 'processing', 'partial') AND next_attempt_at <= clock_timestamp()
  ORDER BY accepted_at, request_id LIMIT 1
$$;
REVOKE ALL ON FUNCTION public.next_account_deletion() FROM PUBLIC;
ALTER FUNCTION public.next_account_deletion() OWNER TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.next_account_deletion() TO lenver_identity;

CREATE FUNCTION public.process_account_deletion(request_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE item public.account_deletion_requests%ROWTYPE; v_holder_id uuid;
BEGIN
  PERFORM public.require_lenver_read_committed();
  SELECT * INTO item FROM public.account_deletion_requests r
    WHERE r.request_id = process_account_deletion.request_id FOR UPDATE;
  IF NOT FOUND OR item.status = 'completed' OR item.next_attempt_at > clock_timestamp() THEN RETURN; END IF;
  v_holder_id := item.holder_id;
  UPDATE public.account_deletion_requests SET status = 'processing', attempts = attempts + 1,
    updated_at = clock_timestamp(), last_error_code = NULL WHERE account_deletion_requests.request_id = item.request_id;

  IF item.data_status = 'pending' THEN
    DELETE FROM public.mvp_check_resolution_state WHERE user_id = v_holder_id;
    DELETE FROM public.mvp_check_resolution_events WHERE user_id = v_holder_id;
    DELETE FROM public.mvp_check_replacements WHERE user_id = v_holder_id;
    DELETE FROM public.mvp_attribution_versions WHERE user_id = v_holder_id;
    DELETE FROM public.mvp_movement_versions WHERE user_id = v_holder_id;
    DELETE FROM public.mvp_base_versions WHERE user_id = v_holder_id;
    DELETE FROM public.mvp_expense_recoveries WHERE user_id = v_holder_id;
    DELETE FROM public.mvp_balance_checks WHERE user_id = v_holder_id;
    DELETE FROM public.mvp_protected_receipt_anchors a WHERE a.holder = v_holder_id;
    DELETE FROM public.mvp_accounts WHERE user_id = v_holder_id;
    DELETE FROM public.mvp_write_intents WHERE mvp_write_intents.holder = v_holder_id;
    DELETE FROM public.mvp_contextual_authorizations WHERE mvp_contextual_authorizations.holder = v_holder_id;
    DELETE FROM public.identity_email_proofs WHERE user_id = v_holder_id;
    DELETE FROM public.identity_password_changes WHERE user_id = v_holder_id;
    DELETE FROM public.identity_method_receipts WHERE user_id = v_holder_id;
    DELETE FROM public.refresh_sessions WHERE user_id = v_holder_id;
    DELETE FROM public.transactions WHERE user_id = v_holder_id;
    DELETE FROM public.accounts WHERE user_id = v_holder_id;
    DELETE FROM public.categories WHERE user_id = v_holder_id;
    DELETE FROM public.idempotency_keys WHERE user_id = v_holder_id;
    UPDATE public.users SET email = NULL, password_hash = NULL WHERE id = v_holder_id;
    UPDATE public.account_deletion_requests SET data_status = 'complete',
      status = CASE WHEN provider_required THEN 'partial' ELSE 'processing' END,
      updated_at = clock_timestamp() WHERE account_deletion_requests.request_id = item.request_id;
    IF item.provider_required THEN RETURN; END IF;
  END IF;

  IF item.provider_required AND item.provider_status = 'pending' THEN
    UPDATE public.auth_identities SET provider_subject = 'deleted:' || id::text,
      provider_email = NULL, is_private_email = false,
      provider_refresh_token_ciphertext = NULL, last_provider_validation_at = NULL,
      revoked_at = COALESCE(revoked_at, clock_timestamp()), unlinked_at = COALESCE(unlinked_at, clock_timestamp())
    WHERE user_id = v_holder_id;
    DELETE FROM public.auth_identities WHERE user_id = v_holder_id;
    UPDATE public.users SET email = NULL, password_hash = NULL WHERE id = v_holder_id;
  END IF;
  DELETE FROM public.users WHERE id = v_holder_id;
  UPDATE public.account_deletion_tombstones SET completed_at = clock_timestamp() WHERE holder_id = v_holder_id;
  UPDATE public.account_deletion_requests SET holder_id = NULL,
    provider_status = CASE WHEN provider_required THEN 'simulated' ELSE 'not_applicable' END,
    status = 'completed', terminal_at = clock_timestamp(), updated_at = clock_timestamp(),
    last_error_code = NULL WHERE account_deletion_requests.request_id = item.request_id;
END
$$;
REVOKE ALL ON FUNCTION public.process_account_deletion(uuid) FROM PUBLIC;
ALTER FUNCTION public.process_account_deletion(uuid) OWNER TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.process_account_deletion(uuid) TO lenver_identity;

CREATE FUNCTION public.defer_account_deletion(request_id uuid, error_code text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  UPDATE public.account_deletion_requests SET status = CASE WHEN data_status = 'complete' THEN 'partial' ELSE 'accepted' END,
    attempts = attempts + 1, updated_at = clock_timestamp(),
    next_attempt_at = clock_timestamp() + interval '30 seconds',
    last_error_code = CASE WHEN error_code = 'database_retry_exhausted' THEN error_code ELSE 'processing_unavailable' END
  WHERE account_deletion_requests.request_id = defer_account_deletion.request_id
    AND status <> 'completed';
END
$$;
REVOKE ALL ON FUNCTION public.defer_account_deletion(uuid,text) FROM PUBLIC;
ALTER FUNCTION public.defer_account_deletion(uuid,text) OWNER TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.defer_account_deletion(uuid,text) TO lenver_identity;

CREATE FUNCTION public.purge_expired_account_deletion_status() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE affected integer;
BEGIN
  DELETE FROM public.account_deletion_requests WHERE terminal_at < clock_timestamp() - interval '30 days';
  GET DIAGNOSTICS affected = ROW_COUNT;
  RETURN affected;
END
$$;
REVOKE ALL ON FUNCTION public.purge_expired_account_deletion_status() FROM PUBLIC;
ALTER FUNCTION public.purge_expired_account_deletion_status() OWNER TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.purge_expired_account_deletion_status() TO lenver_identity;

UPDATE public.lenver_schema_version SET version = '20261205_v6a_coordinated_deletion', recorded_at = statement_timestamp()
WHERE singleton;

COMMIT;
