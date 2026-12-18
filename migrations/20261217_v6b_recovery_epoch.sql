BEGIN;

UPDATE public.lenver_environment SET reconciliation_required = true WHERE singleton;

-- This projection is only a second fence. Runtime authority requires the
-- independently verified, matching epoch, target and replay digest.
CREATE TABLE public.recovery_epoch_projection (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  epoch bigint NOT NULL CHECK (epoch > 0),
  generation text NOT NULL,
  schema_marker text NOT NULL,
  database_name name NOT NULL,
  replay_digest text NOT NULL CHECK (replay_digest ~ '^[0-9a-f]{64}$')
);

CREATE TABLE public.recovery_blocked_holders (
  holder_id uuid PRIMARY KEY
);

ALTER TABLE public.refresh_sessions ADD COLUMN authority_epoch bigint;
REVOKE ALL ON public.recovery_epoch_projection, public.recovery_blocked_holders FROM PUBLIC;
GRANT SELECT, UPDATE ON public.recovery_epoch_projection TO lenver_protected_effect;
GRANT SELECT ON public.recovery_blocked_holders TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.lenver_recovery_provenance() TO lenver_protected_effect;

CREATE FUNCTION public.bind_recovery_epoch(
  expected_epoch text, expected_generation text, expected_schema text, expected_digest text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET lock_timeout = '1500ms' AS $$
BEGIN
  IF NOT EXISTS (
    SELECT FROM public.recovery_epoch_projection p
    CROSS JOIN public.lenver_recovery_provenance() observed
    WHERE p.singleton AND p.epoch::text = expected_epoch
      AND p.generation = expected_generation AND p.schema_marker = expected_schema
      AND p.replay_digest = expected_digest AND p.database_name = current_database()
      AND observed.system_identifier || ':' || observed.timeline_id = p.generation
      AND observed.schema_marker = p.schema_marker AND NOT pg_is_in_recovery()
      AND (SELECT e.reconciliation_required FROM public.lenver_environment e WHERE e.singleton) IS FALSE
    FOR SHARE OF p
  ) THEN
    RAISE EXCEPTION 'Recovery authority unavailable' USING ERRCODE = '55000';
  END IF;
  PERFORM set_config('lenver.authority_epoch', expected_epoch, true);
  PERFORM set_config('lenver.authority_replay_digest', expected_digest, true);
END
$$;
ALTER FUNCTION public.bind_recovery_epoch(text,text,text,text) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.bind_recovery_epoch(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.bind_recovery_epoch(text,text,text,text)
  TO lenver_finance, lenver_identity, lenver_proof_issuer, lenver_deletion_worker;

CREATE FUNCTION public.current_bound_recovery_epoch() RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT p.epoch FROM public.recovery_epoch_projection p
  CROSS JOIN public.lenver_recovery_provenance() observed
  WHERE p.singleton AND p.epoch::text = current_setting('lenver.authority_epoch', true)
    AND p.replay_digest = current_setting('lenver.authority_replay_digest', true)
    AND p.database_name = current_database()
    AND observed.system_identifier || ':' || observed.timeline_id = p.generation
    AND observed.schema_marker = p.schema_marker AND NOT pg_is_in_recovery()
    AND (SELECT e.reconciliation_required FROM public.lenver_environment e WHERE e.singleton) IS FALSE
  FOR SHARE OF p
$$;
ALTER FUNCTION public.current_bound_recovery_epoch() OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.current_bound_recovery_epoch() FROM PUBLIC;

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
      AND s.authority_epoch = public.current_bound_recovery_epoch()
      AND NOT EXISTS (SELECT FROM public.recovery_blocked_holders b WHERE b.holder_id = u.id)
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


CREATE FUNCTION public.require_recovery_epoch() RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF public.current_bound_recovery_epoch() IS NULL THEN
    RAISE EXCEPTION 'Recovery authority unavailable' USING ERRCODE = '55000';
  END IF;
END
$$;
REVOKE ALL ON FUNCTION public.require_recovery_epoch() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.require_recovery_epoch() TO lenver_protected_effect;

CREATE FUNCTION public.stamp_session_recovery_epoch() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM public.require_recovery_epoch();
  IF EXISTS (SELECT FROM public.recovery_blocked_holders WHERE holder_id = NEW.user_id)
    OR EXISTS (SELECT FROM public.account_deletion_tombstones WHERE holder_id = NEW.user_id) THEN
    RAISE EXCEPTION 'Identity unavailable'
      USING ERRCODE = '23514', CONSTRAINT = 'account_deletion_fence';
  END IF;
  NEW.authority_epoch := public.current_bound_recovery_epoch();
  RETURN NEW;
END
$$;
ALTER FUNCTION public.stamp_session_recovery_epoch() OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.stamp_session_recovery_epoch() FROM PUBLIC;
CREATE TRIGGER stamp_session_recovery_epoch BEFORE INSERT ON public.refresh_sessions
  FOR EACH ROW EXECUTE FUNCTION public.stamp_session_recovery_epoch();

-- Only the migration owner can invoke replay. The caller is the future
-- independent recovery operator, after verifying the sealed replay plan.
CREATE FUNCTION public.reapply_recovery_epoch(
  next_epoch bigint, expected_generation text, expected_schema text, replay_digest text,
  tombstones jsonb, blocked_holders uuid[], revoked_apple_methods uuid[]
) RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  previous public.recovery_epoch_projection%ROWTYPE;
BEGIN
  PERFORM pg_advisory_xact_lock(311061702, 5);
  SELECT * INTO previous FROM public.recovery_epoch_projection p WHERE p.singleton FOR UPDATE;
  IF next_epoch IS NULL OR next_epoch <= 0 OR replay_digest IS NULL
    OR replay_digest !~ '^[0-9a-f]{64}$'
    OR jsonb_typeof(tombstones) IS DISTINCT FROM 'array'
    OR blocked_holders IS NULL OR array_position(blocked_holders, NULL) IS NOT NULL
    OR revoked_apple_methods IS NULL OR array_position(revoked_apple_methods, NULL) IS NOT NULL
    OR pg_is_in_recovery()
    OR NOT EXISTS (
      SELECT FROM public.lenver_recovery_provenance() observed
      WHERE observed.system_identifier || ':' || observed.timeline_id = expected_generation
        AND observed.schema_marker = expected_schema
    )
    OR (previous.epoch IS NOT NULL AND next_epoch < previous.epoch)
    OR (next_epoch = previous.epoch AND (
      previous.generation IS DISTINCT FROM expected_generation
      OR previous.schema_marker IS DISTINCT FROM expected_schema
      OR previous.database_name IS DISTINCT FROM current_database()
      OR previous.replay_digest IS DISTINCT FROM replay_digest
    ))
  THEN
    RAISE EXCEPTION 'Incompatible recovery replay' USING ERRCODE = '55000';
  END IF;
  UPDATE public.lenver_environment SET reconciliation_required = true WHERE singleton;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Recovery environment is missing' USING ERRCODE = '55000';
  END IF;

  -- Revoke live authorities while the coordinated-deletion fence is still
  -- absent. Its row guards reject even cleanup writes after the fence lands.
  UPDATE public.auth_identities a
  SET revoked_at = COALESCE(a.revoked_at, clock_timestamp()),
      provider_refresh_token_ciphertext = NULL
  WHERE a.provider = 'apple' AND a.id = ANY(revoked_apple_methods);
  UPDATE public.refresh_sessions SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;

  UPDATE public.users u SET deletion_requested_at = item.accepted_at
    FROM jsonb_to_recordset(tombstones) item(holder_id uuid, accepted_at timestamptz)
    WHERE u.id = item.holder_id AND u.deletion_requested_at IS NULL
      AND NOT EXISTS (SELECT FROM public.account_deletion_tombstones t WHERE t.holder_id = u.id);

  INSERT INTO public.account_deletion_tombstones AS existing (holder_id, request_id, accepted_at)
    SELECT item.holder_id, item.request_id, item.accepted_at
    FROM jsonb_to_recordset(tombstones) item(holder_id uuid, request_id uuid, accepted_at timestamptz)
    ON CONFLICT (holder_id) DO NOTHING;
  IF EXISTS (
    SELECT FROM jsonb_to_recordset(tombstones) item(holder_id uuid, request_id uuid, accepted_at timestamptz)
    WHERE NOT EXISTS (
      SELECT FROM public.account_deletion_tombstones t
      WHERE t.holder_id = item.holder_id AND t.request_id = item.request_id
        AND t.accepted_at = item.accepted_at
    ) OR EXISTS (
      SELECT FROM public.users u WHERE u.id = item.holder_id
        AND u.deletion_requested_at IS DISTINCT FROM item.accepted_at
    )
  ) THEN
    RAISE EXCEPTION 'Incompatible deletion tombstone' USING ERRCODE = '55000';
  END IF;

  INSERT INTO public.recovery_blocked_holders (holder_id)
    SELECT unnest(blocked_holders)
    UNION SELECT a.user_id FROM public.auth_identities a
      WHERE a.provider = 'apple' AND a.id = ANY(revoked_apple_methods)
    ON CONFLICT DO NOTHING;

  -- Only pending proofs confer authority. Keep committed password receipts.
  DELETE FROM public.identity_email_proofs WHERE consumed_at IS NULL;
  DELETE FROM public.identity_password_changes WHERE committed_at IS NULL;
  DELETE FROM public.mvp_contextual_authorizations;

  INSERT INTO public.recovery_epoch_projection AS p
    (epoch, generation, schema_marker, database_name, replay_digest)
  VALUES (next_epoch, expected_generation, expected_schema, current_database(), replay_digest)
  ON CONFLICT (singleton) DO UPDATE SET epoch = EXCLUDED.epoch,
    generation = EXCLUDED.generation, schema_marker = EXCLUDED.schema_marker,
    database_name = EXCLUDED.database_name, replay_digest = EXCLUDED.replay_digest;
END
$$;
REVOKE ALL ON FUNCTION public.reapply_recovery_epoch(bigint,text,text,text,jsonb,uuid[],uuid[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.require_writer_attestation(
  p_operation_ref text, p_holder uuid, p_request_hash text, p_terms jsonb,
  p_family uuid, p_method text, p_terms_digest text, p_expires_ms bigint, p_mac bytea
) RETURNS void LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  verifier_key bytea;
  signed_message text;
  now_ms numeric := extract(epoch FROM clock_timestamp()) * 1000;
BEGIN
  PERFORM public.require_recovery_epoch();
  PERFORM public.require_lenver_read_committed();
  SELECT k.key_bytes INTO verifier_key FROM public.financial_writer_evidence_key k;
  IF verifier_key IS NULL OR p_holder IS NULL OR p_family IS NULL
    OR p_method IS NULL OR p_method NOT IN ('password', 'apple')
    OR p_request_hash IS NULL OR p_request_hash !~ '^[0-9a-f]{64}$'
    OR p_terms_digest IS NULL OR p_expires_ms IS NULL
    OR p_expires_ms NOT BETWEEN now_ms AND now_ms + 30000
    OR p_mac IS NULL OR octet_length(p_mac) <> 32
    OR (SELECT e.reconciliation_required FROM public.lenver_environment e WHERE e.singleton)
      IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'Writer attestation required' USING ERRCODE = '42501';
  END IF;

  signed_message := concat_ws('|', 'lenver-financial-writer-v1', current_database(),
    extract(epoch FROM pg_postmaster_start_time())::text, pg_backend_pid(), pg_current_xact_id(),
    p_operation_ref, p_holder, p_request_hash, p_family, p_method, p_terms_digest, p_expires_ms);
  IF p_terms_digest IS DISTINCT FROM encode(public.digest(convert_to(jsonb_build_array(
      p_operation_ref, p_holder, p_request_hash, p_terms, p_family, p_method
    )::text, 'UTF8'), 'sha256'), 'hex')
    OR public.hmac(p_mac, verifier_key, 'sha256') IS DISTINCT FROM
      public.hmac(public.hmac(convert_to(signed_message, 'UTF8'), verifier_key, 'sha256'),
        verifier_key, 'sha256') THEN
    RAISE EXCEPTION 'Writer attestation is invalid' USING ERRCODE = '42501';
  END IF;
END
$$;

ALTER FUNCTION public.insert_authorized_transaction_row(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  RENAME TO insert_transaction_row_under_epoch;
CREATE FUNCTION public.insert_authorized_transaction_row(
  p_operation_ref text, p_holder uuid, p_request_hash text, p_row jsonb,
  p_family uuid, p_method text, p_terms_digest text, p_expires_ms bigint, p_mac bytea
) RETURNS public.transactions LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM public.require_recovery_epoch();
  IF EXISTS (SELECT FROM public.recovery_blocked_holders b WHERE b.holder_id = p_holder) THEN
    RAISE EXCEPTION 'Financial authority unavailable' USING ERRCODE = '42501';
  END IF;
  RETURN public.insert_transaction_row_under_epoch($1,$2,$3,$4,$5,$6,$7,$8,$9);
END
$$;
ALTER FUNCTION public.insert_authorized_transaction_row(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.insert_authorized_transaction_row(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  FROM PUBLIC;

ALTER FUNCTION public.apply_attested_identity_command(text,uuid,text,jsonb,text,bigint,bytea)
  RENAME TO apply_attested_identity_command_under_epoch;
REVOKE EXECUTE ON FUNCTION public.apply_attested_identity_command_under_epoch(text,uuid,text,jsonb,text,bigint,bytea)
  FROM lenver_identity;
CREATE FUNCTION public.apply_attested_identity_command(
  operation_ref text, holder_id uuid, request_ref text, terms jsonb,
  terms_digest text, expires_ms bigint, mac bytea
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM public.require_recovery_epoch();
  IF EXISTS (SELECT FROM public.recovery_blocked_holders b WHERE b.holder_id = $2)
    OR EXISTS (SELECT FROM public.account_deletion_tombstones t WHERE t.holder_id = $2) THEN
    RAISE EXCEPTION 'Identity unavailable'
      USING ERRCODE = '23514', CONSTRAINT = 'account_deletion_fence';
  END IF;
  RETURN public.apply_attested_identity_command_under_epoch($1,$2,$3,$4,$5,$6,$7);
END
$$;
ALTER FUNCTION public.apply_attested_identity_command(text,uuid,text,jsonb,text,bigint,bytea)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.apply_attested_identity_command(text,uuid,text,jsonb,text,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.apply_attested_identity_command(text,uuid,text,jsonb,text,bigint,bytea)
  TO lenver_identity;

COMMIT;
