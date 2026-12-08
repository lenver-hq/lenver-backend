BEGIN;

CREATE FUNCTION public.require_writer_attestation(
  p_operation_ref text, p_holder uuid, p_request_hash text, p_terms jsonb,
  p_family uuid, p_method text, p_terms_digest text, p_expires_ms bigint, p_mac bytea
) RETURNS void LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  verifier_key bytea;
  signed_message text;
  now_ms numeric := extract(epoch FROM clock_timestamp()) * 1000;
BEGIN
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
REVOKE ALL ON FUNCTION public.require_writer_attestation(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.require_writer_attestation(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  TO lenver_protected_effect;

CREATE FUNCTION public.apply_mvp_contextual_authorization(
  proof_id uuid, holder_id uuid, family_id uuid, session_method text, intent_id uuid,
  expected_revision bigint, expected_hash text, expected_terms jsonb,
  terms_digest text, expires_ms bigint, mac bytea
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM public.lenver_lock_holder(holder_id);
  PERFORM public.require_writer_attestation(
    'mvp.audit.confirm:' || intent_id::text, holder_id, expected_hash,
    jsonb_build_array(proof_id, expected_revision::text, expected_terms),
    family_id, session_method, terms_digest, expires_ms, mac);
  RETURN public.apply_mvp_contextual_authorization(
    proof_id, holder_id, family_id, session_method, intent_id,
    expected_revision, expected_hash, expected_terms);
END
$$;
ALTER FUNCTION public.apply_mvp_contextual_authorization(uuid,uuid,uuid,text,uuid,bigint,text,jsonb,text,bigint,bytea)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.apply_mvp_contextual_authorization(uuid,uuid,uuid,text,uuid,bigint,text,jsonb,text,bigint,bytea)
  FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.apply_mvp_contextual_authorization(uuid,uuid,uuid,text,uuid,bigint,text,jsonb)
  FROM lenver_finance;
GRANT EXECUTE ON FUNCTION public.apply_mvp_contextual_authorization(uuid,uuid,uuid,text,uuid,bigint,text,jsonb,text,bigint,bytea)
  TO lenver_finance;

CREATE FUNCTION public.accept_account_deletion(
  holder_id uuid, family_id uuid, session_method text, request_id uuid,
  proof_id uuid, proof_hash text, lookup_hash text,
  terms_digest text, expires_ms bigint, mac bytea
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM public.lenver_lock_holder(holder_id);
  PERFORM public.require_writer_attestation(
    'deletions.accept:' || request_id::text, holder_id, proof_hash,
    jsonb_build_array(proof_id, lookup_hash),
    family_id, session_method, terms_digest, expires_ms, mac);
  RETURN public.accept_account_deletion(
    holder_id, family_id, session_method, request_id, proof_id, proof_hash, lookup_hash);
END
$$;
ALTER FUNCTION public.accept_account_deletion(uuid,uuid,text,uuid,uuid,text,text,text,bigint,bytea)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.accept_account_deletion(uuid,uuid,text,uuid,uuid,text,text,text,bigint,bytea)
  FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.accept_account_deletion(uuid,uuid,text,uuid,uuid,text,text)
  FROM lenver_identity;
GRANT EXECUTE ON FUNCTION public.accept_account_deletion(uuid,uuid,text,uuid,uuid,text,text,text,bigint,bytea)
  TO lenver_identity;

ALTER FUNCTION public.insert_authorized_transaction(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  RENAME TO insert_authorized_transaction_row;
REVOKE EXECUTE ON FUNCTION public.insert_authorized_transaction_row(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  FROM lenver_finance;

CREATE FUNCTION public.insert_authorized_transaction(
  p_operation_ref text, p_holder uuid, p_request_hash text, p_row jsonb,
  p_family uuid, p_method text, p_terms_digest text, p_expires_ms bigint, p_mac bytea
) RETURNS public.transactions LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE inserted public.transactions;
BEGIN
  PERFORM public.lenver_lock_holder(p_holder);
  inserted := public.insert_authorized_transaction_row(
    p_operation_ref, p_holder, p_request_hash, p_row,
    p_family, p_method, p_terms_digest, p_expires_ms, p_mac);
  IF p_operation_ref LIKE 'transactions.create:%' THEN
    INSERT INTO public.idempotency_keys (id, user_id, idempotency_key, request_hash, response)
    VALUES (gen_random_uuid(), p_holder, split_part(p_operation_ref, ':', 2)::uuid,
      p_request_hash, jsonb_build_object(
        'id', inserted.id, 'accountId', inserted.account_id, 'categoryId', inserted.category_id,
        'type', inserted.type, 'amountMinor', inserted.amount_minor::text,
        'currency', inserted.currency, 'description', inserted.description,
        'occurredAt', to_char(inserted.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        'createdAt', to_char(inserted.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')));
  END IF;
  RETURN inserted;
END
$$;
ALTER FUNCTION public.insert_authorized_transaction(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.insert_authorized_transaction(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.insert_authorized_transaction(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  TO lenver_finance;

COMMIT;
