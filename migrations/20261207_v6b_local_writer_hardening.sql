BEGIN;

GRANT EXECUTE ON FUNCTION public.lenver_recovery_provenance() TO lenver_proof_issuer;

-- These reads already hold the titular lock used by account and receipt writers.
REVOKE UPDATE (name) ON public.accounts FROM lenver_finance;
REVOKE UPDATE (created_at) ON public.idempotency_keys FROM lenver_finance;
ALTER FUNCTION public.record_original_mvp_base() OWNER TO lenver_protected_effect;
ALTER FUNCTION public.record_original_mvp_base() SECURITY DEFINER;
REVOKE ALL ON FUNCTION public.record_original_mvp_base() FROM PUBLIC;
REVOKE INSERT ON public.mvp_base_versions FROM lenver_finance;

CREATE FUNCTION public.issue_attested_contextual_proof(
  operation_ref text, proof_id uuid, holder_id uuid, family_id uuid,
  session_method text, intent_id uuid, expected_revision bigint, request_digest text,
  proof_terms jsonb, session_deadline_ms bigint, terms_digest text,
  expires_ms bigint, mac bytea
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE audit_expiry timestamptz;
BEGIN
  PERFORM public.lenver_lock_holder(holder_id);
  PERFORM public.require_writer_attestation(
    operation_ref, holder_id, request_digest, jsonb_build_array(
      proof_id, intent_id, expected_revision::text, proof_terms, session_deadline_ms
    ), family_id, session_method, terms_digest, expires_ms, mac);
  IF NOT EXISTS (
      SELECT 1 FROM public.lenver_session_authority(holder_id, family_id, session_method)
      WHERE financial_access
    ) OR session_deadline_ms IS NULL
    OR session_deadline_ms <= extract(epoch FROM clock_timestamp()) * 1000
    OR NOT COALESCE(
      CASE WHEN proof_terms->>'action' = 'delete_account' THEN
        operation_ref ~ '^deletions\.reauthenticate:[0-9a-f]{64}$'
          AND expected_revision = 1
          AND proof_terms->>'requestId' = intent_id::text
      ELSE
        operation_ref = 'mvp.audit.confirm:' || intent_id::text
      END, false)
  THEN
    RAISE EXCEPTION 'Contextual proof scope is invalid' USING ERRCODE = '42501';
  END IF;
  IF operation_ref = 'mvp.audit.confirm:' || intent_id::text THEN
    SELECT i.expires_at INTO audit_expiry FROM public.mvp_write_intents i
    WHERE i.holder = holder_id AND i.intent_key = intent_id
      AND i.operation = 'mvp.audit.confirm' AND i.status = 'reserved'
      AND i.request_hash = request_digest;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Contextual proof scope is invalid' USING ERRCODE = '42501';
    END IF;
    IF audit_expiry <= clock_timestamp() THEN
      RAISE EXCEPTION 'Audit intent expired'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_expired';
    END IF;
  END IF;

  INSERT INTO public.mvp_contextual_authorizations
    (id, holder, family, method, intent, revision, request_hash, terms, session_expires_at)
  VALUES (proof_id, holder_id, family_id, session_method, intent_id, expected_revision,
    request_digest, proof_terms, to_timestamp(session_deadline_ms::double precision / 1000))
  ON CONFLICT (id) DO NOTHING;
END
$$;
ALTER FUNCTION public.issue_attested_contextual_proof(text,uuid,uuid,uuid,text,uuid,bigint,text,jsonb,bigint,text,bigint,bytea)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.issue_attested_contextual_proof(text,uuid,uuid,uuid,text,uuid,bigint,text,jsonb,bigint,text,bigint,bytea)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.issue_attested_contextual_proof(text,uuid,uuid,uuid,text,uuid,bigint,text,jsonb,bigint,text,bigint,bytea)
  TO lenver_proof_issuer;
GRANT INSERT (id, holder, family, method, intent, revision, request_hash, terms, session_expires_at)
  ON public.mvp_contextual_authorizations TO lenver_protected_effect;
REVOKE INSERT (id, holder, family, method, intent, revision, request_hash, terms, session_expires_at)
  ON public.mvp_contextual_authorizations FROM lenver_proof_issuer;

COMMIT;
