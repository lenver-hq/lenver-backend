BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;

CREATE TABLE public.financial_writer_evidence_key (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  key_bytes bytea NOT NULL CHECK (octet_length(key_bytes) = 32)
);
REVOKE ALL ON public.financial_writer_evidence_key FROM PUBLIC;
GRANT SELECT (key_bytes) ON public.financial_writer_evidence_key TO lenver_protected_effect;

REVOKE INSERT ON public.transactions FROM lenver_finance;
GRANT INSERT ON public.transactions TO lenver_protected_effect;

CREATE FUNCTION public.insert_authorized_transaction(
  p_operation_ref text, p_holder uuid, p_request_hash text, p_row jsonb,
  p_family uuid, p_method text, p_terms_digest text, p_expires_ms bigint, p_mac bytea
) RETURNS public.transactions LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  verifier_key bytea;
  signed_message text;
  expected_digest text;
  operation_key uuid;
  inserted public.transactions;
BEGIN
  PERFORM public.require_lenver_read_committed();
  SELECT k.key_bytes INTO verifier_key FROM public.financial_writer_evidence_key k;

  IF p_operation_ref !~ '^(transactions\.create|mvp\.transactions\.register|mvp\.recovery\.confirm):[0-9a-f-]{36}$'
    OR p_request_hash !~ '^[0-9a-f]{64}$'
    OR p_terms_digest !~ '^[0-9a-f]{64}$'
    OR p_row IS NULL OR jsonb_typeof(p_row) <> 'object'
    OR p_row - ARRAY['id','user_id','account_id','category_id','type','amount_minor','currency',
      'description','occurred_at','occurrence_day','occurrence_zone','latest_occurrence_at',
      'mvp_write_key','mvp_revision','mvp_recovery_id'] <> '{}'::jsonb
    OR NOT (p_row ?& ARRAY['id','user_id','account_id','category_id','type','amount_minor','currency',
      'description','occurred_at','mvp_write_key','mvp_revision'])
    OR p_row->>'user_id' IS DISTINCT FROM p_holder::text
    OR (p_family IS NULL) <> (p_method IS NULL)
    OR (p_method IS NOT NULL AND p_method NOT IN ('password','apple'))
    OR (SELECT e.reconciliation_required FROM public.lenver_environment e WHERE e.singleton)
      IS DISTINCT FROM false
    OR p_expires_ms NOT BETWEEN extract(epoch FROM clock_timestamp()) * 1000
      AND extract(epoch FROM clock_timestamp()) * 1000 + 30000
    OR verifier_key IS NULL OR p_mac IS NULL OR octet_length(p_mac) <> 32 THEN
    RAISE EXCEPTION 'Financial writer evidence is required' USING ERRCODE = '42501';
  END IF;

  operation_key := split_part(p_operation_ref, ':', 2)::uuid;
  IF (p_operation_ref LIKE 'transactions.create:%'
      AND (p_row->>'mvp_write_key' IS NOT NULL OR p_row->>'mvp_revision' IS NOT NULL
        OR p_row->>'mvp_recovery_id' IS NOT NULL))
    OR (p_operation_ref LIKE 'mvp.transactions.register:%'
      AND ((p_row->>'mvp_write_key')::uuid IS DISTINCT FROM operation_key
        OR p_row->>'mvp_revision' IS NULL OR p_row->>'mvp_recovery_id' IS NOT NULL))
    OR (p_operation_ref LIKE 'mvp.recovery.confirm:%'
      AND ((p_row->>'mvp_write_key')::uuid IS DISTINCT FROM operation_key
        OR p_row->>'mvp_revision' IS NULL
        OR (p_row->>'mvp_recovery_id')::uuid IS DISTINCT FROM (p_row->>'id')::uuid
        OR p_row->>'type' IS DISTINCT FROM 'expense'
        OR p_row->>'currency' IS DISTINCT FROM 'BRL'
        OR NOT (p_row ?& ARRAY['occurrence_day','occurrence_zone','latest_occurrence_at'])
        OR (p_row->>'occurrence_day' IS NOT NULL AND
          (p_row->>'occurrence_zone' IS NULL OR p_row->>'latest_occurrence_at' IS NOT NULL))
        OR (p_row->>'occurrence_day' IS NULL AND
          (p_row->>'occurrence_zone' IS NOT NULL OR p_row->>'latest_occurrence_at' IS NOT NULL)))) THEN
    RAISE EXCEPTION 'Financial writer scope does not match' USING ERRCODE = '42501';
  END IF;

  IF p_family IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public.lenver_session_authority(p_holder, p_family, p_method) a
    WHERE a.financial_access
  ) THEN
    RAISE EXCEPTION 'Current financial authorization required' USING ERRCODE = '42501';
  END IF;

  expected_digest := encode(public.digest(convert_to(jsonb_build_array(
    p_operation_ref, p_holder, p_request_hash, p_row, p_family, p_method
  )::text, 'UTF8'), 'sha256'), 'hex');
  signed_message := concat_ws('|', 'lenver-financial-writer-v1', current_database(),
    extract(epoch FROM pg_postmaster_start_time())::text, pg_backend_pid(), pg_current_xact_id(),
    p_operation_ref, p_holder, p_request_hash, COALESCE(p_family::text, ''),
    COALESCE(p_method, ''), p_terms_digest, p_expires_ms);
  IF p_terms_digest IS DISTINCT FROM expected_digest
    OR public.hmac(p_mac, verifier_key, 'sha256') IS DISTINCT FROM
      public.hmac(public.hmac(convert_to(signed_message, 'UTF8'), verifier_key, 'sha256'),
        verifier_key, 'sha256') THEN
    RAISE EXCEPTION 'Financial writer evidence is invalid' USING ERRCODE = '42501';
  END IF;

  INSERT INTO public.transactions (
    id, user_id, account_id, category_id, type, amount_minor, currency, description,
    occurred_at, occurrence_day, occurrence_zone, latest_occurrence_at,
    mvp_write_key, mvp_revision, mvp_recovery_id
  )
  SELECT x.id, x.user_id, x.account_id, x.category_id, x.type, x.amount_minor, x.currency,
    x.description, x.occurred_at, x.occurrence_day, x.occurrence_zone,
    CASE WHEN p_operation_ref LIKE 'mvp.recovery.confirm:%' AND x.occurrence_day IS NOT NULL
      THEN LEAST(statement_timestamp(),
        public.mvp_civil_day_start(x.occurrence_day + 1, x.occurrence_zone) - interval '1 microsecond')
      ELSE x.latest_occurrence_at END,
    x.mvp_write_key, x.mvp_revision, x.mvp_recovery_id
  FROM jsonb_to_record(p_row) AS x(
    id uuid, user_id uuid, account_id uuid, category_id uuid, type public.transaction_type,
    amount_minor integer, currency character(3), description text, occurred_at timestamptz,
    occurrence_day date, occurrence_zone text, latest_occurrence_at timestamptz,
    mvp_write_key uuid, mvp_revision bigint, mvp_recovery_id uuid
  )
  RETURNING * INTO inserted;
  RETURN inserted;
END
$$;
ALTER FUNCTION public.insert_authorized_transaction(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.insert_authorized_transaction(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.insert_authorized_transaction(text,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  TO lenver_finance;
GRANT EXECUTE ON FUNCTION public.require_lenver_read_committed() TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.mvp_civil_day_start(date,text) TO lenver_protected_effect;
GRANT SELECT (singleton, reconciliation_required) ON public.lenver_environment TO lenver_protected_effect;

COMMIT;
