BEGIN;

GRANT EXECUTE ON FUNCTION public.lenver_recovery_provenance() TO lenver_proof_issuer;

CREATE FUNCTION public.latest_account_deletion_proof(
  p_holder uuid, p_family uuid, p_method text, p_request uuid, p_terms_hash text
) RETURNS TABLE (
  id uuid,
  issued_at timestamptz,
  session_expires_at timestamptz,
  expires_at timestamptz
)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT p.id, p.issued_at, p.session_expires_at,
         LEAST(p.issued_at + interval '5 minutes', p.session_expires_at)
  FROM public.mvp_contextual_authorizations p
  WHERE p.holder = p_holder AND p.family = p_family AND p.method = p_method
    AND p.environment = public.lenver_contextual_environment() AND p.intent = p_request
    AND p.revision = 1 AND p.request_hash = p_terms_hash
    AND p.terms = jsonb_build_object('action', 'delete_account', 'requestId', p_request::text)
    AND EXISTS (SELECT 1 FROM public.lenver_session_authority(p_holder, p_family, p_method))
  ORDER BY p.issued_at DESC, p.id DESC
  LIMIT 1
$$;
ALTER FUNCTION public.latest_account_deletion_proof(uuid,uuid,text,uuid,text) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.latest_account_deletion_proof(uuid,uuid,text,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.latest_account_deletion_proof(uuid,uuid,text,uuid,text) TO lenver_proof_issuer;

COMMIT;
