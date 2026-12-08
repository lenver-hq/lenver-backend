BEGIN;

GRANT SELECT (email_verified_at) ON public.users TO lenver_protected_effect;
GRANT SELECT (provider, provider_subject) ON public.auth_identities TO lenver_protected_effect;

CREATE FUNCTION public.prepare_account_deletion_evidence(
  p_holder uuid, p_family uuid, p_method text, p_request uuid, p_proof uuid, p_terms_hash text
) RETURNS TABLE (method text, value text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM public.lenver_lock_holder(p_holder);
  IF NOT EXISTS (SELECT 1 FROM public.lenver_session_authority(p_holder, p_family, p_method))
    OR NOT EXISTS (
      SELECT 1 FROM public.mvp_contextual_authorizations p
      WHERE p.id = p_proof AND p.holder = p_holder AND p.family = p_family
        AND p.method = p_method AND p.environment = public.lenver_contextual_environment()
        AND p.intent = p_request AND p.revision = 1 AND p.request_hash = p_terms_hash
        AND p.terms = jsonb_build_object('action', 'delete_account', 'requestId', p_request::text)
        AND clock_timestamp() < LEAST(p.issued_at + interval '5 minutes', p.session_expires_at)
    ) THEN
    RAISE EXCEPTION 'Valid deletion authorization required'
      USING ERRCODE = '42501', CONSTRAINT = 'account_deletion_proof_required';
  END IF;

  RETURN QUERY
    SELECT 'password'::text, u.email::text FROM public.users u
    WHERE u.id = p_holder AND u.email_verified_at IS NOT NULL AND u.email IS NOT NULL
    UNION ALL
    SELECT 'apple'::text, i.provider_subject FROM public.auth_identities i
    WHERE i.user_id = p_holder AND i.provider = 'apple';
END
$$;
ALTER FUNCTION public.prepare_account_deletion_evidence(uuid,uuid,text,uuid,uuid,text) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.prepare_account_deletion_evidence(uuid,uuid,text,uuid,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.prepare_account_deletion_evidence(uuid,uuid,text,uuid,uuid,text) TO lenver_identity;

CREATE FUNCTION public.account_deletion_acceptance_witness(p_request uuid, p_lookup_hash text)
RETURNS TABLE (holder_id uuid, provider_required boolean, result jsonb)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT t.holder_id, r.provider_required, public.account_deletion_status(p_request, p_lookup_hash)
  FROM public.account_deletion_requests r
  JOIN public.account_deletion_tombstones t
    ON t.request_id = r.request_id AND t.accepted_at = r.accepted_at
  LEFT JOIN public.users u ON u.id = t.holder_id
  WHERE r.request_id = p_request AND r.lookup_proof_hash = p_lookup_hash
    AND (r.terminal_at IS NULL OR r.terminal_at + interval '30 days' > clock_timestamp())
    AND ((r.holder_id = t.holder_id AND u.deletion_requested_at = r.accepted_at)
      OR (r.holder_id IS NULL AND u.id IS NULL AND t.completed_at IS NOT NULL))
    AND NOT EXISTS (
      SELECT 1 FROM public.refresh_sessions s WHERE s.user_id = t.holder_id AND s.revoked_at IS NULL
    )
$$;
ALTER FUNCTION public.account_deletion_acceptance_witness(uuid,text) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.account_deletion_acceptance_witness(uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.account_deletion_acceptance_witness(uuid,text) TO lenver_identity;

COMMIT;
