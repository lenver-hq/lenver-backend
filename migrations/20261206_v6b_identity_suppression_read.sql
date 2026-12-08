BEGIN;

GRANT SELECT (provider, provider_subject)
  ON public.auth_identities TO lenver_protected_effect;

CREATE FUNCTION public.lenver_identity_suppression_refs(
  p_holder uuid, p_family uuid, p_method text
)
RETURNS TABLE (method text, value text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM public.lenver_session_authority(p_holder, p_family, p_method)
  ) THEN
    RAISE EXCEPTION 'Active holder session required'
      USING ERRCODE = '42501', CONSTRAINT = 'lenver_identity_session_required';
  END IF;

  RETURN QUERY
    SELECT 'password'::text, u.email::text
    FROM public.users u WHERE u.id = p_holder AND u.email IS NOT NULL
    UNION ALL
    SELECT 'apple'::text, i.provider_subject
    FROM public.auth_identities i WHERE i.user_id = p_holder AND i.provider = 'apple';
END
$$;
ALTER FUNCTION public.lenver_identity_suppression_refs(uuid,uuid,text)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.lenver_identity_suppression_refs(uuid,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.lenver_identity_suppression_refs(uuid,uuid,text)
  TO lenver_identity, lenver_proof_issuer;

COMMIT;
