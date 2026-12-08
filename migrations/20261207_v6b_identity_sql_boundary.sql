BEGIN;

CREATE FUNCTION public.apply_attested_identity_command(
  operation_ref text, holder_id uuid, request_ref text, terms jsonb,
  terms_digest text, expires_ms bigint, mac bytea
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  operation_name text := split_part(operation_ref, ':', 1);
  command jsonb := terms->0;
  action_name text := command->>0;
  family_id_arg uuid := (terms->>1)::uuid;
  method_arg text := terms->>2;
  identity_id uuid;
  verified boolean;
BEGIN
  IF operation_ref IS NULL OR operation_ref !~ '^auth\.[a-z_]+:[0-9a-f]{64}$'
    OR jsonb_typeof(terms) IS DISTINCT FROM 'array' OR jsonb_array_length(terms) <> 3
    OR jsonb_typeof(command) IS DISTINCT FROM 'array'
    OR action_name IS NULL OR request_ref IS NULL
  THEN
    RAISE EXCEPTION 'Invalid identity writer scope' USING ERRCODE = '42501';
  END IF;

  PERFORM public.require_identity_writer_attestation(
    operation_ref, holder_id, request_ref, terms, terms_digest, expires_ms, mac);
  PERFORM public.lenver_lock_holder(holder_id);

  IF NOT COALESCE(CASE action_name
    WHEN 'create_password_user' THEN operation_name = 'auth.register'
    WHEN 'create_apple_user' THEN operation_name = 'auth.apple'
    WHEN 'create_apple_identity' THEN operation_name IN ('auth.apple','auth.apple_link')
    WHEN 'renew_apple_identity' THEN operation_name = 'auth.apple'
    WHEN 'relink_apple_identity' THEN operation_name = 'auth.apple_link'
    WHEN 'revoke_apple_identity' THEN operation_name = 'auth.refresh_revoke'
    WHEN 'confirm_apple_validation' THEN operation_name = 'auth.refresh_rotate'
    WHEN 'unlink_apple_identity' THEN operation_name = 'auth.apple_unlink'
    WHEN 'issue_session' THEN operation_name IN ('auth.register','auth.login','auth.apple','auth.refresh_rotate')
      AND CASE WHEN operation_name IN ('auth.register','auth.login') THEN command->>4 IS NULL
        WHEN operation_name = 'auth.apple' THEN command->>4 IS NOT NULL ELSE true END
    WHEN 'revoke_session' THEN operation_name = 'auth.refresh_rotate'
    WHEN 'revoke_family' THEN operation_name IN ('auth.refresh_revoke','auth.logout_family')
    WHEN 'verify_email' THEN operation_name = 'auth.email_verify'
    WHEN 'invalidate_verification' THEN operation_name = 'auth.pending_email_change'
    WHEN 'issue_email_proof' THEN operation_name = 'auth.email_issue'
      AND CASE command->>1
        WHEN 'verify' THEN method_arg = 'password'
        WHEN 'recover' THEN family_id_arg IS NULL
        WHEN 'add_password' THEN method_arg = 'apple' AND (command->>4)::uuid = family_id_arg
        ELSE false END
    WHEN 'consume_email_proof' THEN CASE command->>1
      WHEN 'verify' THEN operation_name = 'auth.email_verify' AND command->>4 IS NULL
      WHEN 'recover' THEN operation_name = 'auth.recovery_confirm' AND command->>4 IS NULL
      WHEN 'add_password' THEN operation_name IN ('auth.password_link_attempt','auth.password_link')
        AND (command->>4)::uuid = family_id_arg
      ELSE false END
    WHEN 'invalidate_email_proof' THEN operation_name = 'auth.email_delivery_revoke'
    WHEN 'set_email_credential' THEN CASE (command->>3)::boolean
      WHEN true THEN operation_name = 'auth.password_link'
      WHEN false THEN operation_name = 'auth.pending_email_change'
      ELSE false END
    WHEN 'unlink_password' THEN operation_name = 'auth.password_unlink'
    WHEN 'issue_password_change' THEN operation_name = 'auth.password_change_proof'
      AND (command->>1)::uuid = family_id_arg
    WHEN 'commit_password_change' THEN operation_name = 'auth.password_change'
      AND (command->>1)::uuid = family_id_arg
    WHEN 'replace_password' THEN
      (operation_name = 'auth.recovery_confirm' AND command->>2 IS NULL)
      OR (operation_name = 'auth.password_change' AND (command->>2)::uuid = family_id_arg)
    WHEN 'record_method' THEN operation_name IN ('auth.apple_link','auth.apple_unlink','auth.password_link','auth.password_unlink')
      AND operation_name = 'auth.' || (command->>3) AND (command->>1)::uuid = family_id_arg
    WHEN 'record_witness' THEN operation_name IN ('auth.register','auth.login','auth.apple','auth.refresh_rotate',
      'auth.refresh_revoke','auth.logout_family','auth.email_verify','auth.pending_email_change',
      'auth.email_issue','auth.email_delivery_revoke','auth.recovery_confirm','auth.password_link_attempt',
      'auth.password_change_proof')
    ELSE false END, false) THEN
    RAISE EXCEPTION 'Identity command is outside the attested operation' USING ERRCODE = '42501';
  END IF;

  IF ((family_id_arg IS NOT NULL OR method_arg IS NOT NULL) AND NOT EXISTS (
        SELECT 1 FROM public.lenver_session_authority(holder_id, family_id_arg, method_arg)
      ))
    OR (operation_name IN ('auth.apple_link','auth.apple_unlink','auth.email_verify',
          'auth.pending_email_change')
        AND method_arg IS DISTINCT FROM 'password')
    OR (operation_name IN ('auth.password_change_proof','auth.password_change')
        AND (family_id_arg IS NULL OR NOT EXISTS (
          SELECT 1 FROM public.lenver_session_authority(holder_id, family_id_arg, method_arg)
          WHERE financial_access
        )))
    OR (operation_name IN ('auth.password_link','auth.password_unlink','auth.password_link_attempt')
        AND method_arg IS DISTINCT FROM 'apple')
  THEN
    RAISE EXCEPTION 'Current identity authority required' USING ERRCODE = '42501';
  END IF;

  CASE action_name
    WHEN 'create_password_user', 'create_apple_user' THEN
      INSERT INTO public.users (id, email, password_hash)
      VALUES (holder_id, command->>1, command->>2);
    WHEN 'create_apple_identity' THEN
      INSERT INTO public.auth_identities (id, user_id, provider, provider_subject, provider_email,
        is_private_email, provider_refresh_token_ciphertext, last_provider_validation_at)
      VALUES ((command->>1)::uuid, holder_id, 'apple', command->>2, command->>3,
        (command->>4)::boolean, command->>5, now());
    WHEN 'renew_apple_identity', 'relink_apple_identity' THEN
      UPDATE public.auth_identities a
      SET provider_email = COALESCE(command->>2, a.provider_email),
          is_private_email = CASE WHEN command->>2 IS NULL THEN a.is_private_email ELSE (command->>3)::boolean END,
          provider_refresh_token_ciphertext = command->>4,
          last_provider_validation_at = now(), revoked_at = NULL, unlinked_at = NULL
      WHERE a.user_id = holder_id AND a.id = (command->>1)::uuid AND a.provider = 'apple'
        AND (action_name = 'relink_apple_identity' OR a.unlinked_at IS NULL);
    WHEN 'revoke_apple_identity' THEN
      UPDATE public.auth_identities a SET revoked_at = clock_timestamp()
      WHERE a.user_id = holder_id AND a.id = (command->>1)::uuid AND a.provider = 'apple';
      UPDATE public.refresh_sessions s SET revoked_at = COALESCE(s.revoked_at, now())
      WHERE s.user_id = holder_id AND s.auth_identity_id = (command->>1)::uuid;
    WHEN 'confirm_apple_validation' THEN
      UPDATE public.auth_identities a SET last_provider_validation_at = clock_timestamp()
      WHERE a.user_id = holder_id AND a.id = (command->>1)::uuid AND a.provider = 'apple';
    WHEN 'unlink_apple_identity' THEN
      UPDATE public.auth_identities a SET unlinked_at = clock_timestamp(),
        revoked_at = COALESCE(a.revoked_at, clock_timestamp()), provider_refresh_token_ciphertext = NULL
      WHERE a.user_id = holder_id AND a.provider = 'apple' AND a.unlinked_at IS NULL
      RETURNING a.id INTO identity_id;
      UPDATE public.refresh_sessions s SET revoked_at = COALESCE(s.revoked_at, now())
      WHERE s.user_id = holder_id AND s.auth_identity_id = identity_id;
    WHEN 'issue_session' THEN
      INSERT INTO public.refresh_sessions (id, user_id, family_id, token_hash, auth_identity_id, expires_at, family_expires_at)
      VALUES ((command->>1)::uuid, holder_id, (command->>2)::uuid, command->>3, (command->>4)::uuid,
        clock_timestamp() + interval '720 hours',
        COALESCE((command->>5)::timestamptz, clock_timestamp() + interval '2160 hours'));
    WHEN 'revoke_session' THEN
      UPDATE public.refresh_sessions s SET revoked_at = clock_timestamp()
      WHERE s.user_id = holder_id AND s.token_hash = (command->>1)::char(64);
    WHEN 'revoke_family' THEN
      UPDATE public.refresh_sessions s SET revoked_at = clock_timestamp()
      WHERE s.user_id = holder_id AND s.family_id = (command->>1)::uuid AND s.revoked_at IS NULL;
    WHEN 'verify_email' THEN
      UPDATE public.users u SET email_verified_at = clock_timestamp() WHERE u.id = holder_id;
    WHEN 'invalidate_verification' THEN
      UPDATE public.identity_email_proofs p SET consumed_at = clock_timestamp()
      WHERE p.user_id = holder_id AND p.purpose = 'verify' AND p.consumed_at IS NULL;
    WHEN 'issue_email_proof' THEN
      INSERT INTO public.identity_email_proofs AS p (user_id, purpose, email, proof_hash, family_id, expires_at, recovery_epoch)
      VALUES (holder_id, command->>1, command->>2, command->>3, (command->>4)::uuid,
        clock_timestamp() + interval '15 minutes', (command->>5)::uuid)
      ON CONFLICT (user_id, purpose) DO UPDATE SET
        email = EXCLUDED.email, proof_hash = EXCLUDED.proof_hash, family_id = EXCLUDED.family_id,
        expires_at = EXCLUDED.expires_at, consumed_at = NULL, recovery_epoch = EXCLUDED.recovery_epoch,
        attempts = CASE WHEN p.expires_at <= clock_timestamp() THEN 0 ELSE p.attempts END
      WHERE p.expires_at <= clock_timestamp()
        OR (p.attempts < 5 AND p.expires_at <= clock_timestamp() + interval '14 minutes');
    WHEN 'consume_email_proof' THEN
      UPDATE public.identity_email_proofs p SET attempts = p.attempts + 1,
        consumed_at = CASE WHEN p.proof_hash = (command->>3)::char(64) THEN clock_timestamp() ELSE NULL END
      WHERE p.user_id = holder_id AND p.purpose = command->>1 AND p.email = command->>2
        AND p.attempts < 5 AND p.consumed_at IS NULL AND clock_timestamp() < p.expires_at
        AND p.family_id IS NOT DISTINCT FROM (command->>4)::uuid
        AND (operation_name <> 'auth.password_link_attempt' OR p.proof_hash <> (command->>3)::char(64))
      RETURNING p.consumed_at IS NOT NULL INTO verified;
      RETURN COALESCE(verified, false);
    WHEN 'invalidate_email_proof' THEN
      UPDATE public.identity_email_proofs p SET consumed_at = clock_timestamp(),
        expires_at = LEAST(p.expires_at, clock_timestamp() + interval '14 minutes')
      WHERE p.user_id = holder_id AND p.purpose = command->>1
        AND p.recovery_epoch = (command->>2)::uuid AND p.consumed_at IS NULL;
    WHEN 'set_email_credential' THEN
      verified := (command->>3)::boolean;
      UPDATE public.users u SET email = command->>1, password_hash = command->>2,
        email_verified_at = CASE WHEN verified THEN clock_timestamp() ELSE NULL END
      WHERE u.id = holder_id AND CASE WHEN verified THEN u.password_hash IS NULL ELSE u.password_hash = command->>2 END;
    WHEN 'unlink_password' THEN
      UPDATE public.users u SET password_hash = NULL, email_verified_at = NULL WHERE u.id = holder_id;
      UPDATE public.refresh_sessions s SET revoked_at = clock_timestamp()
      WHERE s.user_id = holder_id AND s.auth_identity_id IS NULL AND s.revoked_at IS NULL;
      DELETE FROM public.identity_email_proofs p WHERE p.user_id = holder_id;
      DELETE FROM public.identity_password_changes p WHERE p.user_id = holder_id AND p.committed_at IS NULL;
    WHEN 'issue_password_change' THEN
      DELETE FROM public.identity_password_changes p WHERE p.user_id = holder_id
        AND p.committed_at IS NULL AND p.expires_at <= clock_timestamp();
      INSERT INTO public.identity_password_changes (user_id, family_id, operation_id, proof_hash, expires_at)
      VALUES (holder_id, family_id_arg, (command->>2)::uuid, command->>3,
        LEAST(clock_timestamp() + interval '5 minutes', (command->>4)::timestamptz))
      ON CONFLICT DO NOTHING;
    WHEN 'commit_password_change' THEN
      UPDATE public.identity_password_changes p SET committed_at = clock_timestamp()
      WHERE p.user_id = holder_id AND p.family_id = family_id_arg AND p.operation_id = (command->>2)::uuid
        AND p.committed_at IS NULL AND p.proof_hash = (command->>3)::char(64)
        AND p.expires_at > clock_timestamp();
    WHEN 'replace_password' THEN
      UPDATE public.users u SET password_hash = command->>1 WHERE u.id = holder_id;
      UPDATE public.refresh_sessions s SET revoked_at = clock_timestamp()
      WHERE s.user_id = holder_id AND s.auth_identity_id IS NULL AND s.revoked_at IS NULL
        AND s.family_id IS DISTINCT FROM (command->>2)::uuid;
      DELETE FROM public.identity_password_changes p WHERE p.user_id = holder_id AND p.committed_at IS NULL;
      UPDATE public.identity_email_proofs p SET consumed_at = clock_timestamp()
      WHERE p.user_id = holder_id AND p.purpose = 'recover' AND p.consumed_at IS NULL;
    WHEN 'record_method' THEN
      INSERT INTO public.identity_method_receipts (user_id,family_id,operation_id,action,recovery_request_ref)
      VALUES (holder_id, family_id_arg, (command->>2)::uuid, command->>3, request_ref);
    WHEN 'record_witness' THEN
      INSERT INTO public.identity_recovery_receipts (user_id, operation_ref, request_ref, effect_ref)
      VALUES (holder_id, operation_ref, request_ref, command->>1);
  END CASE;
  RETURN FOUND;
END
$$;
ALTER FUNCTION public.apply_attested_identity_command(text,uuid,text,jsonb,text,bigint,bytea)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.apply_attested_identity_command(text,uuid,text,jsonb,text,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.apply_attested_identity_command(text,uuid,text,jsonb,text,bigint,bytea) TO lenver_identity;

-- Deferred triggers execute at COMMIT, after the command's definer scope ends.
ALTER FUNCTION public.enforce_user_auth_method() OWNER TO lenver_protected_effect;
ALTER FUNCTION public.enforce_user_auth_method() SECURITY DEFINER;
ALTER FUNCTION public.enforce_identity_user_auth_method() OWNER TO lenver_protected_effect;
ALTER FUNCTION public.enforce_identity_user_auth_method() SECURITY DEFINER;
REVOKE ALL ON FUNCTION public.enforce_user_auth_method(), public.enforce_identity_user_auth_method() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.assert_user_has_auth_method(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.assert_user_has_auth_method(uuid) TO lenver_protected_effect;

GRANT INSERT (id,email,password_hash), SELECT (password_hash) ON public.users TO lenver_protected_effect;
GRANT INSERT (id,user_id,provider,provider_subject,provider_email,is_private_email,
    provider_refresh_token_ciphertext,last_provider_validation_at),
  SELECT (provider,provider_email,is_private_email) ON public.auth_identities TO lenver_protected_effect;
GRANT INSERT (id,user_id,family_id,token_hash,auth_identity_id,expires_at,family_expires_at),
  SELECT (family_id,token_hash,auth_identity_id) ON public.refresh_sessions TO lenver_protected_effect;
GRANT INSERT (user_id,family_id,operation_id,action,recovery_request_ref)
  ON public.identity_method_receipts TO lenver_protected_effect;
GRANT INSERT (user_id,operation_ref,request_ref,effect_ref)
  ON public.identity_recovery_receipts TO lenver_protected_effect;
GRANT INSERT (user_id,purpose,email,proof_hash,family_id,expires_at,recovery_epoch)
  ON public.identity_email_proofs TO lenver_protected_effect;
GRANT INSERT (user_id,family_id,operation_id,proof_hash,expires_at)
  ON public.identity_password_changes TO lenver_protected_effect;
GRANT UPDATE (email,proof_hash,family_id,expires_at,consumed_at,attempts,recovery_epoch)
  ON public.identity_email_proofs TO lenver_protected_effect;
GRANT UPDATE (committed_at) ON public.identity_password_changes TO lenver_protected_effect;

REVOKE INSERT ON public.users, public.auth_identities, public.refresh_sessions,
  public.identity_method_receipts, public.identity_recovery_receipts,
  public.identity_email_proofs, public.identity_password_changes FROM lenver_identity;
REVOKE DELETE ON public.identity_email_proofs, public.identity_password_changes FROM lenver_identity;
REVOKE UPDATE (email,password_hash,email_verified_at) ON public.users FROM lenver_identity;
REVOKE UPDATE (provider_email,is_private_email,provider_refresh_token_ciphertext,
  last_provider_validation_at,revoked_at,unlinked_at) ON public.auth_identities FROM lenver_identity;
REVOKE UPDATE (revoked_at) ON public.refresh_sessions FROM lenver_identity;
REVOKE UPDATE (email,proof_hash,family_id,expires_at,consumed_at,attempts,recovery_epoch)
  ON public.identity_email_proofs FROM lenver_identity;
REVOKE UPDATE (committed_at) ON public.identity_password_changes FROM lenver_identity;

COMMIT;
