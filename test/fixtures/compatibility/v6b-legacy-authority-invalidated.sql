DO $$
BEGIN
  IF NOT EXISTS (
    SELECT FROM public.refresh_sessions s
    WHERE s.id = '50000000-0000-4000-8000-000000000001'
      AND s.authority_epoch IS NULL
      AND NOT EXISTS (
        SELECT FROM public.lenver_session_authority(
          s.user_id, s.family_id, 'password'
        )
      )
  ) THEN
    RAISE EXCEPTION 'V6B migration left a pre-epoch session authoritative';
  END IF;
END
$$;
