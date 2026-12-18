INSERT INTO public.refresh_sessions (
  id, user_id, family_id, token_hash, expires_at, family_expires_at
)
VALUES (
  '50000000-0000-4000-8000-000000000001',
  '10000000-0000-4000-8000-000000000001',
  '50000000-0000-4000-8000-000000000002',
  repeat('f', 64),
  clock_timestamp() + interval '1 day',
  clock_timestamp() + interval '30 days'
);
