DO $$
BEGIN
  IF NOT EXISTS (
    SELECT FROM public.transactions
    WHERE id = '30000000-0000-4000-8000-000000000001'
      AND account_id = '20000000-0000-4000-8000-000000000001'
      AND type = 'expense' AND amount_minor = 1250
  ) THEN
    RAISE EXCEPTION 'V6B migrations changed or lost the historical movement';
  END IF;

  IF NOT EXISTS (
    SELECT FROM public.idempotency_keys
    WHERE id = '40000000-0000-4000-8000-000000000001'
      AND response->>'type' = 'expense'
      AND response->>'amountMinor' = '1250'
  ) THEN
    RAISE EXCEPTION 'V6B migrations changed or lost the canonical historical receipt';
  END IF;
END
$$;
