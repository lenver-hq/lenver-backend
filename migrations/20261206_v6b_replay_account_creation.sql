BEGIN;

CREATE TABLE public.account_creation_receipts (
  user_id uuid NOT NULL,
  idempotency_key uuid NOT NULL,
  account_id uuid NOT NULL UNIQUE,
  request_hash text NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
  response jsonb NOT NULL,
  PRIMARY KEY (user_id, idempotency_key),
  FOREIGN KEY (user_id, account_id) REFERENCES public.accounts (user_id, id) ON DELETE CASCADE,
  CHECK (response->>'id' IS NOT DISTINCT FROM account_id::text)
);

-- The parent account's DELETE is already fenced. Its cascade removes the immutable receipt.
CREATE TRIGGER a_lenver_acquire_holder BEFORE INSERT
ON public.account_creation_receipts
FOR EACH ROW EXECUTE FUNCTION public.lock_lenver_writer_holder('user_id');

GRANT SELECT, INSERT ON public.account_creation_receipts TO lenver_finance;

COMMIT;
