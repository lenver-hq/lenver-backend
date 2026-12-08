BEGIN;

ALTER TABLE public.identity_method_receipts ADD COLUMN recovery_request_ref text
  CHECK (recovery_request_ref ~ '^auth[.]method_request:[0-9a-f]{64}$');

ALTER TABLE public.identity_email_proofs ADD COLUMN recovery_epoch uuid;
GRANT UPDATE (recovery_epoch) ON public.identity_email_proofs TO lenver_identity;

CREATE TABLE public.identity_recovery_receipts (
  operation_ref text PRIMARY KEY CHECK (operation_ref ~ '^auth[.][a-z_]+:[0-9a-f]{64}$'),
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  request_ref text NOT NULL CHECK (request_ref ~ '^auth[.]authority_request:[0-9a-f]{64}$'),
  effect_ref text NOT NULL CHECK (effect_ref ~ '^auth[.]authority_effect:[0-9a-f]{64}$')
);

CREATE TRIGGER a_lenver_acquire_holder BEFORE INSERT ON public.identity_recovery_receipts
FOR EACH ROW EXECUTE FUNCTION public.lock_lenver_writer_holder('user_id');

GRANT SELECT, INSERT ON public.identity_recovery_receipts TO lenver_identity;

COMMIT;
