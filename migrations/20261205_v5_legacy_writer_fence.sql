BEGIN;

GRANT EXECUTE ON FUNCTION public.require_lenver_read_committed()
  TO lenver_finance, lenver_identity, lenver_proof_issuer;

CREATE OR REPLACE FUNCTION public.lock_lenver_writer_holder() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  holder_id uuid;
BEGIN
  PERFORM public.require_lenver_read_committed();
  IF TG_OP = 'UPDATE'
     AND (to_jsonb(OLD)->>TG_ARGV[0]) IS DISTINCT FROM (to_jsonb(NEW)->>TG_ARGV[0]) THEN
    RAISE EXCEPTION 'Holder cannot change through a restricted writer'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    holder_id := (to_jsonb(OLD)->>TG_ARGV[0])::pg_catalog.uuid;
  ELSE
    holder_id := (to_jsonb(NEW)->>TG_ARGV[0])::pg_catalog.uuid;
  END IF;
  PERFORM public.lenver_lock_holder(holder_id);
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.lock_lenver_writer_holder() FROM PUBLIC;

-- PostgreSQL fires same-kind triggers in name order. Lock the holder before checking promotion.
DROP TRIGGER IF EXISTS a_mvp_acquire_transaction_holder ON public.transactions;
CREATE TRIGGER a_mvp_acquire_transaction_holder
BEFORE INSERT ON public.transactions
FOR EACH ROW EXECUTE FUNCTION public.lock_lenver_writer_holder('user_id');

DO $$
DECLARE
  writer record;
BEGIN
  FOR writer IN
    SELECT * FROM (VALUES
      ('accounts', 'user_id'),
      ('idempotency_keys', 'user_id'),
      ('mvp_accounts', 'user_id'),
      ('mvp_balance_checks', 'user_id'),
      ('mvp_expense_recoveries', 'user_id'),
      ('mvp_movement_versions', 'user_id'),
      ('mvp_base_versions', 'user_id'),
      ('mvp_attribution_versions', 'user_id'),
      ('auth_identities', 'user_id'),
      ('refresh_sessions', 'user_id'),
      ('identity_method_receipts', 'user_id'),
      ('identity_email_proofs', 'user_id'),
      ('identity_password_changes', 'user_id'),
      ('mvp_contextual_authorizations', 'holder')
    ) AS writable(table_name, holder_column)
  LOOP
    EXECUTE format(
      'CREATE TRIGGER a_lenver_acquire_holder BEFORE INSERT OR UPDATE OR DELETE ON public.%I FOR EACH ROW EXECUTE FUNCTION public.lock_lenver_writer_holder(%L)',
      writer.table_name, writer.holder_column
    );
  END LOOP;
END
$$;

COMMIT;
