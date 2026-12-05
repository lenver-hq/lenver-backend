BEGIN;

GRANT EXECUTE ON FUNCTION public.require_lenver_read_committed() TO lenver_finance;

CREATE OR REPLACE FUNCTION public.lock_mvp_transaction_holder() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM public.require_lenver_read_committed();
  PERFORM public.lenver_lock_holder(NEW.user_id);
  RETURN NEW;
END;
$$;

-- PostgreSQL fires same-kind triggers in name order. Lock the holder before checking promotion.
DROP TRIGGER IF EXISTS a_mvp_acquire_transaction_holder ON public.transactions;
CREATE TRIGGER a_mvp_acquire_transaction_holder
BEFORE INSERT ON public.transactions
FOR EACH ROW EXECUTE FUNCTION public.lock_mvp_transaction_holder();

COMMIT;
