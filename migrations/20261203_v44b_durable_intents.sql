BEGIN;

DO $$
DECLARE current_version text;
BEGIN
  SELECT version INTO STRICT current_version
  FROM public.lenver_schema_version
  WHERE singleton
  FOR UPDATE;

  IF current_version <> '20261202_er03_p05' THEN
    RAISE EXCEPTION 'V4.4B requires schema 20261202_er03_p05'
      USING ERRCODE = '55000';
  END IF;
END
$$;

ALTER TABLE public.lenver_environment
  ADD COLUMN IF NOT EXISTS reconciliation_required boolean NOT NULL DEFAULT false;
GRANT SELECT (singleton, reconciliation_required)
  ON public.lenver_environment TO lenver_protected_effect;

CREATE TABLE public.mvp_write_intents (
  holder uuid NOT NULL REFERENCES public.users(id),
  environment uuid NOT NULL DEFAULT public.lenver_contextual_environment(),
  intent_key uuid NOT NULL,
  operation text NOT NULL CHECK (operation IN (
    'mvp.account.open', 'mvp.transactions.register', 'mvp.check.confirm',
    'mvp.recovery.confirm', 'mvp.audit.confirm', 'transactions.create'
  )),
  target_id uuid,
  request_hash text NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
  terms jsonb NOT NULL CHECK (jsonb_typeof(terms) = 'object'),
  status text NOT NULL DEFAULT 'reserved'
    CHECK (status IN ('reserved', 'committed', 'closed_no_effect')),
  reserved_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  terminal_at timestamptz,
  acknowledged_at timestamptz,
  PRIMARY KEY (holder, intent_key),
  CHECK (expires_at - reserved_at = interval '720 hours'),
  CHECK ((operation = 'mvp.account.open') = (target_id IS NULL)),
  CHECK ((status = 'reserved') = (terminal_at IS NULL)),
  CHECK (acknowledged_at IS NULL OR status <> 'reserved')
);
ALTER TABLE public.mvp_write_intents OWNER TO lenver_protected_effect;
GRANT SELECT, INSERT, UPDATE ON public.mvp_write_intents TO lenver_protected_effect;

CREATE UNIQUE INDEX mvp_write_intents_pending_equivalent
  ON public.mvp_write_intents (
    holder, environment, operation,
    COALESCE(target_id, '00000000-0000-0000-0000-000000000000'::uuid), request_hash
  ) WHERE status = 'reserved';
CREATE INDEX mvp_write_intents_unacknowledged
  ON public.mvp_write_intents (holder, environment, reserved_at, intent_key)
  WHERE acknowledged_at IS NULL;

CREATE FUNCTION public.guard_mvp_write_intent_update() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF (NEW.holder, NEW.environment, NEW.intent_key, NEW.operation, NEW.target_id,
      NEW.request_hash, NEW.terms, NEW.reserved_at, NEW.expires_at)
     IS DISTINCT FROM
     (OLD.holder, OLD.environment, OLD.intent_key, OLD.operation, OLD.target_id,
      OLD.request_hash, OLD.terms, OLD.reserved_at, OLD.expires_at) THEN
    RAISE EXCEPTION 'Reserved intent terms are immutable'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_immutable';
  END IF;
  IF NEW.status IS DISTINCT FROM OLD.status
     AND NOT (OLD.status = 'reserved' AND NEW.status IN ('committed', 'closed_no_effect')) THEN
    RAISE EXCEPTION 'Invalid intent state transition'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_transition';
  END IF;
  IF NEW.acknowledged_at IS DISTINCT FROM OLD.acknowledged_at
     AND (OLD.acknowledged_at IS NOT NULL OR NEW.acknowledged_at IS NULL OR NEW.status = 'reserved') THEN
    RAISE EXCEPTION 'Intent acknowledgement is immutable'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_acknowledgement';
  END IF;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION public.guard_mvp_write_intent_update() FROM PUBLIC;
ALTER FUNCTION public.guard_mvp_write_intent_update() OWNER TO lenver_protected_effect;
CREATE TRIGGER mvp_write_intent_immutable
BEFORE UPDATE ON public.mvp_write_intents
FOR EACH ROW EXECUTE FUNCTION public.guard_mvp_write_intent_update();

CREATE FUNCTION public.reserve_mvp_write_intent(
  holder_id uuid, family_id uuid, session_method text, key_id uuid,
  operation_name text, target uuid, terms_hash text, compatible_hashes text[], original_terms jsonb
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  environment_id uuid := public.lenver_contextual_environment();
  intent public.mvp_write_intents%ROWTYPE;
  receipt public.idempotency_keys%ROWTYPE;
  reserved_time timestamptz;
BEGIN
  PERFORM public.require_lenver_read_committed();
  IF NOT COALESCE(terms_hash = ANY(compatible_hashes), false) THEN
    RAISE EXCEPTION 'The current request hash must be accepted'
      USING ERRCODE = '22023', CONSTRAINT = 'mvp_intent_hash_set_invalid';
  END IF;
  PERFORM public.lenver_lock_holder(holder_id);
  IF NOT EXISTS (
    SELECT 1 FROM public.lenver_session_authority(holder_id, family_id, session_method) a
    WHERE a.financial_access
  ) THEN
    RAISE EXCEPTION 'Current financial authorization required' USING ERRCODE = '42501';
  END IF;
  IF (SELECT e.reconciliation_required FROM public.lenver_environment e WHERE e.singleton) THEN
    RAISE EXCEPTION 'Restore reconciliation required'
      USING ERRCODE = '55000', CONSTRAINT = 'mvp_intent_reconciliation_required';
  END IF;
  reserved_time := clock_timestamp();

  SELECT * INTO intent FROM public.mvp_write_intents i
  WHERE i.holder = holder_id AND i.intent_key = key_id FOR UPDATE;
  IF FOUND THEN
    IF (intent.environment, intent.operation, intent.target_id, intent.terms)
       IS DISTINCT FROM (environment_id, operation_name, target, original_terms)
       OR NOT (intent.request_hash = terms_hash OR
         (intent.status = 'committed' AND COALESCE(intent.request_hash = ANY(compatible_hashes), false))) THEN
      RAISE EXCEPTION 'Intent key conflicts with its original reservation'
        USING ERRCODE = '23505', CONSTRAINT = 'mvp_intent_key_conflict';
    END IF;
    RETURN to_jsonb(intent);
  END IF;

  SELECT * INTO receipt FROM public.idempotency_keys k
  WHERE k.user_id = holder_id AND k.idempotency_key = key_id;
  IF FOUND THEN
    IF NOT COALESCE(receipt.request_hash = ANY(compatible_hashes), false) THEN
      RAISE EXCEPTION 'Idempotency key already used for another request'
        USING ERRCODE = '23505', CONSTRAINT = 'mvp_intent_key_conflict';
    END IF;
    INSERT INTO public.mvp_write_intents
      (holder, environment, intent_key, operation, target_id, request_hash, terms,
       status, reserved_at, expires_at, terminal_at)
    VALUES (holder_id, environment_id, key_id, operation_name, target, receipt.request_hash,
      original_terms, 'committed', reserved_time, reserved_time + interval '720 hours', reserved_time)
    ON CONFLICT DO NOTHING
    RETURNING * INTO intent;
    IF FOUND THEN RETURN to_jsonb(intent); END IF;
    SELECT * INTO intent FROM public.mvp_write_intents i
    WHERE i.holder = holder_id AND i.intent_key = key_id FOR UPDATE;
    IF FOUND THEN RETURN to_jsonb(intent); END IF;
    RETURN jsonb_build_object('holder', holder_id, 'environment', environment_id,
      'intent_key', key_id, 'operation', operation_name, 'target_id', target,
      'request_hash', receipt.request_hash, 'terms', original_terms, 'status', 'committed',
      'reserved_at', reserved_time, 'expires_at', reserved_time + interval '720 hours',
      'terminal_at', reserved_time, 'acknowledged_at', NULL);
  END IF;

  INSERT INTO public.mvp_write_intents
    (holder, environment, intent_key, operation, target_id, request_hash, terms, reserved_at, expires_at)
  VALUES (holder_id, environment_id, key_id, operation_name, target, terms_hash, original_terms,
    reserved_time, reserved_time + interval '720 hours')
  ON CONFLICT DO NOTHING
  RETURNING * INTO intent;
  IF NOT FOUND THEN
    SELECT * INTO intent FROM public.mvp_write_intents i
    WHERE i.holder = holder_id AND i.intent_key = key_id FOR UPDATE;
    IF FOUND THEN
      IF (intent.environment, intent.operation, intent.target_id, intent.request_hash, intent.terms)
         IS DISTINCT FROM (environment_id, operation_name, target, terms_hash, original_terms) THEN
        RAISE EXCEPTION 'Intent key conflicts with its original reservation'
          USING ERRCODE = '23505', CONSTRAINT = 'mvp_intent_key_conflict';
      END IF;
      RETURN to_jsonb(intent);
    END IF;
    RAISE EXCEPTION 'An equivalent intent is unresolved'
      USING ERRCODE = '23505', CONSTRAINT = 'mvp_intent_equivalent_pending';
  END IF;
  RETURN to_jsonb(intent);
END
$$;
REVOKE ALL ON FUNCTION public.reserve_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb) FROM PUBLIC;
ALTER FUNCTION public.reserve_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb) OWNER TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.reserve_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb) TO lenver_finance;

CREATE FUNCTION public.claim_mvp_write_intent(
  holder_id uuid, family_id uuid, session_method text, key_id uuid,
  operation_name text, target uuid, terms_hash text, compatible_hashes text[], original_terms jsonb
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  intent public.mvp_write_intents%ROWTYPE;
BEGIN
  PERFORM public.require_lenver_read_committed();
  IF (SELECT e.reconciliation_required FROM public.lenver_environment e WHERE e.singleton) THEN
    RAISE EXCEPTION 'Restore reconciliation required'
      USING ERRCODE = '55000', CONSTRAINT = 'mvp_intent_reconciliation_required';
  END IF;
  PERFORM public.lenver_lock_holder(holder_id);
  IF NOT EXISTS (
    SELECT 1 FROM public.lenver_session_authority(holder_id, family_id, session_method) a
    WHERE a.financial_access
  ) THEN
    RAISE EXCEPTION 'Current financial authorization required' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO intent FROM public.mvp_write_intents i
  WHERE i.holder = holder_id AND i.environment = public.lenver_contextual_environment()
    AND i.intent_key = key_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Durable reservation required before a financial write'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_reservation_required';
  END IF;
  IF (intent.operation, intent.target_id, intent.terms)
     IS DISTINCT FROM (operation_name, target, original_terms)
     OR NOT (intent.request_hash = terms_hash OR
       (intent.status = 'committed' AND COALESCE(intent.request_hash = ANY(compatible_hashes), false))) THEN
    RAISE EXCEPTION 'Intent does not match its immutable reservation'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_terms_conflict';
  END IF;
  IF intent.status = 'closed_no_effect' THEN
    RAISE EXCEPTION 'Intent was definitively closed without effect'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_closed_no_effect';
  END IF;
  IF intent.status = 'reserved' AND clock_timestamp() >= intent.expires_at THEN
    RAISE EXCEPTION 'Intent resubmission window expired'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_expired';
  END IF;
  RETURN intent.status;
END
$$;
REVOKE ALL ON FUNCTION public.claim_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb) FROM PUBLIC;
ALTER FUNCTION public.claim_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb) OWNER TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.claim_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb) TO lenver_finance;

CREATE FUNCTION public.guard_mvp_intent_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE intent public.mvp_write_intents%ROWTYPE;
BEGIN
  IF (SELECT e.reconciliation_required FROM public.lenver_environment e WHERE e.singleton) THEN
    RAISE EXCEPTION 'Restore reconciliation required'
      USING ERRCODE = '55000', CONSTRAINT = 'mvp_intent_reconciliation_required';
  END IF;
  SELECT * INTO intent FROM public.mvp_write_intents i
  WHERE i.holder = NEW.user_id AND i.environment = public.lenver_contextual_environment()
    AND i.intent_key = NEW.idempotency_key FOR UPDATE;
  IF NOT FOUND OR intent.status <> 'reserved' OR intent.request_hash <> NEW.request_hash
     OR clock_timestamp() >= intent.expires_at THEN
    RAISE EXCEPTION 'An active matching intent reservation is required for a financial receipt'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_receipt_reservation_required';
  END IF;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION public.guard_mvp_intent_receipt() FROM PUBLIC;
ALTER FUNCTION public.guard_mvp_intent_receipt() OWNER TO lenver_protected_effect;
CREATE TRIGGER mvp_intent_receipt_reservation
BEFORE INSERT ON public.idempotency_keys
FOR EACH ROW EXECUTE FUNCTION public.guard_mvp_intent_receipt();

CREATE FUNCTION public.commit_mvp_intent_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  UPDATE public.mvp_write_intents
  SET status = 'committed', terminal_at = clock_timestamp()
  WHERE holder = NEW.user_id AND intent_key = NEW.idempotency_key AND status = 'reserved';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Reserved intent could not be committed with its receipt'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_receipt_transition';
  END IF;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION public.commit_mvp_intent_receipt() FROM PUBLIC;
ALTER FUNCTION public.commit_mvp_intent_receipt() OWNER TO lenver_protected_effect;
CREATE TRIGGER mvp_intent_commit_with_receipt
AFTER INSERT ON public.idempotency_keys
FOR EACH ROW EXECUTE FUNCTION public.commit_mvp_intent_receipt();

CREATE FUNCTION public.close_mvp_write_intent(
  holder_id uuid, family_id uuid, session_method text, key_id uuid
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  intent public.mvp_write_intents%ROWTYPE;
  receipt jsonb;
BEGIN
  PERFORM public.require_lenver_read_committed();
  PERFORM public.lenver_lock_holder(holder_id);
  IF (SELECT e.reconciliation_required FROM public.lenver_environment e WHERE e.singleton) THEN
    RAISE EXCEPTION 'Restore reconciliation required'
      USING ERRCODE = '55000', CONSTRAINT = 'mvp_intent_reconciliation_required';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.lenver_session_authority(holder_id, family_id, session_method) a
    WHERE a.financial_access
  ) THEN
    RAISE EXCEPTION 'Current financial authorization required' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO intent FROM public.mvp_write_intents i
  WHERE i.holder = holder_id AND i.environment = public.lenver_contextual_environment()
    AND i.intent_key = key_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Intent not found' USING ERRCODE = 'P0002';
  END IF;
  IF intent.status = 'reserved' THEN
    IF EXISTS (SELECT 1 FROM public.idempotency_keys k
        WHERE k.user_id = holder_id AND k.idempotency_key = key_id) THEN
      RAISE EXCEPTION 'Receipt state conflicts with the reservation'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_receipt_state_conflict';
    END IF;
    UPDATE public.mvp_write_intents
    SET status = 'closed_no_effect', terminal_at = clock_timestamp()
    WHERE holder = holder_id AND intent_key = key_id
    RETURNING * INTO intent;
  ELSIF intent.status = 'committed' THEN
    SELECT k.response INTO receipt FROM public.idempotency_keys k
    WHERE k.user_id = holder_id AND k.idempotency_key = key_id
      AND k.request_hash = intent.request_hash;
    IF receipt IS NULL THEN
      RAISE EXCEPTION 'Committed receipt is unavailable; reconcile before resolving'
        USING ERRCODE = '55000', CONSTRAINT = 'mvp_intent_receipt_inconclusive';
    END IF;
  END IF;
  RETURN jsonb_build_object('status', intent.status, 'intentKey', key_id,
    'receipt', receipt, 'terminalAt', intent.terminal_at);
END
$$;
REVOKE ALL ON FUNCTION public.close_mvp_write_intent(uuid,uuid,text,uuid) FROM PUBLIC;
ALTER FUNCTION public.close_mvp_write_intent(uuid,uuid,text,uuid) OWNER TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.close_mvp_write_intent(uuid,uuid,text,uuid) TO lenver_finance;

CREATE FUNCTION public.list_mvp_write_intents(
  holder_id uuid, family_id uuid, session_method text
) RETURNS SETOF jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM public.lenver_session_authority(holder_id, family_id, session_method) a
    WHERE a.financial_access
  ) THEN
    RAISE EXCEPTION 'Current financial authorization required' USING ERRCODE = '42501';
  END IF;
  IF (SELECT e.reconciliation_required FROM public.lenver_environment e WHERE e.singleton) THEN
    RAISE EXCEPTION 'Restore reconciliation required'
      USING ERRCODE = '55000', CONSTRAINT = 'mvp_intent_reconciliation_required';
  END IF;
  RETURN QUERY
    SELECT jsonb_build_object('intentKey', i.intent_key, 'operation', i.operation,
      'targetId', i.target_id, 'terms', i.terms, 'status', i.status,
      'reservedAt', i.reserved_at, 'expiresAt', i.expires_at, 'terminalAt', i.terminal_at)
    FROM public.mvp_write_intents i
    WHERE i.holder = holder_id AND i.environment = public.lenver_contextual_environment()
      AND i.acknowledged_at IS NULL
    ORDER BY i.reserved_at, i.intent_key;
END
$$;
REVOKE ALL ON FUNCTION public.list_mvp_write_intents(uuid,uuid,text) FROM PUBLIC;
ALTER FUNCTION public.list_mvp_write_intents(uuid,uuid,text) OWNER TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.list_mvp_write_intents(uuid,uuid,text) TO lenver_finance;

CREATE FUNCTION public.acknowledge_mvp_write_intent(
  holder_id uuid, family_id uuid, session_method text, key_id uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE intent public.mvp_write_intents%ROWTYPE;
BEGIN
  PERFORM public.require_lenver_read_committed();
  PERFORM public.lenver_lock_holder(holder_id);
  IF (SELECT e.reconciliation_required FROM public.lenver_environment e WHERE e.singleton) THEN
    RAISE EXCEPTION 'Restore reconciliation required'
      USING ERRCODE = '55000', CONSTRAINT = 'mvp_intent_reconciliation_required';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.lenver_session_authority(holder_id, family_id, session_method) a
    WHERE a.financial_access
  ) THEN
    RAISE EXCEPTION 'Current financial authorization required' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO intent FROM public.mvp_write_intents i
  WHERE i.holder = holder_id AND i.environment = public.lenver_contextual_environment()
    AND i.intent_key = key_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Intent not found' USING ERRCODE = 'P0002';
  END IF;
  IF intent.status = 'reserved' THEN
    RAISE EXCEPTION 'Unresolved intent cannot be acknowledged'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_unresolved_acknowledgement';
  END IF;
  IF intent.status = 'committed' AND NOT EXISTS (
    SELECT 1 FROM public.idempotency_keys k
    WHERE k.user_id = holder_id AND k.idempotency_key = key_id
      AND k.request_hash = intent.request_hash
  ) THEN
    RAISE EXCEPTION 'Committed intent requires its canonical receipt before acknowledgement'
      USING ERRCODE = '55000', CONSTRAINT = 'mvp_intent_receipt_inconclusive';
  END IF;
  UPDATE public.mvp_write_intents SET acknowledged_at = COALESCE(acknowledged_at, clock_timestamp())
  WHERE holder = holder_id AND intent_key = key_id;
  RETURN true;
END
$$;
REVOKE ALL ON FUNCTION public.acknowledge_mvp_write_intent(uuid,uuid,text,uuid) FROM PUBLIC;
ALTER FUNCTION public.acknowledge_mvp_write_intent(uuid,uuid,text,uuid) OWNER TO lenver_protected_effect;
GRANT EXECUTE ON FUNCTION public.acknowledge_mvp_write_intent(uuid,uuid,text,uuid) TO lenver_finance;

UPDATE public.lenver_schema_version
SET version = '20261203_v44b_durable_intents', recorded_at = statement_timestamp()
WHERE singleton;

COMMIT;
