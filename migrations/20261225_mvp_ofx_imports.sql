BEGIN;

ALTER TABLE public.mvp_write_intents DROP CONSTRAINT mvp_write_intents_operation_check;
ALTER TABLE public.mvp_write_intents ADD CONSTRAINT mvp_write_intents_operation_check CHECK (
  operation IN ('mvp.account.open', 'mvp.transactions.register', 'mvp.check.confirm',
    'mvp.recovery.confirm', 'mvp.audit.confirm', 'transactions.create',
    'mvp.ofx.confirm', 'mvp.ofx.movement')
);

ALTER TABLE public.transactions
  ADD COLUMN mvp_ofx_batch_key uuid,
  ADD CONSTRAINT mvp_ofx_transaction_scope CHECK (
    mvp_ofx_batch_key IS NULL OR
    (mvp_write_key IS NOT NULL AND mvp_write_key <> mvp_ofx_batch_key
      AND mvp_recovery_id IS NULL AND currency = 'BRL' AND type IN ('income', 'expense'))
  ),
  ADD CONSTRAINT mvp_ofx_transaction_batch_fk
    FOREIGN KEY (user_id, mvp_ofx_batch_key)
    REFERENCES public.idempotency_keys (user_id, idempotency_key) DEFERRABLE INITIALLY DEFERRED,
  DROP CONSTRAINT mvp_occurrence_precision,
  ADD CONSTRAINT mvp_occurrence_precision CHECK (
    (occurrence_day IS NULL AND occurrence_zone IS NULL AND latest_occurrence_at IS NULL)
    OR (occurrence_day IS NOT NULL AND occurrence_zone IS NOT NULL
      AND latest_occurrence_at IS NOT NULL AND isfinite(latest_occurrence_at)
      AND latest_occurrence_at >= occurred_at
      AND (mvp_recovery_id IS NOT NULL OR mvp_ofx_batch_key IS NOT NULL))
  );

CREATE TABLE public.mvp_ofx_sources (
  user_id uuid NOT NULL,
  account_id uuid NOT NULL,
  source_digest text NOT NULL CHECK (source_digest ~ '^[a-f0-9]{64}$'),
  PRIMARY KEY (user_id, account_id),
  FOREIGN KEY (user_id, account_id) REFERENCES public.mvp_accounts (user_id, account_id) ON DELETE CASCADE
);
CREATE TABLE public.mvp_ofx_identities (
  user_id uuid NOT NULL,
  account_id uuid NOT NULL,
  identity text NOT NULL CHECK (identity ~ '^[a-f0-9]{64}$'),
  fingerprint text NOT NULL CHECK (fingerprint ~ '^[a-f0-9]{64}$'),
  batch_key uuid NOT NULL,
  source_row integer NOT NULL CHECK (source_row BETWEEN 1 AND 100),
  movement_id uuid NOT NULL,
  child_key uuid,
  revision bigint NOT NULL CHECK (revision > 1),
  PRIMARY KEY (user_id, account_id, identity),
  UNIQUE (user_id, account_id, movement_id),
  UNIQUE (user_id, batch_key, source_row),
  UNIQUE (user_id, account_id, revision),
  FOREIGN KEY (user_id, account_id) REFERENCES public.mvp_ofx_sources ON DELETE CASCADE,
  FOREIGN KEY (user_id, account_id, movement_id) REFERENCES public.transactions (user_id, account_id, id),
  FOREIGN KEY (user_id, batch_key) REFERENCES public.idempotency_keys (user_id, idempotency_key)
    DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (user_id, child_key) REFERENCES public.idempotency_keys (user_id, idempotency_key)
    DEFERRABLE INITIALLY DEFERRED
);
ALTER TABLE public.mvp_ofx_sources OWNER TO lenver_protected_effect;
ALTER TABLE public.mvp_ofx_identities OWNER TO lenver_protected_effect;
GRANT SELECT ON public.mvp_ofx_sources, public.mvp_ofx_identities TO lenver_finance;

-- The normal tracker still requires the revision to be current and witnessed.
-- A link records a revision without changing the movement or balance.
CREATE OR REPLACE FUNCTION public.track_mvp_check_resolution() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active public.mvp_accounts%ROWTYPE;
  observation record;
  prior public.mvp_check_resolution_state%ROWTYPE;
  next_status text;
  next_resolution text;
  prior_status text;
  prior_resolution text;
  calculated numeric;
  remaining numeric;
BEGIN
  SELECT * INTO STRICT active FROM public.mvp_accounts
  WHERE user_id = NEW.user_id AND account_id = NEW.account_id;
  IF active.revision <> NEW.revision THEN
    RAISE EXCEPTION 'A financial request must produce one tracked account revision'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_check_resolution_revision_gap';
  END IF;
  IF NOT (
    EXISTS (SELECT 1 FROM public.transactions t
      WHERE t.user_id = NEW.user_id AND t.account_id = NEW.account_id AND t.mvp_revision = NEW.revision)
    OR EXISTS (SELECT 1 FROM public.mvp_balance_checks c
      WHERE c.user_id = NEW.user_id AND c.account_id = NEW.account_id AND c.mvp_revision = NEW.revision)
    OR EXISTS (SELECT 1 FROM public.mvp_expense_recoveries r
      WHERE r.user_id = NEW.user_id AND r.account_id = NEW.account_id AND r.mvp_revision = NEW.revision)
    OR EXISTS (SELECT 1 FROM public.mvp_movement_versions v
      WHERE v.user_id = NEW.user_id AND v.account_id = NEW.account_id AND v.mvp_revision = NEW.revision)
    OR EXISTS (SELECT 1 FROM public.mvp_attribution_versions v
      WHERE v.user_id = NEW.user_id AND v.account_id = NEW.account_id AND v.revision = NEW.revision)
    OR EXISTS (SELECT 1 FROM public.mvp_base_versions v
      WHERE v.user_id = NEW.user_id AND v.account_id = NEW.account_id AND v.revision = NEW.revision)
    OR EXISTS (SELECT 1 FROM public.mvp_ofx_identities i
      WHERE i.user_id = NEW.user_id AND i.account_id = NEW.account_id
        AND i.revision = NEW.revision AND i.child_key IS NULL)
  ) THEN
    RAISE EXCEPTION 'Account revisions require a persisted operation'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_account_revision_without_operation';
  END IF;

  FOR observation IN
    SELECT c.id, c.mvp_revision, c.reference_at, c.observed_minor, c.original_difference_minor
    FROM public.mvp_balance_checks c
    WHERE c.user_id = NEW.user_id AND c.account_id = NEW.account_id
      AND c.mvp_revision <= active.revision
  LOOP
    calculated := NULL;
    IF NOT active.base_suspended AND observation.reference_at >= active.coverage_start THEN
      calculated := public.mvp_balance_at(
        active.user_id, active.account_id, active.base_minor, active.coverage_start, observation.reference_at
      );
    END IF;
    IF calculated IS NULL THEN
      next_status := 'unavailable';
    ELSE
      remaining := calculated - observation.observed_minor;
      next_status := public.mvp_recovery_status(
        observation.original_difference_minor, remaining,
        public.mvp_recovery_delta(observation.id, observation.mvp_revision)
      );
    END IF;

    SELECT * INTO prior FROM public.mvp_check_resolution_state s
    WHERE s.account_id = active.account_id AND s.check_id = observation.id;
    IF NOT FOUND THEN
      next_resolution := next_status;
      INSERT INTO public.mvp_check_resolution_state (
        user_id, account_id, check_id, history_complete, last_revision, status, resolution_status
      ) VALUES (
        active.user_id, active.account_id, observation.id,
        observation.mvp_revision = active.revision, active.revision, next_status, next_resolution
      );
      INSERT INTO public.mvp_check_resolution_events (
        user_id, account_id, check_id, revision, status, resolution_status
      ) VALUES (
        active.user_id, active.account_id, observation.id, active.revision, next_status, next_resolution
      );
      CONTINUE;
    END IF;

    next_resolution := next_status;
    IF prior.history_complete AND next_status IN ('open', 'partially_explained') THEN
      IF prior.status IN ('open', 'partially_explained') THEN
        IF prior.resolution_status IN ('reopened', 'after_numerical_match') THEN
          next_resolution := prior.resolution_status;
        END IF;
      ELSIF prior.status = 'resolved' THEN
        next_resolution := 'reopened';
      ELSIF prior.status = 'coincident' THEN
        next_resolution := 'after_numerical_match';
      ELSIF prior.status = 'unavailable' THEN
        SELECT e.status, e.resolution_status INTO prior_status, prior_resolution
        FROM public.mvp_check_resolution_events e
        WHERE e.account_id = active.account_id AND e.check_id = observation.id
          AND e.revision < active.revision AND e.status <> 'unavailable'
        ORDER BY e.revision DESC LIMIT 1;
        next_resolution := CASE
          WHEN prior_status = 'resolved' THEN 'reopened'
          WHEN prior_status = 'coincident' THEN 'after_numerical_match'
          WHEN prior_resolution IN ('reopened', 'after_numerical_match') THEN prior_resolution
          ELSE next_status
        END;
      END IF;
    END IF;

    IF (prior.status, prior.resolution_status) IS DISTINCT FROM (next_status, next_resolution) THEN
      INSERT INTO public.mvp_check_resolution_events (
        user_id, account_id, check_id, revision, status, resolution_status
      ) VALUES (
        active.user_id, active.account_id, observation.id, active.revision, next_status, next_resolution
      );
    END IF;
    UPDATE public.mvp_check_resolution_state
    SET history_complete = history_complete OR next_status IN ('resolved', 'coincident'),
        last_revision = active.revision, status = next_status, resolution_status = next_resolution
    WHERE account_id = active.account_id AND check_id = observation.id;
  END LOOP;
  RETURN NULL;
END;
$$;

CREATE FUNCTION public.ofx_import_receipt_scope(
  holder_id uuid, key_id uuid, family_id uuid, session_method text
) RETURNS TABLE(operation text, target_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT i.operation, i.target_id
  FROM public.mvp_write_intents i
  WHERE i.holder = holder_id AND i.intent_key = key_id
    AND i.environment = public.lenver_contextual_environment()
    AND i.operation = 'mvp.ofx.confirm' AND i.status = 'committed'
    AND EXISTS (
      SELECT FROM public.lenver_session_authority(holder_id, family_id, session_method)
      WHERE financial_access
    );
$$;

CREATE FUNCTION public.confirm_attested_ofx_import(
  operation_ref text, holder_id uuid, target_id uuid, terms_hash text, arguments jsonb,
  family_id uuid, session_method text, terms_digest text, expires_ms bigint, mac bytea
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  batch_key uuid;
  source_digest_value text := arguments->>1;
  account public.mvp_accounts%ROWTYPE;
  item jsonb;
  items jsonb := '[]';
  effects jsonb := '[]';
  result jsonb;
  movement_receipt jsonb;
  movement public.transactions%ROWTYPE;
  movement_id uuid;
  child_key uuid;
  child_hash text;
  start_at timestamptz;
  last_at timestamptz;
  civil_day date;
  current_revision bigint;
  at_time timestamptz := statement_timestamp();
BEGIN
  PERFORM public.require_lenver_read_committed();
  PERFORM public.lenver_lock_holder(holder_id);
  PERFORM public.require_writer_attestation(
    operation_ref, holder_id, terms_hash, jsonb_build_array('ofx.confirm', target_id, arguments),
    family_id, session_method, terms_digest, expires_ms, mac);
  IF operation_ref !~ '^mvp\.ofx\.confirm:[0-9a-f-]{36}$'
    OR jsonb_typeof(arguments) IS DISTINCT FROM 'array' OR jsonb_array_length(arguments) <> 4
    OR jsonb_typeof(arguments->2) IS DISTINCT FROM 'array'
    OR jsonb_array_length(arguments->2) NOT BETWEEN 1 AND 100
    OR jsonb_typeof(arguments->3) IS DISTINCT FROM 'object'
    OR source_digest_value IS NULL OR source_digest_value !~ '^[a-f0-9]{64}$'
    OR NOT EXISTS (SELECT FROM public.lenver_session_authority(holder_id, family_id, session_method)
      WHERE financial_access) THEN
    RAISE EXCEPTION 'OFX command scope is invalid' USING ERRCODE = '42501';
  END IF;
  batch_key := split_part(operation_ref, ':', 2)::uuid;
  PERFORM public.claim_mvp_write_intent(holder_id, family_id, session_method, batch_key,
    'mvp.ofx.confirm', target_id, terms_hash, ARRAY[terms_hash], arguments->3);
  SELECT * INTO account FROM public.mvp_accounts a
  WHERE a.user_id = holder_id AND a.account_id = target_id FOR NO KEY UPDATE;
  IF NOT FOUND OR account.base_suspended OR account.revision IS DISTINCT FROM (arguments->>0)::bigint
    OR EXISTS (SELECT FROM public.mvp_ofx_sources s WHERE s.user_id = holder_id
      AND s.account_id = target_id AND s.source_digest <> source_digest_value) THEN
    RAISE EXCEPTION 'OFX preview is stale' USING ERRCODE = '23514', CONSTRAINT = 'ofx_preview_stale';
  END IF;

  current_revision := account.revision;
  FOR item IN SELECT value FROM jsonb_array_elements(arguments->2) LOOP
    IF (item->>'row')::integer IS DISTINCT FROM jsonb_array_length(items) + 1 THEN
      RAISE EXCEPTION 'Invalid OFX item order' USING ERRCODE = '23514';
    END IF;
    IF item->>'status' IN ('ignored', 'ineligible') THEN
      items := items || jsonb_build_array(item);
      CONTINUE;
    END IF;
    IF NOT COALESCE(item->>'status' IN ('imported', 'linked'), false)
      OR NOT COALESCE(item->>'type' IN ('income', 'expense'), false)
      OR NOT COALESCE((item->>'amountMinor')::bigint BETWEEN 1 AND 999999999, false)
      OR ((item->>'day' IS NULL) = (item->>'instant' IS NULL)) THEN
      RAISE EXCEPTION 'Invalid eligible OFX item' USING ERRCODE = '23514';
    END IF;
    civil_day := (item->>'day')::date;
    start_at := COALESCE((item->>'instant')::timestamptz,
      public.mvp_civil_day_start(civil_day, account.reference_zone));
    last_at := COALESCE((item->>'instant')::timestamptz,
      public.mvp_civil_day_start(civil_day + 1, account.reference_zone) - interval '1 microsecond');
    IF start_at < account.coverage_start OR last_at < start_at OR last_at > at_time
      OR (civil_day IS NOT NULL AND EXISTS (
        SELECT FROM public.mvp_balance_checks c WHERE c.user_id = holder_id AND c.account_id = target_id
          AND c.reference_at >= start_at AND c.reference_at < last_at
      )) THEN
      RAISE EXCEPTION 'OFX occurrence is outside admissible coverage'
        USING ERRCODE = '23514', CONSTRAINT = 'ofx_preview_stale';
    END IF;

    INSERT INTO public.mvp_ofx_sources (user_id, account_id, source_digest)
    VALUES (holder_id, target_id, source_digest_value) ON CONFLICT DO NOTHING;
    current_revision := current_revision + 1;
    child_key := NULL;
    movement_receipt := NULL;
    IF item->>'status' = 'imported' THEN
      movement_id := gen_random_uuid();
      child_key := gen_random_uuid();
      child_hash := encode(public.digest(convert_to(
        jsonb_build_array('mvp.ofx.movement', batch_key, item->'row', movement_id)::text, 'UTF8'
      ), 'sha256'), 'hex');
      PERFORM public.reserve_mvp_write_intent(holder_id, family_id, session_method, child_key,
        'mvp.ofx.movement', target_id, child_hash, ARRAY[child_hash],
        jsonb_build_object('batchId', batch_key, 'row', item->'row'));

      INSERT INTO public.transactions (id, user_id, account_id, currency, type, amount_minor,
        description, occurred_at, occurrence_day, occurrence_zone, latest_occurrence_at,
        mvp_write_key, mvp_revision, mvp_ofx_batch_key)
      VALUES (movement_id, holder_id, target_id, 'BRL', (item->>'type')::public.transaction_type, (item->>'amountMinor')::integer,
        item->>'description', start_at, civil_day,
        CASE WHEN civil_day IS NOT NULL THEN account.reference_zone END,
        CASE WHEN civil_day IS NOT NULL THEN last_at END,
        child_key, current_revision, batch_key)
      RETURNING * INTO movement;

      movement_receipt := jsonb_build_object(
        'id', movement_id, 'accountId', target_id, 'currency', movement.currency,
        'type', movement.type, 'amountMinor', movement.amount_minor::text, 'description', movement.description,
        'occurredAt', CASE WHEN civil_day IS NULL THEN public.lenver_receipt_timestamp(movement.occurred_at) END,
        'occurrenceDay', civil_day, 'occurrenceZone', movement.occurrence_zone,
        'occurrenceStart', public.lenver_receipt_timestamp(movement.occurred_at),
        'occurrenceEnd', CASE WHEN movement.latest_occurrence_at IS NOT NULL
          THEN public.lenver_receipt_timestamp(movement.latest_occurrence_at) END,
        'createdAt', public.lenver_receipt_timestamp(movement.created_at), 'revision', current_revision::text,
        'batchId', batch_key);
      INSERT INTO public.idempotency_keys (id, user_id, idempotency_key, request_hash, response)
      VALUES (gen_random_uuid(), holder_id, child_key, child_hash, movement_receipt);
      UPDATE public.mvp_write_intents SET acknowledged_at = clock_timestamp()
      WHERE holder = holder_id AND intent_key = child_key;
    ELSE
      movement_id := (item->>'movementId')::uuid;
      IF NOT EXISTS (
        SELECT FROM public.mvp_effective_movements t
        JOIN public.transactions original ON original.id = t.id AND original.user_id = t.user_id
        WHERE t.id = movement_id AND t.user_id = holder_id AND t.account_id = target_id
          AND NOT t.invalidated AND original.mvp_recovery_id IS NULL AND original.mvp_ofx_batch_key IS NULL
          AND t.type::text = item->>'type' AND t.amount_minor::text = item->>'amountMinor'
          AND t.occurred_at >= account.coverage_start
          AND COALESCE(t.latest_occurrence_at, t.occurred_at) <= at_time
          AND COALESCE(t.occurrence_day, (t.occurred_at AT TIME ZONE account.reference_zone)::date)
            = COALESCE(civil_day, (start_at AT TIME ZONE account.reference_zone)::date)
      ) THEN
        RAISE EXCEPTION 'OFX review candidate changed' USING ERRCODE = '23514', CONSTRAINT = 'ofx_preview_stale';
      END IF;
      UPDATE public.mvp_accounts SET revision = current_revision
      WHERE user_id = holder_id AND account_id = target_id;
    END IF;

    INSERT INTO public.mvp_ofx_identities
      (user_id, account_id, identity, fingerprint, batch_key, source_row, movement_id, child_key, revision)
    VALUES (holder_id, target_id, item->>'identity', item->>'fingerprint', batch_key,
      (item->>'row')::integer, movement_id, child_key, current_revision);
    -- Flush this revision while it is current. Any later failure still rolls back
    -- the tracker, all revisions, all child receipts, and the batch receipt.
    SET CONSTRAINTS public.mvp_check_resolution_tracking IMMEDIATE;
    SET CONSTRAINTS public.mvp_check_resolution_tracking DEFERRED;
    items := items || jsonb_build_array(jsonb_build_object(
      'row', item->'row', 'status', item->'status', 'movementId', movement_id, 'revision', current_revision::text));
    effects := effects || jsonb_build_array(jsonb_build_object(
      'row', item->'row', 'identity', item->>'identity', 'fingerprint', item->>'fingerprint',
      'childKey', child_key, 'childReceipt', movement_receipt));
  END LOOP;

  result := jsonb_build_object(
    'receipt', jsonb_build_object('id', batch_key, 'accountId', target_id,
      'previousRevision', account.revision::text, 'revision', current_revision::text,
      'confirmedAt', public.lenver_receipt_timestamp(at_time), 'items', items),
    'proof', jsonb_build_object('sourceDigest', CASE WHEN effects <> '[]'::jsonb THEN source_digest_value END,
      'effects', effects));
  INSERT INTO public.idempotency_keys (id, user_id, idempotency_key, request_hash, response)
  VALUES (gen_random_uuid(), holder_id, batch_key, terms_hash, result);
  RETURN result;
END;
$$;

ALTER FUNCTION public.ofx_import_receipt_scope(uuid,uuid,uuid,text) OWNER TO lenver_protected_effect;
ALTER FUNCTION public.confirm_attested_ofx_import(text,uuid,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.ofx_import_receipt_scope(uuid,uuid,uuid,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.confirm_attested_ofx_import(text,uuid,uuid,text,jsonb,uuid,text,text,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.ofx_import_receipt_scope(uuid,uuid,uuid,text) TO lenver_finance;
GRANT EXECUTE ON FUNCTION public.confirm_attested_ofx_import(text,uuid,uuid,text,jsonb,uuid,text,text,bigint,bytea)
  TO lenver_finance;
GRANT SELECT ON public.transactions, public.mvp_effective_movements TO lenver_protected_effect;
COMMIT;
