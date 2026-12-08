BEGIN;

-- The identity tag keeps this domain separate from financial session terms.
CREATE FUNCTION public.require_identity_writer_attestation(
  operation_ref text, holder_id uuid, request_ref text, terms jsonb,
  terms_digest text, expires_ms bigint, mac bytea
) RETURNS void LANGUAGE sql
SET search_path = pg_catalog, pg_temp AS $$
  SELECT public.require_writer_attestation(
    operation_ref, holder_id, encode(public.digest(convert_to(request_ref, 'UTF8'), 'sha256'), 'hex'),
    jsonb_build_array('identity', terms), '00000000-0000-0000-0000-000000000000'::uuid,
    'password', terms_digest, expires_ms, mac);
$$;
REVOKE ALL ON FUNCTION public.require_identity_writer_attestation(text,uuid,text,jsonb,text,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.require_identity_writer_attestation(text,uuid,text,jsonb,text,bigint,bytea) TO lenver_protected_effect;

CREATE FUNCTION public.apply_attested_finance_command(
  operation_ref text, holder_id uuid, request_hash text, command text, arguments jsonb,
  family_id uuid, session_method text, terms_digest text, expires_ms bigint, mac bytea
) RETURNS SETOF jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  operation_name text := split_part(operation_ref, ':', 1);
  key_id uuid;
  account_response jsonb;
BEGIN
  PERFORM public.lenver_lock_holder(holder_id);
  PERFORM public.require_writer_attestation(
    operation_ref, holder_id, request_hash, jsonb_build_array('finance', command, arguments),
    family_id, session_method, terms_digest, expires_ms, mac);
  IF operation_ref IS NULL OR operation_ref !~ '^[a-z0-9.]+:[0-9a-f-]{36}$'
    OR jsonb_typeof(arguments) IS DISTINCT FROM 'array'
    OR NOT EXISTS (
      SELECT 1 FROM public.lenver_session_authority(holder_id, family_id, session_method)
      WHERE financial_access
    ) THEN
    RAISE EXCEPTION 'Finance command scope is invalid' USING ERRCODE = '42501';
  END IF;
  key_id := split_part(operation_ref, ':', 2)::uuid;

  IF operation_name <> 'accounts.create.v2' AND NOT EXISTS (
    SELECT FROM public.mvp_write_intents i
    WHERE i.holder = holder_id AND i.intent_key = key_id
      AND i.environment = public.lenver_contextual_environment()
      AND i.operation = operation_name AND i.request_hash = apply_attested_finance_command.request_hash
      AND i.status = 'reserved' AND i.expires_at > clock_timestamp()
      AND CASE command
        WHEN 'check' THEN i.target_id = (arguments->>1)::uuid
        WHEN 'recovery' THEN i.target_id = (arguments->>2)::uuid
        WHEN 'attribution' THEN i.target_id = (arguments->>2)::uuid
        WHEN 'refine_occurrence' THEN i.target_id = (arguments->>2)::uuid
        ELSE true END
  ) THEN
    RAISE EXCEPTION 'Finance command requires its active intent' USING ERRCODE = '42501';
  END IF;

  CASE command
    WHEN 'account' THEN
      IF operation_name <> 'accounts.create.v2' OR jsonb_array_length(arguments) <> 3 THEN
        RAISE EXCEPTION 'Finance command scope is invalid' USING ERRCODE = '42501';
      END IF;
      INSERT INTO public.accounts (id, user_id, name, currency)
      VALUES ((arguments->>0)::uuid, holder_id, arguments->>1, arguments->>2)
      RETURNING jsonb_build_object(
        'id', id, 'name', name, 'currency', currency,
        'createdAt', to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
      ) INTO account_response;
      INSERT INTO public.account_creation_receipts
        (user_id, idempotency_key, account_id, request_hash, response)
      VALUES (holder_id, key_id, (arguments->>0)::uuid, request_hash, account_response);
      RETURN NEXT account_response;
    WHEN 'personal_account' THEN
      IF operation_name <> 'mvp.account.open' OR jsonb_array_length(arguments) <> 1 THEN
        RAISE EXCEPTION 'Finance command scope is invalid' USING ERRCODE = '42501';
      END IF;
      INSERT INTO public.accounts (id, user_id, name, currency)
      VALUES ((arguments->>0)::uuid, holder_id, 'Conta pessoal', 'BRL');

    WHEN 'opening' THEN
      IF operation_name <> 'mvp.account.open' OR jsonb_array_length(arguments) <> 4 THEN
        RAISE EXCEPTION 'Finance command scope is invalid' USING ERRCODE = '42501';
      END IF;
      RETURN QUERY WITH changed AS (
        INSERT INTO public.mvp_accounts (user_id, account_id, base_minor, coverage_start, reference_zone)
        SELECT holder_id, (arguments->>0)::uuid, (arguments->>1)::bigint, (arguments->>2)::timestamptz, arguments->>3
        WHERE (arguments->>2)::timestamptz <= statement_timestamp()
        RETURNING true AS written
      ) SELECT to_jsonb(changed) FROM changed;

    WHEN 'check' THEN
      IF operation_name <> 'mvp.check.confirm' OR jsonb_array_length(arguments) <> 5 THEN
        RAISE EXCEPTION 'Finance command scope is invalid' USING ERRCODE = '42501';
      END IF;
      RETURN QUERY WITH changed AS (
        INSERT INTO public.mvp_balance_checks
          (id, user_id, account_id, observed_minor, reference_at, mvp_revision, mvp_write_key)
        VALUES ((arguments->>0)::uuid, holder_id, (arguments->>1)::uuid, (arguments->>2)::bigint,
          (arguments->>3)::timestamptz, (arguments->>4)::bigint + 1, key_id)
        RETURNING id, account_id AS "accountId", user_id AS "authorId",
          observed_minor::text AS "observedMinor", mvp_revision::text AS revision,
          public.lenver_receipt_timestamp(reference_at) AS "referenceAt",
          public.lenver_receipt_timestamp(created_at) AS "createdAt",
          public.lenver_receipt_timestamp(base_confirmed_at) AS "baseConfirmedAt",
          original_calculated_minor::text AS "originalCalculatedMinor",
          original_difference_minor::text AS "originalDifferenceMinor"
      ) SELECT to_jsonb(changed) FROM changed;

    WHEN 'recovery' THEN
      IF operation_name <> 'mvp.recovery.confirm' OR jsonb_array_length(arguments) <> 10 THEN
        RAISE EXCEPTION 'Finance command scope is invalid' USING ERRCODE = '42501';
      END IF;
      RETURN QUERY WITH changed AS (
        INSERT INTO public.mvp_expense_recoveries
          (id, user_id, account_id, check_id, transaction_id, action, declaration, evidence,
           external_source, external_reference, mvp_revision, mvp_write_key)
        VALUES ((arguments->>0)::uuid, holder_id, (arguments->>1)::uuid, (arguments->>2)::uuid,
          (arguments->>3)::uuid, arguments->>4, arguments->5, arguments->>6,
          arguments->>7, arguments->>8, (arguments->>9)::bigint + 1, key_id)
        RETURNING id, account_id AS "accountId", check_id AS "checkId", user_id AS "authorId",
          action, transaction_id AS "transactionId", mvp_revision::text AS revision,
          public.lenver_receipt_timestamp(created_at) AS "createdAt"
      ) SELECT to_jsonb(changed) FROM changed;

    WHEN 'attribution' THEN
      IF operation_name <> 'mvp.audit.confirm' OR jsonb_array_length(arguments) <> 7
        OR NOT COALESCE(arguments->>5 IN ('withdraw_attribution', 'restore_attribution'), false) THEN
        RAISE EXCEPTION 'Finance command scope is invalid' USING ERRCODE = '42501';
      END IF;
      RETURN QUERY WITH changed AS (
        INSERT INTO public.mvp_attribution_versions
          (id, user_id, account_id, recovery_id, revision, write_key, reason, action, evidence)
        VALUES ((arguments->>0)::uuid, holder_id, (arguments->>1)::uuid, (arguments->>2)::uuid,
          (arguments->>3)::bigint + 1, key_id, arguments->>4, arguments->>5, arguments->>6)
        RETURNING id, account_id AS "accountId", user_id AS "authorId", action, reason,
          recovery_id AS "recoveryId", revision::text, public.lenver_receipt_timestamp(created_at) AS "createdAt"
      ) SELECT to_jsonb(changed) FROM changed;

    WHEN 'refine_occurrence' THEN
      IF operation_name <> 'mvp.audit.confirm' OR jsonb_array_length(arguments) <> 6 THEN
        RAISE EXCEPTION 'Finance command scope is invalid' USING ERRCODE = '42501';
      END IF;
      RETURN QUERY WITH changed AS (
        INSERT INTO public.mvp_movement_versions
          (id, user_id, account_id, transaction_id, mvp_revision, mvp_write_key, reason, action,
           amount_minor, description, occurred_at, occurrence_day)
        SELECT (arguments->>0)::uuid, holder_id, t.account_id, t.id, (arguments->>3)::bigint + 1,
          key_id, arguments->>4, 'refine_occurrence', t.amount_minor, t.description, (arguments->>5)::timestamptz, NULL
        FROM public.mvp_effective_movements t
        WHERE t.user_id = holder_id AND t.account_id = (arguments->>1)::uuid AND t.id = (arguments->>2)::uuid
        RETURNING id, account_id AS "accountId", user_id AS "authorId", action, reason,
          transaction_id AS "transactionId", mvp_revision::text AS revision,
          public.lenver_receipt_timestamp(created_at) AS "createdAt"
      ) SELECT to_jsonb(changed) FROM changed;

    WHEN 'receipt' THEN
      IF operation_name NOT IN (
          'mvp.account.open', 'mvp.check.confirm', 'mvp.recovery.confirm', 'mvp.audit.confirm', 'mvp.transactions.register'
        ) OR jsonb_array_length(arguments) <> 2
        OR (operation_name = 'mvp.audit.confirm' AND NOT COALESCE(
          arguments->1->>'action' IN ('refine_occurrence', 'withdraw_attribution', 'restore_attribution'), false
        )) THEN
        RAISE EXCEPTION 'Finance command scope is invalid' USING ERRCODE = '42501';
      END IF;
      INSERT INTO public.idempotency_keys (id, user_id, idempotency_key, request_hash, response)
      VALUES ((arguments->>0)::uuid, holder_id, key_id, request_hash, arguments->1);

    ELSE
      RAISE EXCEPTION 'Finance command scope is invalid' USING ERRCODE = '42501';
  END CASE;
END
$$;

ALTER FUNCTION public.apply_attested_finance_command(text,uuid,text,text,jsonb,uuid,text,text,bigint,bytea)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.apply_attested_finance_command(text,uuid,text,text,jsonb,uuid,text,text,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.apply_attested_finance_command(text,uuid,text,text,jsonb,uuid,text,text,bigint,bytea) TO lenver_finance;

GRANT INSERT ON public.accounts, public.mvp_accounts, public.account_creation_receipts,
  public.mvp_expense_recoveries, public.mvp_attribution_versions TO lenver_protected_effect;
GRANT SELECT ON public.accounts, public.mvp_expense_recoveries, public.mvp_attribution_versions TO lenver_protected_effect;
REVOKE INSERT ON public.accounts, public.mvp_accounts, public.account_creation_receipts,
  public.idempotency_keys, public.mvp_balance_checks, public.mvp_expense_recoveries,
  public.mvp_movement_versions, public.mvp_attribution_versions FROM lenver_finance;
REVOKE UPDATE (revision) ON public.mvp_accounts FROM lenver_finance;

-- Inspect under the writer lock before the independent append. This path has no DML.
CREATE FUNCTION public.inspect_mvp_intent_reservation(
  holder_id uuid, family_id uuid, session_method text, key_id uuid,
  operation_name text, target uuid, terms_hash text, compatible_hashes text[], original_terms jsonb
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  environment_id uuid := public.lenver_contextual_environment();
  intent public.mvp_write_intents%ROWTYPE;
  receipt_hash text;
BEGIN
  PERFORM public.require_lenver_read_committed();
  PERFORM public.lenver_lock_holder(holder_id);
  IF NOT EXISTS (SELECT FROM public.lenver_session_authority(holder_id, family_id, session_method) WHERE financial_access) THEN
    RAISE EXCEPTION 'Current financial authorization required' USING ERRCODE = '42501';
  END IF;
  IF (SELECT e.reconciliation_required FROM public.lenver_environment e WHERE e.singleton) IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'Restore reconciliation required'
      USING ERRCODE = '55000', CONSTRAINT = 'mvp_intent_reconciliation_required';
  END IF;
  IF NOT COALESCE(terms_hash = ANY(compatible_hashes), false) THEN
    RAISE EXCEPTION 'The current request hash must be accepted'
      USING ERRCODE = '22023', CONSTRAINT = 'mvp_intent_hash_set_invalid';
  END IF;

  SELECT * INTO intent FROM public.mvp_write_intents i
  WHERE i.holder = holder_id AND i.intent_key = key_id;
  SELECT r.request_hash INTO receipt_hash FROM public.idempotency_keys r
  WHERE r.user_id = holder_id AND r.idempotency_key = key_id;
  IF intent.holder IS NOT NULL THEN
    IF (intent.environment, intent.operation, intent.target_id, intent.terms)
        IS DISTINCT FROM (environment_id, operation_name, target, original_terms)
      OR NOT (intent.request_hash = terms_hash OR
        (intent.status = 'committed' AND COALESCE(intent.request_hash = ANY(compatible_hashes), false))) THEN
      RAISE EXCEPTION 'Intent key conflicts with its original reservation'
        USING ERRCODE = '23505', CONSTRAINT = 'mvp_intent_key_conflict';
    END IF;
    IF intent.status = 'committed' AND receipt_hash IS DISTINCT FROM intent.request_hash THEN
      RAISE EXCEPTION 'Committed receipt is unavailable; reconcile before resolving'
        USING ERRCODE = '55000', CONSTRAINT = 'mvp_intent_receipt_inconclusive';
    END IF;
    RETURN jsonb_build_object('intent', to_jsonb(intent));
  END IF;
  IF receipt_hash IS NOT NULL THEN
    IF NOT COALESCE(receipt_hash = ANY(compatible_hashes), false) THEN
      RAISE EXCEPTION 'Idempotency key already used for another request'
        USING ERRCODE = '23505', CONSTRAINT = 'mvp_intent_key_conflict';
    END IF;
    RETURN jsonb_build_object('legacyReceiptHash', receipt_hash);
  END IF;
  IF EXISTS (
    SELECT FROM public.mvp_write_intents i
    WHERE i.holder = holder_id AND i.environment = environment_id AND i.operation = operation_name
      AND i.target_id IS NOT DISTINCT FROM target AND i.request_hash = terms_hash AND i.status = 'reserved'
  ) THEN
    RAISE EXCEPTION 'An equivalent intent is unresolved'
      USING ERRCODE = '23505', CONSTRAINT = 'mvp_intent_equivalent_pending';
  END IF;
  RETURN '{}'::jsonb;
END
$$;
ALTER FUNCTION public.inspect_mvp_intent_reservation(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.inspect_mvp_intent_reservation(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.inspect_mvp_intent_reservation(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb) TO lenver_finance;

CREATE FUNCTION public.reserve_attested_mvp_write_intent(
  holder_id uuid, family_id uuid, session_method text, key_id uuid,
  operation_name text, target uuid, terms_hash text, compatible_hashes text[], original_terms jsonb,
  legacy_receipt_hash text, terms_digest text, expires_ms bigint, mac bytea
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  inspected jsonb;
BEGIN
  inspected := public.inspect_mvp_intent_reservation(
    holder_id, family_id, session_method, key_id, operation_name, target,
    terms_hash, compatible_hashes, original_terms);
  IF inspected->>'legacyReceiptHash' IS DISTINCT FROM legacy_receipt_hash THEN
    RAISE EXCEPTION 'Historical receipt scope is invalid' USING ERRCODE = '42501';
  END IF;
  PERFORM public.require_writer_attestation(
    operation_name || ':' || key_id::text, holder_id, terms_hash,
    jsonb_build_array('intent.reserve', target, compatible_hashes, original_terms, legacy_receipt_hash),
    family_id, session_method, terms_digest, expires_ms, mac);
  RETURN public.reserve_mvp_write_intent(holder_id, family_id, session_method,
    key_id, operation_name, target, terms_hash, compatible_hashes, original_terms);
END
$$;
ALTER FUNCTION public.reserve_attested_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb,text,text,bigint,bytea)
  OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.reserve_attested_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb,text,text,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.reserve_attested_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb,text,text,bigint,bytea) TO lenver_finance;
REVOKE EXECUTE ON FUNCTION public.reserve_mvp_write_intent(uuid,uuid,text,uuid,text,uuid,text,text[],jsonb) FROM lenver_finance;

CREATE FUNCTION public.inspect_mvp_intent_terminal(
  holder_id uuid, family_id uuid, session_method text, key_id uuid, command text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  intent public.mvp_write_intents%ROWTYPE;
  receipt jsonb;
BEGIN
  PERFORM public.require_lenver_read_committed();
  PERFORM public.lenver_lock_holder(holder_id);
  IF (SELECT e.reconciliation_required FROM public.lenver_environment e WHERE e.singleton) IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'Restore reconciliation required'
      USING ERRCODE = '55000', CONSTRAINT = 'mvp_intent_reconciliation_required';
  END IF;
  IF NOT EXISTS (SELECT FROM public.lenver_session_authority(holder_id, family_id, session_method) WHERE financial_access) THEN
    RAISE EXCEPTION 'Current financial authorization required' USING ERRCODE = '42501';
  END IF;
  IF command IS NULL OR command NOT IN ('close', 'acknowledge') THEN
    RAISE EXCEPTION 'Intent command scope is invalid' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO intent FROM public.mvp_write_intents i
  WHERE i.holder = holder_id AND i.environment = public.lenver_contextual_environment()
    AND i.intent_key = key_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Intent not found' USING ERRCODE = 'P0002';
  END IF;
  IF intent.status = 'reserved' THEN
    IF command = 'acknowledge' THEN
      RAISE EXCEPTION 'Unresolved intent cannot be acknowledged'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_unresolved_acknowledgement';
    END IF;
    IF EXISTS (SELECT FROM public.idempotency_keys k WHERE k.user_id = holder_id AND k.idempotency_key = key_id) THEN
      RAISE EXCEPTION 'Receipt state conflicts with the reservation'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_intent_receipt_state_conflict';
    END IF;
  ELSIF intent.status = 'committed' THEN
    SELECT k.response INTO receipt FROM public.idempotency_keys k
    WHERE k.user_id = holder_id AND k.idempotency_key = key_id AND k.request_hash = intent.request_hash;
    IF receipt IS NULL THEN
      RAISE EXCEPTION 'Committed receipt is unavailable; reconcile before resolving'
        USING ERRCODE = '55000', CONSTRAINT = 'mvp_intent_receipt_inconclusive';
    END IF;
  END IF;
  RETURN jsonb_build_object('status', intent.status, 'intentKey', key_id,
    'receipt', receipt, 'terminalAt', intent.terminal_at,
    'needsWrite', CASE WHEN command = 'close' THEN intent.status = 'reserved' ELSE intent.acknowledged_at IS NULL END,
    'operationRef', intent.operation || ':' || key_id::text, 'requestHash', intent.request_hash);
END
$$;
ALTER FUNCTION public.inspect_mvp_intent_terminal(uuid,uuid,text,uuid,text) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.inspect_mvp_intent_terminal(uuid,uuid,text,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.inspect_mvp_intent_terminal(uuid,uuid,text,uuid,text) TO lenver_finance;

CREATE FUNCTION public.apply_attested_mvp_intent_terminal(
  holder_id uuid, family_id uuid, session_method text, key_id uuid, command text,
  request_hash text, terms_digest text, expires_ms bigint, mac bytea
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE inspected jsonb;
BEGIN
  inspected := public.inspect_mvp_intent_terminal(holder_id, family_id, session_method, key_id, command);
  IF command = 'close' AND request_hash IS DISTINCT FROM inspected->>'requestHash' THEN
    RAISE EXCEPTION 'Intent command scope is invalid' USING ERRCODE = '42501';
  END IF;
  PERFORM public.require_writer_attestation(
    CASE WHEN command = 'close' THEN inspected->>'operationRef' ELSE 'mvp.intent.acknowledge:' || key_id::text END,
    holder_id, request_hash, jsonb_build_array('intent.terminal', command, key_id),
    family_id, session_method, terms_digest, expires_ms, mac);
  IF command = 'close' THEN
    RETURN public.close_mvp_write_intent(holder_id, family_id, session_method, key_id);
  END IF;
  RETURN to_jsonb(public.acknowledge_mvp_write_intent(holder_id, family_id, session_method, key_id));
END
$$;
ALTER FUNCTION public.apply_attested_mvp_intent_terminal(uuid,uuid,text,uuid,text,text,text,bigint,bytea) OWNER TO lenver_protected_effect;
REVOKE ALL ON FUNCTION public.apply_attested_mvp_intent_terminal(uuid,uuid,text,uuid,text,text,text,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.apply_attested_mvp_intent_terminal(uuid,uuid,text,uuid,text,text,text,bigint,bytea) TO lenver_finance;
REVOKE EXECUTE ON FUNCTION public.close_mvp_write_intent(uuid,uuid,text,uuid),
  public.acknowledge_mvp_write_intent(uuid,uuid,text,uuid) FROM lenver_finance;

COMMIT;
