BEGIN;

SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF (SELECT version FROM public.lenver_schema_version WHERE singleton)
      IS DISTINCT FROM '20261127_v1_method_receipts' THEN
    RAISE EXCEPTION 'Expected V1 method receipts schema before qualifying relations';
  END IF;
END;
$$;

-- Replace routines in place to preserve trigger bindings, ownership and grants.
CREATE OR REPLACE FUNCTION public.assert_user_has_auth_method(p_user_id uuid)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  has_auth_method boolean;
BEGIN
  PERFORM 1 FROM public.users WHERE id = p_user_id FOR UPDATE;

  SELECT u.password_hash IS NOT NULL
    OR EXISTS (
      SELECT 1 FROM public.auth_identities ai
      WHERE ai.user_id = u.id
    )
  INTO has_auth_method
  FROM public.users u
  WHERE u.id = p_user_id;

  IF NOT COALESCE(has_auth_method, false) THEN
    RAISE EXCEPTION 'user must have a password or external identity'
      USING ERRCODE = '23514', CONSTRAINT = 'users_auth_method_check';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.enforce_user_auth_method()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM public.assert_user_has_auth_method(NEW.id);
  RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.enforce_identity_user_auth_method()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM public.assert_user_has_auth_method(
    CASE WHEN TG_OP = 'DELETE' THEN OLD.user_id ELSE NEW.user_id END
  );
  RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.prevent_auth_identity_reparenting()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.user_id IS DISTINCT FROM OLD.user_id THEN
    RAISE EXCEPTION 'auth identity user_id is immutable'
      USING ERRCODE = '23514', CONSTRAINT = 'auth_identities_user_id_immutable';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.block_mvp_transaction_writes()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active public.mvp_accounts%ROWTYPE;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM public.mvp_accounts WHERE account_id = OLD.account_id) THEN
      RAISE EXCEPTION 'MVP transactions are immutable'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_transaction_writes_disabled';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  END IF;

  SELECT * INTO active FROM public.mvp_accounts WHERE account_id = NEW.account_id FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    IF NEW.mvp_write_key IS NOT NULL OR NEW.mvp_revision IS NOT NULL THEN
      RAISE EXCEPTION 'MVP requires a confirmed base'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_transaction_base_required';
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP <> 'INSERT' OR NEW.mvp_write_key IS NULL OR NEW.mvp_revision IS NULL THEN
    RAISE EXCEPTION 'MVP transactions require the revisioned writer'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_transaction_writes_disabled';
  END IF;
  IF NEW.user_id <> active.user_id OR NEW.currency <> active.currency
     OR NEW.amount_minor NOT BETWEEN 1 AND 999999999
     OR NEW.occurred_at < active.coverage_start OR NEW.occurred_at > statement_timestamp() THEN
    RAISE EXCEPTION 'Movement is outside MVP coverage'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_transaction_coverage';
  END IF;
  IF NEW.mvp_revision - 1 <> active.revision THEN
    RAISE EXCEPTION 'Account revision changed'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_transaction_stale_revision';
  END IF;

  UPDATE public.mvp_accounts SET revision = NEW.mvp_revision WHERE user_id = active.user_id;
  NEW.created_at := statement_timestamp();
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.check_mvp_transaction_receipt()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM public.idempotency_keys
    WHERE user_id = NEW.user_id AND idempotency_key = NEW.mvp_write_key
      AND response->>'id' = NEW.id::text
      AND response->>'accountId' = NEW.account_id::text
      AND response->>'revision' = NEW.mvp_revision::text
  ) THEN
    RAISE EXCEPTION 'MVP transaction requires its own receipt'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_transaction_receipt_required';
  END IF;
  RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.mvp_balance_at(
  owner_id uuid, target_id uuid, base bigint, coverage_start timestamptz, cut timestamptz
) RETURNS numeric LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT CASE WHEN cut >= coverage_start AND NOT EXISTS (
    SELECT 1 FROM public.mvp_effective_movements t
    WHERE t.user_id = owner_id AND t.account_id = target_id AND NOT t.invalidated
      AND t.occurred_at <= cut
      AND ((t.occurred_at < coverage_start AND t.latest_occurrence_at >= coverage_start)
        OR (t.occurred_at >= coverage_start AND t.latest_occurrence_at > cut))
  ) THEN base + COALESCE((
    SELECT sum(public.mvp_movement_effect(t.type, t.amount_minor, t.occurred_at, t.latest_occurrence_at, coverage_start, cut, t.invalidated))
    FROM public.mvp_effective_movements t
    WHERE t.user_id = owner_id AND t.account_id = target_id
      AND t.occurred_at BETWEEN coverage_start AND cut AND NOT t.invalidated
  ), 0) END
$$;

CREATE OR REPLACE FUNCTION public.write_mvp_balance_check()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active public.mvp_accounts%ROWTYPE;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'MVP balance checks are immutable'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_check_immutable';
  END IF;

  SELECT * INTO STRICT active FROM public.mvp_accounts
  WHERE user_id = NEW.user_id AND account_id = NEW.account_id FOR NO KEY UPDATE;
  IF NEW.reference_at < active.coverage_start OR NEW.reference_at > statement_timestamp() THEN
    RAISE EXCEPTION 'Check is outside MVP coverage'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_check_coverage';
  END IF;
  IF NEW.mvp_revision - 1 <> active.revision THEN
    RAISE EXCEPTION 'Account revision changed'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_check_stale_revision';
  END IF;

  NEW.created_at := statement_timestamp();
  NEW.base_confirmed_at := active.confirmed_at;
  NEW.original_calculated_minor := public.mvp_balance_at(
    active.user_id, active.account_id, active.base_minor, active.coverage_start, NEW.reference_at
  );
  UPDATE public.mvp_accounts SET revision = NEW.mvp_revision WHERE user_id = active.user_id;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.check_mvp_balance_check_receipt()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM public.idempotency_keys
    WHERE user_id = NEW.user_id AND idempotency_key = NEW.mvp_write_key
      AND response->>'id' = NEW.id::text
      AND response->>'accountId' = NEW.account_id::text
      AND response->>'revision' = NEW.mvp_revision::text
  ) THEN
    RAISE EXCEPTION 'MVP balance check requires its own receipt'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_check_receipt_required';
  END IF;
  RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.mvp_civil_day_start(day date, zone text)
RETURNS timestamptz LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  WITH midnight AS (
    SELECT day::timestamp AT TIME ZONE zone AS instant
  ), alternative AS (
    SELECT day::timestamp AT TIME ZONE 'UTC' -
      ((instant - interval '36 hours') AT TIME ZONE zone -
        (instant - interval '36 hours') AT TIME ZONE 'UTC') AS instant
    FROM midnight
  )
  SELECT LEAST(midnight.instant, (
    SELECT instant FROM alternative WHERE instant AT TIME ZONE zone = day::timestamp
  )) FROM midnight
$$;

CREATE OR REPLACE FUNCTION public.mvp_cut_needs_occurrence_time(owner_id uuid, target_id uuid, cut timestamptz)
RETURNS boolean LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.mvp_effective_movements t
    WHERE t.user_id = owner_id AND t.account_id = target_id AND NOT t.invalidated
      AND t.occurred_at <= cut AND t.latest_occurrence_at > cut
  )
$$;

CREATE OR REPLACE FUNCTION public.guard_mvp_recovery_time()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active public.mvp_accounts%ROWTYPE;
BEGIN
  IF TG_TABLE_NAME = 'mvp_balance_checks' THEN
    IF public.mvp_cut_needs_occurrence_time(NEW.user_id, NEW.account_id, NEW.reference_at) THEN
      RAISE EXCEPTION 'Cut requires a more precise movement occurrence'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_cut_requires_time';
    END IF;
  ELSIF NEW.latest_occurrence_at IS NOT NULL THEN
    SELECT * INTO STRICT active FROM public.mvp_accounts
    WHERE user_id = NEW.user_id AND account_id = NEW.account_id FOR NO KEY UPDATE;
    IF NEW.occurrence_zone <> active.reference_zone
       OR NEW.occurred_at <> public.mvp_civil_day_start(NEW.occurrence_day, active.reference_zone)
       OR NEW.latest_occurrence_at <> LEAST(statement_timestamp(),
          public.mvp_civil_day_start(NEW.occurrence_day + 1, active.reference_zone) - interval '1 microsecond')
       OR EXISTS (SELECT 1 FROM public.mvp_balance_checks c
          WHERE c.user_id = NEW.user_id AND c.account_id = NEW.account_id
            AND c.reference_at >= NEW.occurred_at AND c.reference_at < NEW.latest_occurrence_at) THEN
      RAISE EXCEPTION 'Movement day is ambiguous or invalid'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_cut_requires_time';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.write_mvp_expense_recovery()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active public.mvp_accounts%ROWTYPE;
  movement public.mvp_effective_movements%ROWTYPE;
  observation public.mvp_balance_checks%ROWTYPE;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'MVP recoveries are immutable'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_recovery_immutable';
  END IF;

  SELECT * INTO STRICT active FROM public.mvp_accounts
  WHERE user_id = NEW.user_id AND account_id = NEW.account_id FOR NO KEY UPDATE;
  SELECT * INTO STRICT observation FROM public.mvp_balance_checks
  WHERE user_id = NEW.user_id AND account_id = NEW.account_id AND id = NEW.check_id;
  SELECT * INTO STRICT movement FROM public.mvp_effective_movements
  WHERE user_id = NEW.user_id AND account_id = NEW.account_id AND id = NEW.transaction_id;
  IF movement.invalidated OR EXISTS (SELECT 1 FROM public.mvp_check_replacements x WHERE x.original_id = observation.id)
     OR movement.type <> 'expense' OR movement.occurred_at < active.coverage_start
     OR COALESCE(movement.latest_occurrence_at, movement.occurred_at) > observation.reference_at THEN
    RAISE EXCEPTION 'Movement is outside the recovery cut'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_recovery_movement_ineligible';
  END IF;

  IF NEW.action = 'create' THEN
    IF movement.mvp_recovery_id IS DISTINCT FROM NEW.id
       OR movement.mvp_revision IS DISTINCT FROM NEW.mvp_revision
       OR movement.mvp_write_key IS DISTINCT FROM NEW.mvp_write_key
       OR NEW.mvp_revision <> active.revision THEN
      RAISE EXCEPTION 'Recovery requires a movement created by this operation'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_recovery_requires_movement';
    END IF;
  ELSE
    IF movement.mvp_recovery_id = NEW.id OR NEW.mvp_revision - 1 <> active.revision THEN
      RAISE EXCEPTION 'Recovery requires the current account revision and an existing movement'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_recovery_stale_revision';
    END IF;
    UPDATE public.mvp_accounts SET revision = NEW.mvp_revision WHERE user_id = NEW.user_id;
  END IF;

  NEW.created_at := statement_timestamp();
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.check_mvp_expense_recovery_receipt()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM public.idempotency_keys
    WHERE user_id = NEW.user_id AND idempotency_key = NEW.mvp_write_key
      AND response->>'id' = NEW.id::text
      AND response->>'accountId' = NEW.account_id::text
      AND response->>'checkId' = NEW.check_id::text
      AND response->>'transactionId' = NEW.transaction_id::text
      AND response->>'revision' = NEW.mvp_revision::text
      AND response->>'action' = NEW.action
  ) THEN
    RAISE EXCEPTION 'MVP recovery requires its own receipt'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_recovery_receipt_required';
  END IF;
  RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.mvp_recovery_delta(check_id uuid, original_revision bigint)
RETURNS numeric LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT COALESCE(sum(
    CASE WHEN public.mvp_movement_effect(live.type, live.amount_minor, live.occurred_at, live.latest_occurrence_at,
      a.coverage_start, c.reference_at, live.invalidated) IS DISTINCT FROM
      public.mvp_movement_effect(live.type, live.amount_minor, live.occurred_at, live.latest_occurrence_at,
        original.coverage_start, c.reference_at, live.invalidated) THEN 0 ELSE
    public.mvp_movement_effect(live.type, live.amount_minor, live.occurred_at, live.latest_occurrence_at,
      a.coverage_start, c.reference_at, live.invalidated)
    - CASE WHEN COALESCE(t.mvp_revision, 0) <= original_revision THEN public.mvp_movement_effect(
      t.type, COALESCE(v.amount_minor, t.amount_minor), COALESCE(v.occurred_at, t.occurred_at),
      CASE WHEN v.id IS NULL THEN t.latest_occurrence_at ELSE v.latest_occurrence_at END,
      original.coverage_start, c.reference_at, COALESCE(v.action = 'invalidate', false))
      ELSE 0 END END
  ), 0)
  FROM public.mvp_expense_recoveries r
  JOIN public.mvp_balance_checks c ON c.id = r.check_id
  JOIN public.mvp_accounts a ON a.user_id = c.user_id AND a.account_id = c.account_id
  JOIN LATERAL (
    SELECT b.coverage_start FROM public.mvp_base_versions b
    WHERE b.account_id = c.account_id AND b.revision <= c.mvp_revision AND b.action <> 'suspend_base'
    ORDER BY b.revision DESC LIMIT 1
  ) original ON true
  JOIN public.transactions t ON t.id = r.transaction_id
  JOIN public.mvp_effective_movements live ON live.id = t.id
  LEFT JOIN LATERAL (
    SELECT * FROM public.mvp_movement_versions v WHERE v.transaction_id = t.id AND v.mvp_revision <= original_revision
    ORDER BY v.mvp_revision DESC LIMIT 1
  ) v ON true
  WHERE r.check_id = mvp_recovery_delta.check_id
$$;

CREATE OR REPLACE FUNCTION public.mvp_recovery_status(original numeric, remaining numeric, linked_delta numeric)
RETURNS text LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT CASE
    WHEN remaining = 0 AND original <> 0 AND linked_delta = -original THEN 'resolved'
    WHEN remaining = 0 THEN 'coincident'
    WHEN sign(remaining) = sign(original) AND abs(remaining) < abs(original)
      AND sign(linked_delta) = -sign(original) THEN 'partially_explained'
    ELSE 'open'
  END
$$;

CREATE OR REPLACE FUNCTION public.write_mvp_movement_version()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active public.mvp_accounts%ROWTYPE;
  movement public.mvp_effective_movements%ROWTYPE;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'Movement versions are immutable' USING ERRCODE = '23514';
  END IF;
  SELECT * INTO STRICT active FROM public.mvp_accounts
    WHERE user_id = NEW.user_id AND account_id = NEW.account_id FOR NO KEY UPDATE;
  SELECT * INTO STRICT movement FROM public.mvp_effective_movements
    WHERE user_id = NEW.user_id AND account_id = NEW.account_id AND id = NEW.transaction_id;
  IF active.revision + 1 <> NEW.mvp_revision OR movement.invalidated THEN
    RAISE EXCEPTION 'Movement version is stale or invalidated' USING ERRCODE = '23514';
  END IF;
  IF active.base_suspended AND NEW.action <> 'refine_occurrence' THEN
    RAISE EXCEPTION 'Base is suspended' USING ERRCODE = '23514', CONSTRAINT = 'mvp_base_suspended';
  END IF;
  IF NEW.action = 'refine_occurrence' THEN
    IF movement.latest_occurrence_at IS NULL OR NEW.occurrence_day IS NOT NULL
       OR NEW.occurred_at NOT BETWEEN movement.occurred_at AND movement.latest_occurrence_at
       OR (NEW.amount_minor, NEW.description) IS DISTINCT FROM (movement.amount_minor, movement.description) THEN
      RAISE EXCEPTION 'Refinement requires an instant within the original day' USING ERRCODE = '23514';
    END IF;
  ELSIF NEW.action = 'invalidate' THEN
    NEW.amount_minor := movement.amount_minor;
    NEW.description := movement.description;
    NEW.occurred_at := movement.occurred_at;
  ELSIF (NEW.amount_minor <> movement.amount_minor AND NEW.amount_minor > 999999999)
    OR (NEW.occurred_at IS DISTINCT FROM movement.occurred_at
      AND NEW.occurred_at NOT BETWEEN active.coverage_start AND statement_timestamp()) THEN
    RAISE EXCEPTION 'Correction is outside supported coverage or amount' USING ERRCODE = '23514';
  END IF;
  IF NEW.action = 'invalidate' OR
     (NEW.occurred_at = movement.occurred_at AND NEW.occurrence_day IS NOT NULL) THEN
    NEW.occurrence_day := movement.occurrence_day;
    NEW.occurrence_zone := movement.occurrence_zone;
    NEW.latest_occurrence_at := movement.latest_occurrence_at;
  ELSE
    NEW.occurrence_day := NULL;
    NEW.occurrence_zone := NULL;
    NEW.latest_occurrence_at := NULL;
  END IF;
  IF NEW.action = 'correct' AND ROW(NEW.amount_minor, NEW.description, NEW.occurred_at, NEW.occurrence_day)
     IS NOT DISTINCT FROM ROW(movement.amount_minor, movement.description, movement.occurred_at, movement.occurrence_day) THEN
    RAISE EXCEPTION 'Correction does not change the movement' USING ERRCODE = '23514';
  END IF;
  NEW.created_at := statement_timestamp();
  UPDATE public.mvp_accounts SET revision = NEW.mvp_revision WHERE user_id = NEW.user_id;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.check_mvp_audit_receipt()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF TG_TABLE_NAME = 'mvp_movement_versions' THEN
    IF EXISTS (SELECT 1 FROM public.idempotency_keys k
      WHERE k.user_id = NEW.user_id AND k.idempotency_key = NEW.mvp_write_key
        AND k.response @> jsonb_build_object('id', NEW.id, 'accountId', NEW.account_id,
          'authorId', NEW.user_id, 'action', NEW.action, 'reason', NEW.reason,
          'transactionId', NEW.transaction_id, 'revision', NEW.mvp_revision::text)) THEN
      RETURN NULL;
    END IF;
  ELSE
    IF EXISTS (SELECT 1 FROM public.mvp_balance_checks c JOIN public.idempotency_keys k
      ON k.user_id = c.user_id AND k.idempotency_key = c.mvp_write_key
      WHERE c.id = NEW.replacement_id
        AND k.response @> jsonb_build_object('id', NEW.replacement_id, 'accountId', NEW.account_id,
          'authorId', NEW.user_id, 'action', 'replace_check', 'reason', NEW.reason,
          'replacesCheckId', NEW.original_id, 'revision', c.mvp_revision::text)) THEN
      RETURN NULL;
    END IF;
  END IF;
  RAISE EXCEPTION 'Audited write requires its canonical receipt' USING ERRCODE = '23514';
END;
$$;

CREATE OR REPLACE FUNCTION public.guard_mvp_check_replacement()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active bigint;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'Check replacements are immutable' USING ERRCODE = '23514';
  END IF;
  SELECT revision INTO STRICT active FROM public.mvp_accounts
    WHERE user_id = NEW.user_id AND account_id = NEW.account_id FOR NO KEY UPDATE;
  IF NOT EXISTS (SELECT 1 FROM public.mvp_balance_checks n JOIN public.mvp_balance_checks o
    ON o.id = NEW.original_id AND o.user_id = n.user_id AND o.account_id = n.account_id
    WHERE n.id = NEW.replacement_id AND n.user_id = NEW.user_id AND n.account_id = NEW.account_id
      AND n.mvp_revision = active AND o.mvp_revision < n.mvp_revision) THEN
    RAISE EXCEPTION 'Replacement requires a newly confirmed observation' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.mvp_movement_effect(
  kind public.transaction_type, minor integer, first_at timestamptz, last_at timestamptz,
  coverage_start timestamptz, cut timestamptz, invalidated boolean
) RETURNS bigint LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT CASE WHEN NOT invalidated AND first_at >= coverage_start AND COALESCE(last_at, first_at) <= cut
    THEN CASE WHEN kind = 'income' THEN minor::bigint ELSE -minor::bigint END ELSE 0 END
$$;

CREATE OR REPLACE FUNCTION public.record_original_mvp_base()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.revision <> 1 OR NEW.base_suspended THEN
    RAISE EXCEPTION 'A new account requires its first confirmed base' USING ERRCODE = '23514';
  END IF;
  INSERT INTO public.mvp_base_versions (id,user_id,account_id,revision,action,base_minor,coverage_start,reference_zone,created_at)
  VALUES (NEW.account_id,NEW.user_id,NEW.account_id,1,'original',NEW.base_minor,NEW.coverage_start,NEW.reference_zone,NEW.confirmed_at);
  RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.mvp_coverage_ambiguities(owner_id uuid, target_id uuid, start_at timestamptz)
RETURNS uuid[] LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT ARRAY(SELECT t.id FROM public.mvp_effective_movements t
    WHERE t.user_id = owner_id AND t.account_id = target_id AND NOT t.invalidated
      AND t.occurred_at < start_at AND t.latest_occurrence_at >= start_at
    ORDER BY t.id)
$$;

CREATE OR REPLACE FUNCTION public.write_mvp_base_version()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active public.mvp_accounts%ROWTYPE;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'Base versions are immutable' USING ERRCODE = '23514';
  END IF;
  SELECT * INTO STRICT active FROM public.mvp_accounts
    WHERE user_id = NEW.user_id AND account_id = NEW.account_id FOR NO KEY UPDATE;
  IF NEW.action = 'original' AND NEW.revision = 1 AND NEW.id = active.account_id
      AND (NEW.base_minor, NEW.coverage_start, NEW.reference_zone, NEW.created_at)
          = (active.base_minor, active.coverage_start, active.reference_zone, active.confirmed_at) THEN
    RETURN NEW;
  END IF;
  IF NEW.action = 'original' OR NEW.revision - 1 <> active.revision THEN
    RAISE EXCEPTION 'Base version is stale' USING ERRCODE = '23514';
  END IF;
  NEW.created_at := statement_timestamp();
  NEW.reference_zone := active.reference_zone;
  IF NEW.action = 'suspend_base' THEN
    IF active.base_suspended THEN
      RAISE EXCEPTION 'Base is already suspended' USING ERRCODE = '23514';
    END IF;
    NEW.base_minor := active.base_minor;
    NEW.coverage_start := active.coverage_start;
  ELSIF cardinality(public.mvp_coverage_ambiguities(NEW.user_id, NEW.account_id, NEW.coverage_start)) > 0
     OR (NOT active.base_suspended AND (NEW.base_minor, NEW.coverage_start) = (active.base_minor, active.coverage_start)) THEN
    RAISE EXCEPTION 'Resolve coverage ambiguities and provide a changed base' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.apply_mvp_base_version()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  UPDATE public.mvp_accounts
    SET base_minor = NEW.base_minor, coverage_start = NEW.coverage_start,
      confirmed_at = CASE WHEN NEW.action = 'correct_base' THEN NEW.created_at ELSE confirmed_at END,
      base_suspended = (NEW.action = 'suspend_base'), revision = NEW.revision
    WHERE user_id = NEW.user_id AND account_id = NEW.account_id;
  RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.guard_mvp_base_update()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF (NEW.user_id, NEW.account_id, NEW.currency, NEW.reference_zone)
       IS DISTINCT FROM (OLD.user_id, OLD.account_id, OLD.currency, OLD.reference_zone)
     OR (NEW.base_minor, NEW.coverage_start, NEW.confirmed_at, NEW.base_suspended)
       IS DISTINCT FROM (OLD.base_minor, OLD.coverage_start, OLD.confirmed_at, OLD.base_suspended)
       AND NOT EXISTS (
         SELECT 1 FROM public.mvp_base_versions v WHERE v.user_id = OLD.user_id AND v.account_id = OLD.account_id
           AND v.revision = NEW.revision AND v.revision - 1 = OLD.revision
           AND (v.base_minor, v.coverage_start, v.reference_zone) = (NEW.base_minor, NEW.coverage_start, NEW.reference_zone)
           AND (NEW.base_suspended, NEW.confirmed_at) =
             (v.action = 'suspend_base', CASE WHEN v.action = 'correct_base' THEN v.created_at ELSE OLD.confirmed_at END)
       ) THEN
    RAISE EXCEPTION 'Base updates require an audited version' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.require_mvp_base_receipt()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.idempotency_keys k WHERE k.user_id = NEW.user_id AND k.idempotency_key = NEW.write_key
    AND k.response @> jsonb_build_object('id', NEW.id, 'accountId', NEW.account_id,
      'authorId', NEW.user_id, 'action', NEW.action, 'reason', NEW.reason, 'revision', NEW.revision::text)) THEN
    RAISE EXCEPTION 'Base version requires its canonical receipt' USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.require_unsuspended_mvp_base()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  suspended boolean;
BEGIN
  SELECT base_suspended INTO suspended FROM public.mvp_accounts
    WHERE account_id = NEW.account_id FOR NO KEY UPDATE;
  IF suspended THEN
    RAISE EXCEPTION 'Base is suspended' USING ERRCODE = '23514', CONSTRAINT = 'mvp_base_suspended';
  END IF;
  RETURN NEW;
END;
$$;

UPDATE public.lenver_schema_version
SET version = '20261128_v1_qualified_relations', recorded_at = statement_timestamp()
WHERE singleton;

COMMIT;
