BEGIN;

SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF (SELECT version FROM public.lenver_schema_version WHERE singleton)
      IS DISTINCT FROM '20261128_v1_qualified_relations' THEN
    RAISE EXCEPTION 'Expected qualified relation schema before MVP attribution';
  END IF;
END;
$$;

CREATE TABLE public.mvp_attribution_versions (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  account_id uuid NOT NULL,
  recovery_id uuid NOT NULL,
  action text NOT NULL CHECK (action IN ('withdraw_attribution', 'restore_attribution')),
  reason text NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 1000),
  evidence text CHECK (length(btrim(evidence)) BETWEEN 1 AND 1000),
  revision bigint NOT NULL CHECK (revision > 1),
  write_key uuid NOT NULL,
  created_at timestamptz NOT NULL,
  CHECK ((action = 'restore_attribution') = (evidence IS NOT NULL)),
  UNIQUE (account_id, revision),
  UNIQUE (user_id, write_key),
  FOREIGN KEY (user_id, account_id, recovery_id)
    REFERENCES public.mvp_expense_recoveries (user_id, account_id, id),
  FOREIGN KEY (user_id, write_key)
    REFERENCES public.idempotency_keys (user_id, idempotency_key) DEFERRABLE INITIALLY DEFERRED
);

CREATE INDEX mvp_attribution_versions_pair_revision
  ON public.mvp_attribution_versions (recovery_id, revision DESC);

CREATE FUNCTION public.mvp_expense_contribution(observation_id uuid, movement_id uuid)
RETURNS numeric LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT
    CASE WHEN public.mvp_movement_effect(live.type, live.amount_minor, live.occurred_at, live.latest_occurrence_at,
      a.coverage_start, c.reference_at, live.invalidated) IS DISTINCT FROM
      public.mvp_movement_effect(live.type, live.amount_minor, live.occurred_at, live.latest_occurrence_at,
        original.coverage_start, c.reference_at, live.invalidated) THEN 0 ELSE
    public.mvp_movement_effect(live.type, live.amount_minor, live.occurred_at, live.latest_occurrence_at,
      a.coverage_start, c.reference_at, live.invalidated)
    - CASE WHEN COALESCE(t.mvp_revision, 0) <= c.mvp_revision THEN public.mvp_movement_effect(
      t.type, COALESCE(v.amount_minor, t.amount_minor), COALESCE(v.occurred_at, t.occurred_at),
      CASE WHEN v.id IS NULL THEN t.latest_occurrence_at ELSE v.latest_occurrence_at END,
      original.coverage_start, c.reference_at, COALESCE(v.action = 'invalidate', false))
      ELSE 0 END END
  FROM public.mvp_balance_checks c
  JOIN public.mvp_accounts a ON a.user_id = c.user_id AND a.account_id = c.account_id
  JOIN LATERAL (
    SELECT b.coverage_start FROM public.mvp_base_versions b
    WHERE b.account_id = c.account_id AND b.revision <= c.mvp_revision AND b.action <> 'suspend_base'
    ORDER BY b.revision DESC LIMIT 1
  ) original ON true
  JOIN public.transactions t ON (t.user_id, t.account_id) = (c.user_id, c.account_id) AND t.id = movement_id
  JOIN public.mvp_effective_movements live ON live.id = t.id
  LEFT JOIN LATERAL (
    SELECT * FROM public.mvp_movement_versions v WHERE v.transaction_id = t.id AND v.mvp_revision <= c.mvp_revision
    ORDER BY v.mvp_revision DESC LIMIT 1
  ) v ON true
  WHERE c.id = observation_id
$$;

CREATE FUNCTION public.mvp_recovery_can_link_at_cut(observation_id uuid, movement_id uuid)
RETURNS boolean LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT COALESCE((
    SELECT NOT a.base_suspended
      AND NOT t.invalidated AND t.type = 'expense'
      AND t.occurred_at >= a.coverage_start
      AND COALESCE(t.latest_occurrence_at, t.occurred_at) <= c.reference_at
      AND NOT public.mvp_cut_needs_occurrence_time(c.user_id, c.account_id, c.reference_at)
      AND NOT EXISTS (SELECT 1 FROM public.mvp_check_replacements x WHERE x.original_id = c.id)
      AND (b.calculated <> c.observed_minor OR (b.calculated = c.observed_minor
        AND c.original_difference_minor <> 0
        AND sign(public.mvp_expense_contribution(c.id, t.id)) = -sign(c.original_difference_minor)))
    FROM public.mvp_balance_checks c
    JOIN public.mvp_accounts a ON (a.user_id, a.account_id) = (c.user_id, c.account_id)
    JOIN public.mvp_effective_movements t ON (t.user_id, t.account_id) = (c.user_id, c.account_id) AND t.id = movement_id
    CROSS JOIN LATERAL (
      SELECT public.mvp_balance_at(a.user_id, a.account_id, a.base_minor, a.coverage_start, c.reference_at) AS calculated
    ) b
    WHERE c.id = observation_id
  ), false)
$$;

CREATE FUNCTION public.guard_mvp_attribution_version() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active public.mvp_accounts%ROWTYPE;
  association public.mvp_expense_recoveries%ROWTYPE;
  prior_action text;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'Attribution decisions are immutable' USING ERRCODE = '23514';
  END IF;
  SELECT * INTO STRICT active FROM public.mvp_accounts
    WHERE user_id = NEW.user_id AND account_id = NEW.account_id FOR NO KEY UPDATE;
  SELECT * INTO STRICT association FROM public.mvp_expense_recoveries
    WHERE user_id = NEW.user_id AND account_id = NEW.account_id AND id = NEW.recovery_id;
  SELECT v.action INTO prior_action FROM public.mvp_attribution_versions v
    WHERE v.recovery_id = association.id ORDER BY v.revision DESC LIMIT 1;
  IF NEW.revision - 1 <> active.revision OR
     (NEW.action = 'restore_attribution') IS DISTINCT FROM
     COALESCE(prior_action = 'withdraw_attribution', false) THEN
    RAISE EXCEPTION 'Attribution state has changed'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_attribution_state_changed';
  END IF;
  IF NEW.action = 'restore_attribution' THEN
    IF NOT public.mvp_recovery_can_link_at_cut(association.check_id, association.transaction_id)
       OR NEW.evidence = association.evidence
       OR EXISTS (SELECT 1 FROM public.mvp_attribution_versions v WHERE v.recovery_id = association.id AND v.evidence = NEW.evidence)
    THEN
      RAISE EXCEPTION 'Attribution requires current eligibility and fresh evidence'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_attribution_ineligible';
    END IF;
  END IF;
  NEW.created_at := statement_timestamp();
  UPDATE public.mvp_accounts SET revision = NEW.revision WHERE user_id = NEW.user_id AND account_id = NEW.account_id;
  RETURN NEW;
END;
$$;

CREATE TRIGGER guard_mvp_attribution_version
  BEFORE INSERT OR UPDATE OR DELETE ON public.mvp_attribution_versions
  FOR EACH ROW EXECUTE FUNCTION public.guard_mvp_attribution_version();

CREATE FUNCTION public.require_mvp_attribution_receipt() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM public.idempotency_keys k WHERE k.user_id = NEW.user_id AND k.idempotency_key = NEW.write_key
      AND k.response @> jsonb_build_object('id', NEW.id, 'accountId', NEW.account_id,
        'authorId', NEW.user_id, 'action', NEW.action, 'reason', NEW.reason,
        'recoveryId', NEW.recovery_id, 'revision', NEW.revision::text)
  ) THEN
    RAISE EXCEPTION 'Attribution version requires its canonical receipt' USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER mvp_attribution_receipt AFTER INSERT ON public.mvp_attribution_versions
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.require_mvp_attribution_receipt();

CREATE OR REPLACE FUNCTION public.mvp_recovery_delta(check_id uuid, original_revision bigint)
RETURNS numeric LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT COALESCE(sum(public.mvp_expense_contribution(r.check_id, r.transaction_id)), 0)
  FROM public.mvp_expense_recoveries r
  JOIN public.mvp_balance_checks c ON c.id = r.check_id AND c.mvp_revision = original_revision
  WHERE r.check_id = mvp_recovery_delta.check_id AND COALESCE((
    SELECT event.action <> 'withdraw_attribution' FROM public.mvp_attribution_versions event
    WHERE event.recovery_id = r.id ORDER BY event.revision DESC LIMIT 1
  ), true)
$$;

CREATE OR REPLACE FUNCTION public.write_mvp_expense_recovery()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  active public.mvp_accounts%ROWTYPE;
  movement public.mvp_effective_movements%ROWTYPE;
  observation public.mvp_balance_checks%ROWTYPE;
  prior_difference numeric;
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
  IF public.mvp_cut_needs_occurrence_time(NEW.user_id, NEW.account_id, observation.reference_at) THEN
    RAISE EXCEPTION 'Recovery cut requires a more precise movement occurrence'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_cut_requires_time';
  END IF;

  IF NEW.action = 'create' THEN
    IF movement.mvp_recovery_id IS DISTINCT FROM NEW.id
       OR movement.mvp_revision IS DISTINCT FROM NEW.mvp_revision
       OR movement.mvp_write_key IS DISTINCT FROM NEW.mvp_write_key
       OR NEW.mvp_revision <> active.revision THEN
      RAISE EXCEPTION 'Recovery requires a movement created by this operation'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_recovery_requires_movement';
    END IF;
    prior_difference := public.mvp_balance_at(
      active.user_id, active.account_id, active.base_minor, active.coverage_start, observation.reference_at
    ) - observation.observed_minor
      - public.mvp_movement_effect(
        movement.type, movement.amount_minor, movement.occurred_at, movement.latest_occurrence_at,
        active.coverage_start, observation.reference_at, movement.invalidated
      );
    IF prior_difference IS NULL OR prior_difference = 0 THEN
      RAISE EXCEPTION 'A distinct expense requires a calculable nonzero difference before the operation'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_recovery_divergence_required';
    END IF;
  ELSE
    IF NOT public.mvp_recovery_can_link_at_cut(observation.id, movement.id) THEN
      RAISE EXCEPTION 'Movement is not eligible at the recovery cut'
        USING ERRCODE = '23514', CONSTRAINT = 'mvp_recovery_movement_ineligible';
    END IF;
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

UPDATE public.lenver_schema_version
SET version = '20261130_v4_attribution', recorded_at = statement_timestamp()
WHERE singleton;

COMMIT;
