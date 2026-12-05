BEGIN;

SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF (SELECT version FROM public.lenver_schema_version WHERE singleton)
      IS DISTINCT FROM '20261130_v4_attribution' THEN
    RAISE EXCEPTION 'Expected attribution schema before resolution history';
  END IF;
END;
$$;

CREATE TABLE public.mvp_check_resolution_events (
  user_id uuid NOT NULL,
  account_id uuid NOT NULL,
  check_id uuid NOT NULL REFERENCES public.mvp_balance_checks (id),
  revision bigint NOT NULL CHECK (revision > 1),
  status text NOT NULL CHECK (status IN ('open', 'partially_explained', 'coincident', 'resolved', 'unavailable')),
  resolution_status text NOT NULL CHECK (resolution_status IN (
    'open', 'partially_explained', 'coincident', 'resolved', 'unavailable',
    'reopened', 'after_numerical_match'
  )),
  PRIMARY KEY (account_id, check_id, revision),
  FOREIGN KEY (user_id, account_id) REFERENCES public.mvp_accounts (user_id, account_id)
);

CREATE TABLE public.mvp_check_resolution_state (
  user_id uuid NOT NULL,
  account_id uuid NOT NULL,
  check_id uuid NOT NULL REFERENCES public.mvp_balance_checks (id),
  history_complete boolean NOT NULL,
  last_revision bigint NOT NULL CHECK (last_revision > 1),
  status text NOT NULL CHECK (status IN ('open', 'partially_explained', 'coincident', 'resolved', 'unavailable')),
  resolution_status text NOT NULL CHECK (resolution_status IN (
    'open', 'partially_explained', 'coincident', 'resolved', 'unavailable',
    'reopened', 'after_numerical_match'
  )),
  PRIMARY KEY (account_id, check_id),
  FOREIGN KEY (user_id, account_id) REFERENCES public.mvp_accounts (user_id, account_id)
);

CREATE INDEX mvp_check_resolution_events_latest
  ON public.mvp_check_resolution_events (check_id, revision DESC);

INSERT INTO public.mvp_check_resolution_state (
  user_id, account_id, check_id, history_complete, last_revision, status, resolution_status
)
SELECT c.user_id, c.account_id, c.id, resolution.status IN ('resolved', 'coincident'),
  a.revision, resolution.status, resolution.status
FROM public.mvp_balance_checks c
JOIN public.mvp_accounts a ON (a.user_id, a.account_id) = (c.user_id, c.account_id)
CROSS JOIN LATERAL (
  SELECT CASE WHEN NOT a.base_suspended THEN
    public.mvp_balance_at(a.user_id, a.account_id, a.base_minor, a.coverage_start, c.reference_at)
  END AS balance
) projection
CROSS JOIN LATERAL (
  SELECT CASE WHEN a.base_suspended OR c.reference_at < a.coverage_start OR projection.balance IS NULL
    THEN 'unavailable'
    ELSE public.mvp_recovery_status(c.original_difference_minor,
      projection.balance - c.observed_minor,
      public.mvp_recovery_delta(c.id, c.mvp_revision)) END AS status
) resolution;

INSERT INTO public.mvp_check_resolution_events (
  user_id, account_id, check_id, revision, status, resolution_status
)
SELECT s.user_id, s.account_id, s.check_id, s.last_revision, s.status, s.resolution_status
FROM public.mvp_check_resolution_state s;

CREATE FUNCTION public.track_mvp_check_resolution() RETURNS trigger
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

REVOKE ALL ON FUNCTION public.track_mvp_check_resolution() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER mvp_check_resolution_tracking
AFTER UPDATE OF revision ON public.mvp_accounts
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
EXECUTE FUNCTION public.track_mvp_check_resolution();

CREATE FUNCTION public.mvp_recovery_episode_status(observation_id uuid, current_revision bigint, current_status text)
RETURNS text LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT CASE WHEN s.history_complete AND s.last_revision = current_revision
      AND current_status IN ('open', 'partially_explained')
    THEN s.resolution_status ELSE current_status END
  FROM public.mvp_check_resolution_state s
  WHERE s.check_id = observation_id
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
  IF NEW.action IN ('correct_base', 'suspend_base') THEN
    RAISE EXCEPTION 'Base changes require approved contextual reauthentication'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_base_reauthentication_required';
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

CREATE OR REPLACE FUNCTION public.guard_mvp_base_update()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF (NEW.user_id, NEW.account_id, NEW.currency, NEW.reference_zone)
       IS DISTINCT FROM (OLD.user_id, OLD.account_id, OLD.currency, OLD.reference_zone) THEN
    RAISE EXCEPTION 'Account identity and reference zone are immutable'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_account_identity_immutable';
  END IF;
  IF NEW.revision < OLD.revision
     OR (NEW.revision > OLD.revision
         AND NEW.revision::numeric <> OLD.revision::numeric + 1) THEN
    RAISE EXCEPTION 'Account revision must advance one step at a time'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_account_revision_monotonic';
  END IF;
  IF (NEW.base_minor, NEW.coverage_start, NEW.confirmed_at, NEW.base_suspended)
       IS DISTINCT FROM (OLD.base_minor, OLD.coverage_start, OLD.confirmed_at, OLD.base_suspended) THEN
    RAISE EXCEPTION 'Base changes require approved contextual reauthentication'
      USING ERRCODE = '23514', CONSTRAINT = 'mvp_base_reauthentication_required';
  END IF;
  RETURN NEW;
END;
$$;

UPDATE public.lenver_schema_version
SET version = '20261130_v4_contextual_reauth_guard', recorded_at = statement_timestamp()
WHERE singleton;

COMMIT;
