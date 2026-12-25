// Evaluated under the holder lock in both preview and confirmation.
export const ofxPlanSql = `
WITH account AS (
  SELECT * FROM public.mvp_accounts WHERE user_id = $1 AND account_id = $2
), input AS (
  SELECT * FROM jsonb_to_recordset($3::jsonb) AS r(
    row integer, identity text, fingerprint text, type text, "amountMinor" text,
    description text, day date, instant timestamptz
  )
), lines AS (
  SELECT r.*, a.user_id, a.account_id, a.coverage_start, a.reference_zone,
    COALESCE(r.day, (r.instant AT TIME ZONE a.reference_zone)::date) AS civil_day,
    COALESCE(r.instant, public.mvp_civil_day_start(r.day, a.reference_zone)) AS first,
    COALESCE(r.instant, public.mvp_civil_day_start(r.day + 1, a.reference_zone)
      - interval '1 microsecond') AS last
  FROM account a CROSS JOIN input r
)
SELECT l.row, l.type, l."amountMinor", l.description,
  l.civil_day::text AS day,
  CASE WHEN l.instant IS NOT NULL THEN public.lenver_receipt_timestamp(l.instant) END AS instant,
  CASE
    WHEN known.fingerprint <> l.fingerprint THEN 'identity_conflict'
    WHEN known.movement_id IS NOT NULL THEN 'already_registered'
    WHEN l.type IS NULL THEN 'unsupported_movement'
    WHEN l.first IS NULL OR l.last < l.first THEN 'insufficient_precision'
    WHEN l.last < l.coverage_start THEN 'before_coverage'
    WHEN l.first > statement_timestamp() THEN 'future_occurrence'
    WHEN l.first < l.coverage_start OR l.last > statement_timestamp() THEN 'insufficient_precision'
    WHEN l.day IS NOT NULL AND EXISTS (
      SELECT FROM public.mvp_balance_checks c WHERE c.user_id = l.user_id
        AND c.account_id = l.account_id AND c.reference_at >= l.first AND c.reference_at < l.last
    ) THEN 'insufficient_precision'
    WHEN jsonb_array_length(matches.items) > 20 THEN 'too_many_candidates'
  END AS reason,
  matches.items AS candidates
FROM lines l
LEFT JOIN public.mvp_ofx_identities known
  ON known.user_id = l.user_id AND known.account_id = l.account_id AND known.identity = l.identity
CROSS JOIN LATERAL (
  SELECT COALESCE(jsonb_agg(to_jsonb(match) ORDER BY match.id), '[]'::jsonb) AS items
  FROM (
    SELECT t.id, t.description, t.amount_minor::text AS "amountMinor",
      CASE WHEN t.occurrence_day IS NULL THEN public.lenver_receipt_timestamp(t.occurred_at) END AS "occurredAt",
      t.occurrence_day::text AS day
    FROM public.mvp_effective_movements t
    JOIN public.transactions original ON original.id = t.id AND original.user_id = t.user_id
    WHERE known.movement_id IS NULL AND NOT t.invalidated
      AND original.mvp_recovery_id IS NULL AND original.mvp_ofx_batch_key IS NULL
      AND t.user_id = l.user_id AND t.account_id = l.account_id AND t.type::text = l.type
      AND t.amount_minor::text = l."amountMinor"
      AND t.occurred_at >= l.coverage_start
      AND COALESCE(t.latest_occurrence_at, t.occurred_at) <= statement_timestamp()
      AND COALESCE(t.occurrence_day, (t.occurred_at AT TIME ZONE l.reference_zone)::date) = l.civil_day
      AND NOT EXISTS (
        SELECT FROM public.mvp_ofx_identities i
        WHERE i.user_id = t.user_id AND i.account_id = t.account_id AND i.movement_id = t.id
      )
    ORDER BY t.id
    LIMIT 21
  ) match
) matches
ORDER BY l.row`;
