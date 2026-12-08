-- Historical db.sql schema/protocol: one canonical receipt and one linked recovery.
-- This fixture deliberately writes no mvp_write_intents row or signed J/K event.
WITH next_revision AS (
  SELECT user_id, revision + 1 AS revision
  FROM public.mvp_accounts
  WHERE user_id = $2::pg_catalog.uuid
    AND account_id = $3::pg_catalog.uuid
    AND revision = $10::pg_catalog.int8
), legacy_receipt AS (
  INSERT INTO public.idempotency_keys
    (id, user_id, idempotency_key, request_hash, response)
  SELECT $1::pg_catalog.uuid, next_revision.user_id, $4::pg_catalog.uuid, $5::pg_catalog.text,
    jsonb_build_object(
      'id', $1::pg_catalog.uuid,
      'accountId', $3::pg_catalog.uuid,
      'checkId', $6::pg_catalog.uuid,
      'authorId', $2::pg_catalog.uuid,
      'action', 'link',
      'transactionId', $7::pg_catalog.uuid,
      'revision', next_revision.revision::pg_catalog.text,
      'createdAt', to_char(statement_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
    )
  FROM next_revision
  RETURNING user_id, idempotency_key, response
), legacy_recovery AS (
  INSERT INTO public.mvp_expense_recoveries
    (id, user_id, account_id, check_id, transaction_id, action, declaration, evidence,
     external_source, external_reference, created_at, mvp_revision, mvp_write_key)
  SELECT $1::pg_catalog.uuid, next_revision.user_id, $3::pg_catalog.uuid, $6::pg_catalog.uuid,
    $7::pg_catalog.uuid, 'link', $8::pg_catalog.jsonb, $9::pg_catalog.text,
    NULL, NULL, statement_timestamp(), next_revision.revision, legacy_receipt.idempotency_key
  FROM next_revision
  JOIN legacy_receipt USING (user_id)
  RETURNING id
)
SELECT legacy_receipt.response
FROM legacy_receipt
JOIN legacy_recovery ON legacy_recovery.id = $1::pg_catalog.uuid;
