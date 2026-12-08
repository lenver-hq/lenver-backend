-- Staging runtime grant matrix for a disposable PostgreSQL cluster.
BEGIN;
SET LOCAL search_path = pg_catalog, public;
CREATE ROLE lenver_v1_test_runtime LOGIN NOINHERIT NOSUPERUSER NOCREATEDB
  NOCREATEROLE NOREPLICATION NOBYPASSRLS;
DO $$
BEGIN
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO lenver_v1_test_runtime', current_database());
END
$$;
GRANT USAGE ON SCHEMA public TO lenver_v1_test_runtime;

GRANT SELECT ON categories, lenver_schema_version, mvp_effective_movements,
  mvp_check_resolution_state, mvp_check_resolution_events
  TO lenver_v1_test_runtime;
GRANT SELECT, INSERT ON users, accounts, auth_identities, refresh_sessions,
  transactions, idempotency_keys, mvp_accounts, mvp_balance_checks,
  mvp_expense_recoveries, mvp_movement_versions, mvp_check_replacements,
  mvp_base_versions, mvp_attribution_versions, identity_method_receipts TO lenver_v1_test_runtime;
GRANT SELECT, INSERT, DELETE ON identity_email_proofs, identity_password_changes
  TO lenver_v1_test_runtime;

GRANT UPDATE (email, password_hash, email_verified_at) ON users TO lenver_v1_test_runtime;
GRANT UPDATE (name) ON accounts TO lenver_v1_test_runtime;
GRANT UPDATE (created_at) ON idempotency_keys TO lenver_v1_test_runtime;
GRANT UPDATE (provider_email, is_private_email, provider_refresh_token_ciphertext,
              last_provider_validation_at, revoked_at, unlinked_at)
  ON auth_identities TO lenver_v1_test_runtime;
GRANT UPDATE (revoked_at) ON refresh_sessions TO lenver_v1_test_runtime;
GRANT UPDATE (revision, base_minor, coverage_start, confirmed_at, base_suspended)
  ON mvp_accounts TO lenver_v1_test_runtime;
GRANT UPDATE (email, proof_hash, family_id, expires_at, consumed_at, attempts)
  ON identity_email_proofs TO lenver_v1_test_runtime;
GRANT UPDATE (committed_at) ON identity_password_changes TO lenver_v1_test_runtime;

GRANT EXECUTE ON FUNCTION guard_mvp_attribution_version, require_mvp_attribution_receipt,
  mvp_recovery_can_link_at_cut, mvp_expense_contribution, assert_user_has_auth_method, mvp_balance_at,
  mvp_civil_day_start, mvp_coverage_ambiguities, mvp_cut_needs_occurrence_time,
  mvp_movement_effect, mvp_recovery_delta, mvp_recovery_status,
  mvp_recovery_episode_status
  TO lenver_v1_test_runtime;
COMMIT;
