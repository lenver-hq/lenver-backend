CREATE ROLE fixture_finance LOGIN;
CREATE ROLE fixture_identity LOGIN;
CREATE ROLE fixture_proof_issuer LOGIN;
CREATE ROLE fixture_deletion_worker LOGIN;
GRANT lenver_finance TO fixture_finance WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;
GRANT lenver_identity TO fixture_identity WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;
GRANT lenver_proof_issuer TO fixture_proof_issuer WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;
GRANT lenver_deletion_worker TO fixture_deletion_worker WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;
GRANT CONNECT ON DATABASE p04_fixture TO fixture_finance, fixture_identity, fixture_proof_issuer, fixture_deletion_worker;
\ir assert-runtime.sql
