#!/bin/bash
set -euo pipefail
umask 077

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
BACKEND_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
IOS_DIR=$(cd "$BACKEND_DIR/../ios" && pwd)
STATE_DIR="$BACKEND_DIR/.device-development"
ENV_FILE="$BACKEND_DIR/.env.device-development"
IOS_LOCAL_CONFIG="$IOS_DIR/DeviceDevelopment.local.xcconfig"
COMPOSE_FILE="$BACKEND_DIR/docker-compose.device-development.yml"
COMPOSE_PROJECT=lenver-candidate-device-development
DB_PORT=55433
API_PORT=3444

fail() {
  printf '%s\n' "$1" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage:
  bash scripts/device-development.sh prepare <private-lan-ipv4>
  bash scripts/device-development.sh reissue <private-lan-ipv4>
  bash scripts/device-development.sh start
  bash scripts/device-development.sh stop

prepare creates isolated local credentials and an app-scoped TLS CA.
reissue replaces only the server certificate and local API address.
start runs the isolated database and foreground HTTPS API.
stop stops the dedicated database container and keeps its synthetic volume.
EOF
}

private_ipv4() {
  local address=$1 first second third fourth octet
  [[ $address =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  IFS=. read -r first second third fourth <<< "$address"
  for octet in "$first" "$second" "$third" "$fourth"; do
    [[ $octet =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
    ((10#$octet <= 255)) || return 1
  done
  ((
    10#$first == 10 ||
    (10#$first == 172 && 10#$second >= 16 && 10#$second <= 31) ||
    (10#$first == 192 && 10#$second == 168)
  ))
}

load_environment() {
  [[ -f $ENV_FILE && ! -L $ENV_FILE ]] || fail "Run prepare before this command."
  [[ $(stat -f '%Lp' "$ENV_FILE") == 600 ]] || fail "The local environment file must have mode 600."
  while IFS='=' read -r name value || [[ -n $name ]]; do
    case "$name" in
      POSTGRES_DB|POSTGRES_USER|POSTGRES_PASSWORD|LENVER_DEVICE_DEVELOPMENT_DB_PORT|DATABASE_URL|JWT_ACCESS_SECRET|JWT_ISSUER|JWT_AUDIENCE|LENVER_DEVICE_DEVELOPMENT_BIND_ADDRESS|LENVER_DEVICE_DEVELOPMENT_API_BASE_URL) ;;
      *) fail "Invalid local environment file." ;;
    esac
    export "$name=$value"
  done < "$ENV_FILE"
  [[ ${POSTGRES_USER:-} == lenver_device_development &&
     ${POSTGRES_DB:-} == lenver_device_development &&
     ${POSTGRES_PASSWORD:-} =~ ^[a-f0-9]{48}$ &&
     ${JWT_ACCESS_SECRET:-} =~ ^[a-f0-9]{96}$ &&
     ${JWT_ISSUER:-} == lenver-device-development &&
     ${JWT_AUDIENCE:-} == lenver-device-development-ios &&
     ${LENVER_DEVICE_DEVELOPMENT_DB_PORT:-} == "$DB_PORT" &&
     ${DATABASE_URL:-} == "postgresql://lenver_device_development:$POSTGRES_PASSWORD@127.0.0.1:$DB_PORT/lenver_device_development" ]] ||
    fail "Invalid dedicated database or JWT configuration."
  private_ipv4 "${LENVER_DEVICE_DEVELOPMENT_BIND_ADDRESS:-}" || fail "Invalid private LAN address."
}

require_local_docker() {
  if [[ -n ${DOCKER_CONTEXT:-} || -z ${DOCKER_HOST:-} ]]; then
    DOCKER_LOCAL_ENDPOINT=$(docker context inspect "$(docker context show)" --format '{{.Endpoints.docker.Host}}')
  else
    DOCKER_LOCAL_ENDPOINT=$DOCKER_HOST
  fi
  [[ $DOCKER_LOCAL_ENDPOINT == unix:///* && -S ${DOCKER_LOCAL_ENDPOINT#unix://} ]] ||
    fail "DeviceDevelopment requires a local Docker Unix socket."
}

compose() {
  env -u DOCKER_CONTEXT -u DOCKER_HOST docker --host "$DOCKER_LOCAL_ENDPOINT" compose \
    --project-name "$COMPOSE_PROJECT" --env-file "$ENV_FILE" -f "$COMPOSE_FILE" "$@"
}

write_local_configuration() {
  local address=$1 anchor
  anchor=$(openssl x509 -in "$STATE_DIR/ca.pem" -outform DER | openssl base64 -A | tr '/+' '_-')
  {
    printf 'LENVER_DEVICE_DEVELOPMENT_API_HOST_PORT = %s:%s\n' "$address" "$API_PORT"
    printf 'LENVER_DEVICE_DEVELOPMENT_CA = %s\n' "$anchor"
  } > "$IOS_LOCAL_CONFIG"
}

write_environment() {
  local address=$1
  cat > "$ENV_FILE" <<EOF
POSTGRES_DB=lenver_device_development
POSTGRES_USER=lenver_device_development
POSTGRES_PASSWORD=$POSTGRES_PASSWORD
LENVER_DEVICE_DEVELOPMENT_DB_PORT=$DB_PORT
DATABASE_URL=postgresql://lenver_device_development:$POSTGRES_PASSWORD@127.0.0.1:$DB_PORT/lenver_device_development
JWT_ACCESS_SECRET=$JWT_ACCESS_SECRET
JWT_ISSUER=lenver-device-development
JWT_AUDIENCE=lenver-device-development-ios
LENVER_DEVICE_DEVELOPMENT_BIND_ADDRESS=$address
LENVER_DEVICE_DEVELOPMENT_API_BASE_URL=https://$address:$API_PORT
EOF
  chmod 600 "$ENV_FILE"
}

issue_server_certificate() {
  local address=$1 key_file=$2 cert_file=$3 csr_file=$4 ext_file=$5
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$key_file" >/dev/null 2>&1
  openssl req -new -key "$key_file" -subj "/CN=$address" -out "$csr_file" >/dev/null 2>&1
  cat > "$ext_file" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:$address
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
  openssl x509 -req -in "$csr_file" -CA "$STATE_DIR/ca.pem" -CAkey "$STATE_DIR/ca-key.pem" \
    -CAserial "$STATE_DIR/ca.srl" -CAcreateserial -out "$cert_file" -days 90 -sha256 -extfile "$ext_file" \
    >/dev/null 2>&1
  chmod 600 "$key_file" "$cert_file"
  openssl verify -CAfile "$STATE_DIR/ca.pem" -purpose sslserver -verify_ip "$address" "$cert_file" >/dev/null
}

prepare() {
  [[ $# == 1 ]] || fail "Provide the Mac's private LAN IPv4 address."
  local address=$1
  private_ipv4 "$address" || fail "Use an RFC 1918 private IPv4 address from the Mac's local network."
  [[ ! -e $STATE_DIR && ! -e $ENV_FILE && ! -e $IOS_LOCAL_CONFIG ]] ||
    fail "Local DeviceDevelopment files already exist; refusing to replace them."

  umask 077
  mkdir -m 700 "$STATE_DIR"
  mkdir -m 700 "$STATE_DIR/mailbox"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$STATE_DIR/ca-key.pem" >/dev/null 2>&1
  openssl req -x509 -new -key "$STATE_DIR/ca-key.pem" -sha256 -days 730 \
    -subj "/CN=Lenver DeviceDevelopment Local CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -out "$STATE_DIR/ca.pem" >/dev/null 2>&1
  chmod 600 "$STATE_DIR/ca-key.pem" "$STATE_DIR/ca.pem"
  issue_server_certificate "$address" "$STATE_DIR/server-key.pem" "$STATE_DIR/server.pem" \
    "$STATE_DIR/server.csr" "$STATE_DIR/server.ext"

  POSTGRES_PASSWORD=$(openssl rand -hex 24)
  JWT_ACCESS_SECRET=$(openssl rand -hex 48)
  write_environment "$address"
  write_local_configuration "$address"
  printf 'Prepared local DeviceDevelopment for https://%s:%s. No certificate was installed on the device.\n' "$address" "$API_PORT"
}

reissue() {
  [[ $# == 1 ]] || fail "Provide the Mac's new private LAN IPv4 address."
  local address=$1
  private_ipv4 "$address" || fail "Use an RFC 1918 private IPv4 address from the Mac's local network."
  load_environment
  [[ -f $STATE_DIR/ca-key.pem && -f $STATE_DIR/ca.pem ]] || fail "The local DeviceDevelopment CA is missing."
  issue_server_certificate "$address" "$STATE_DIR/server-key.next.pem" "$STATE_DIR/server.next.pem" \
    "$STATE_DIR/server.csr.next" "$STATE_DIR/server.ext.next"
  mv -f "$STATE_DIR/server-key.next.pem" "$STATE_DIR/server-key.pem"
  mv -f "$STATE_DIR/server.next.pem" "$STATE_DIR/server.pem"
  rm -f "$STATE_DIR/server.csr.next" "$STATE_DIR/server.ext.next"
  write_environment "$address"
  write_local_configuration "$address"
  printf 'Reissued the local TLS certificate for https://%s:%s. Rebuild DeviceDevelopment in Xcode.\n' "$address" "$API_PORT"
}

device_psql() {
  compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"
}

device_actor() {
  local role=$1 password=$2
  device_psql >/dev/null <<SQL
BEGIN;
SELECT pg_advisory_xact_lock(pg_catalog.hashtext('lenver.device-development.provision'));
SELECT 'CREATE ROLE lenver_device_$role LOGIN'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'lenver_device_$role')
\gexec
GRANT lenver_$role TO lenver_device_$role;
COMMIT;
SQL
  printf '%s\n%s\n' "$password" "$password" |
    device_psql -c "\\password lenver_device_$role" >/dev/null 2>&1 ||
    fail "Could not provision the dedicated local database login."
}

start() {
  require_local_docker
  load_environment
  [[ -f $STATE_DIR/server.pem && -f $STATE_DIR/server-key.pem && -f $IOS_LOCAL_CONFIG ]] ||
    fail "Local TLS files are missing; run prepare first."
  [[ -x $BACKEND_DIR/node_modules/.bin/nest ]] || fail "Run npm ci in the candidate backend first."
  [[ $(stat -f '%Lp' "$STATE_DIR") == 700 && $(stat -f '%Lp' "$STATE_DIR/mailbox") == 700 ]] ||
    fail "The private local state and mailbox directories must have mode 700."

  compose up --detach --wait postgres
  local marker table_count schema_version recovery_schema_complete
  marker=$(device_psql -Atqc "SELECT to_regclass('public.lenver_schema_version') IS NOT NULL")
  if [[ $marker != t ]]; then
    table_count=$(device_psql -Atqc \
      "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')")
    [[ $table_count == 0 ]] || fail "Refusing to initialize a non-empty database without a schema marker."
    # One transaction keeps a failed bootstrap from leaving a partial V6B schema.
    {
      printf 'BEGIN;\n'
      sed -E '/^[[:space:]]*(BEGIN|COMMIT);[[:space:]]*$/d' "$BACKEND_DIR/db.sql"
      for migration in \
        migrations/20261202_er03_p04.sql \
        migrations/20261202_er03_p05.sql \
        migrations/20261203_v44b_durable_intents.sql \
        migrations/20261205_v5_legacy_writer_fence.sql \
        migrations/20261205_v6a_coordinated_deletion.sql \
        migrations/20261206_v6b_recovery_provenance.sql \
        migrations/20261206_v6b_identity_suppression_read.sql \
        migrations/20261206_v6b_replay_account_creation.sql \
        migrations/20261206_v6b_identity_method_witness.sql \
        migrations/20261206_v6b_deletion_proof_witness.sql \
        migrations/20261206_v6b_deletion_acceptance_witness.sql \
        migrations/20261207_v6b_deletion_worker_recovery.sql \
        migrations/20261207_v6b_financial_writer_barrier.sql \
        migrations/20261207_v6b_contextual_writer_barrier.sql \
        migrations/20261207_v6b_local_writer_hardening.sql \
        migrations/20261207_v6b_finance_sql_boundary.sql \
        migrations/20261207_v6b_identity_sql_boundary.sql \
        migrations/20261217_v6b_recovery_epoch.sql \
        migrations/20261217_v6b_recovery_reopen.sql \
        migrations/20261225_mvp_ofx_imports.sql \
        ; do
        # Each source file has its own transaction delimiters.
        sed -E '/^[[:space:]]*(BEGIN|COMMIT);[[:space:]]*$/d' "$BACKEND_DIR/$migration"
      done
      printf 'COMMIT;\n'
    } | device_psql >/dev/null
  fi
  schema_version=$(device_psql -Atqc 'SELECT version FROM public.lenver_schema_version WHERE singleton')
  [[ $schema_version == 20261205_v6a_coordinated_deletion ]] ||
    fail "The isolated database has a different schema version."
  recovery_schema_complete=$(device_psql -Atqc "
    SELECT to_regclass('public.recovery_epoch_projection') IS NOT NULL
      AND to_regclass('public.recovery_blocked_holders') IS NOT NULL
      AND to_regprocedure('public.bind_recovery_epoch(text,text,text,text)') IS NOT NULL
      AND to_regprocedure('public.current_bound_recovery_epoch()') IS NOT NULL
      AND to_regprocedure('public.require_recovery_epoch()') IS NOT NULL
      AND to_regprocedure('public.stamp_session_recovery_epoch()') IS NOT NULL
      AND to_regprocedure('public.reapply_recovery_epoch(bigint,text,text,text,jsonb,uuid[],uuid[])') IS NOT NULL
      AND to_regprocedure('public.release_recovery_marker(text,text,text,text,text)') IS NOT NULL
      AND to_regprocedure('public.recovery_marker_released(text,text,text,text,text)') IS NOT NULL
      AND to_regprocedure('public.rearm_recovery_marker(text,text,text,text)') IS NOT NULL
      AND to_regprocedure('public.invalidate_recovery_release()') IS NOT NULL
      AND EXISTS (SELECT FROM pg_attribute WHERE attrelid = to_regclass('public.recovery_epoch_projection')
        AND attname = 'release_digest' AND NOT attisdropped)
      AND EXISTS (SELECT FROM pg_trigger WHERE tgrelid = to_regclass('public.recovery_epoch_projection')
        AND tgname = 'invalidate_recovery_release' AND NOT tgisinternal)
      AND EXISTS (SELECT FROM pg_roles WHERE rolname = 'lenver_recovery_release_operator' AND NOT rolcanlogin)
      AND EXISTS (SELECT FROM pg_attribute WHERE attrelid = to_regclass('public.refresh_sessions')
        AND attname = 'authority_epoch' AND NOT attisdropped)
  ")
  [[ $recovery_schema_complete == t ]] ||
    fail "The isolated database is missing the complete V6B recovery schema."
  [[ $(device_psql -Atqc "SELECT count(*) FROM pg_proc WHERE pronamespace = 'public'::regnamespace AND proname = 'apply_attested_identity_command'") == 1 ]] ||
    fail "The isolated database does not have the candidate V6B identity boundary."

  local role password
  local database_address="127.0.0.1:$DB_PORT/$POSTGRES_DB"
  for role in finance identity proof_issuer; do
    password=$(printf '%s:%s' "$role" "$POSTGRES_PASSWORD" | openssl dgst -sha256 -r)
    password=${password%% *}
    [[ $password =~ ^[a-f0-9]{64}$ ]] || fail "Could not derive dedicated local database credentials."
    device_actor "$role" "$password"
    case "$role" in
      finance) export DATABASE_URL="postgresql://lenver_device_finance:$password@$database_address" ;;
      identity) export IDENTITY_DATABASE_URL="postgresql://lenver_device_identity:$password@$database_address" ;;
      proof_issuer) export PROOF_ISSUER_DATABASE_URL="postgresql://lenver_device_proof_issuer:$password@$database_address" ;;
    esac
  done
  unset POSTGRES_PASSWORD POSTGRES_USER POSTGRES_DB

  unset LENVER_APPLE_ENVIRONMENT APPLE_CLIENT_ID APPLE_TEAM_ID APPLE_KEY_ID APPLE_PRIVATE_KEY_P8 APPLE_REFRESH_TOKEN_ENCRYPTION_KEY RESEND_API_KEY LENVER_IDENTITY_MAIL_FROM
  export NODE_ENV=development
  export PORT=$API_PORT
  export LENVER_DEVICE_DEVELOPMENT=1
  export LENVER_LOCAL_EMAIL_MAILBOX="$STATE_DIR/mailbox"
  export LENVER_DEVICE_DEVELOPMENT_TLS_CERT_FILE="$STATE_DIR/server.pem"
  export LENVER_DEVICE_DEVELOPMENT_TLS_KEY_FILE="$STATE_DIR/server-key.pem"
  cd "$BACKEND_DIR"
  npm run build
  printf 'Starting the HTTPS API on %s:%s; press Ctrl+C to stop it.\n' "$LENVER_DEVICE_DEVELOPMENT_BIND_ADDRESS" "$API_PORT"
  exec env -i PATH="$PATH" NODE_ENV="$NODE_ENV" PORT="$PORT" \
    DATABASE_URL="$DATABASE_URL" IDENTITY_DATABASE_URL="$IDENTITY_DATABASE_URL" \
    PROOF_ISSUER_DATABASE_URL="$PROOF_ISSUER_DATABASE_URL" \
    JWT_ACCESS_SECRET="$JWT_ACCESS_SECRET" JWT_ISSUER="$JWT_ISSUER" JWT_AUDIENCE="$JWT_AUDIENCE" \
    LENVER_DEVICE_DEVELOPMENT=1 LENVER_LOCAL_EMAIL_MAILBOX="$LENVER_LOCAL_EMAIL_MAILBOX" \
    LENVER_DEVICE_DEVELOPMENT_BIND_ADDRESS="$LENVER_DEVICE_DEVELOPMENT_BIND_ADDRESS" \
    LENVER_DEVICE_DEVELOPMENT_TLS_CERT_FILE="$LENVER_DEVICE_DEVELOPMENT_TLS_CERT_FILE" \
    LENVER_DEVICE_DEVELOPMENT_TLS_KEY_FILE="$LENVER_DEVICE_DEVELOPMENT_TLS_KEY_FILE" \
    node dist/main
}

stop() {
  require_local_docker
  load_environment
  compose down --remove-orphans
  printf 'Stopped DeviceDevelopment containers; the isolated synthetic database volume is retained.\n'
}

[[ $# -gt 0 ]] || { usage; exit 2; }
command=$1
shift
case "$command" in
  prepare) prepare "$@" ;;
  reissue) reissue "$@" ;;
  start) start ;;
  stop) stop ;;
  help) usage ;;
  *) usage; exit 2 ;;
esac
