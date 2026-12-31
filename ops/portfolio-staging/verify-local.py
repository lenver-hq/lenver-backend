#!/usr/bin/env python3
"""Disposable PostgreSQL/TLS and HTTP regression for the portfolio profile.
No remote services or Apple credentials are used. Requires PostgreSQL 16+,
OpenSSL, Node 24 and the candidate build. All state lives in a new temp directory.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

BACKEND = Path(__file__).resolve().parents[2]


def run(args, *, env=None, data=None, label="command"):
    result = subprocess.run(args, input=data, text=True, capture_output=True, env=env)
    if result.returncode:
        # Never emit SQL or process arguments, which may contain fixture secrets.
        error = re.search(r"(?:ERROR|FATAL):\s*([^\n]+)", result.stderr)
        safe = re.search(r"Portfolio preparation failed at [a-z]+ \([A-Za-z0-9_]+\)\.", result.stderr)
        detail = (error.group(1)[:160] if error and label.startswith("migration ")
                  else safe.group(0) if safe else "failed")
        raise RuntimeError(f"{label}: {detail}")
    return result.stdout.strip()


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def key():
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")


def main():
    if not (BACKEND / "dist/main.js").exists():
        raise RuntimeError("Build the candidate first")
    with tempfile.TemporaryDirectory(prefix="lenver-portfolio-fixture-") as tmp:
        root = Path(tmp)
        dbport, apiport = port(), port()
        pgdata = root / "pg"
        cert, tlskey = root / "cert.pem", root / "tls.key"
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(tlskey), "-out", str(cert), "-days", "1",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
            label="fixture certificate")
        tlskey.chmod(0o600)
        run(["initdb", "-D", str(pgdata), "--auth-local=trust",
             "--auth-host=scram-sha-256", "--encoding=UTF8", "--username=fixture_root"],
            label="initdb")
        started = False
        server = None
        try:
            options = (f"-h 127.0.0.1 -p {dbport} -k {root} -c ssl=on "
                       f"-c ssl_cert_file={cert} -c ssl_key_file={tlskey}")
            run(["pg_ctl", "-D", str(pgdata), "-l", str(root / "pg.log"),
                 "-o", options, "-w", "start"], label="start fixture postgres")
            started = True

            def psql(sql=None, file=None, user="fixture_migrator", database="lenver_fixture",
                     prefix=None, label="sql"):
                args = ["psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-h", str(root),
                        "-p", str(dbport), "-U", user, "-d", database]
                env = {**os.environ, "PGOPTIONS": "-c createrole_self_grant=set,inherit"}
                if prefix:
                    args += ["-c", prefix]
                if file:
                    args += ["-f", str(file)]
                return run(args, env=env, data=sql, label=label)

            migration_password = secrets.token_hex(24)
            psql(f"CREATE ROLE fixture_migrator LOGIN CREATEROLE CREATEDB PASSWORD '{migration_password}';",
                 user="fixture_root", database="postgres")
            psql("GRANT pg_monitor TO fixture_migrator WITH ADMIN OPTION;",
                 user="fixture_root", database="postgres")
            psql("CREATE DATABASE lenver_fixture OWNER fixture_migrator;",
                 user="fixture_root", database="postgres")
            psql(file=BACKEND / "db.sql", label="migration base")
            pin = psql(file=BACKEND / "ops/p04-managed/catalog-digest.sql")
            if not re.fullmatch(r"[a-f0-9]{64}", pin):
                raise RuntimeError("catalog pin")
            psql(file=BACKEND / "migrations/20261202_er03_p04.sql",
                 prefix=f"SET lenver_p04.approved_catalog_sha256='{pin}';",
                 label="migration P04")
            script = (BACKEND / "scripts/device-development.sh").read_text()
            block = script.split("for migration in", 1)[1].split("; do", 1)[0]
            migrations = re.findall(r"migrations/[\w.]+\.sql", block)
            migrations = [m for m in migrations if not m.endswith("20261202_er03_p04.sql")]
            migrations += ["migrations/20261231_apple_account_deletion_revocation.sql",
                           "migrations/20261231_portfolio_staging_journal.sql"]
            for migration in migrations:
                psql(file=BACKEND / migration, label="migration " + migration)
            psql(file=BACKEND / "ops/p04-managed/managed-close.sql", label="migration P04 close")

            passwords = {}
            roles = ["finance", "identity", "proof_issuer", "deletion_worker"]
            for role in roles:
                password = secrets.token_hex(24)
                passwords[role] = password
                psql(f"CREATE ROLE fixture_{role} LOGIN PASSWORD '{password}'; "
                     f"GRANT lenver_{role} TO fixture_{role} WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;")
            environment = psql("SELECT authority_id FROM public.lenver_environment WHERE singleton;")
            fingerprint = hashlib.sha256(json.dumps(
                ["127.0.0.1", str(dbport), "/lenver_fixture"], separators=(",", ":")).encode()).hexdigest()
            commit = "a" * 40
            service = "srv-fixture123"
            url = lambda user, password: (
                f"postgresql://{user}:{password}@127.0.0.1:{dbport}/lenver_fixture?sslmode=verify-full")
            env = {
                "PATH": os.environ["PATH"], "HOME": str(root),
                "NODE_EXTRA_CA_CERTS": str(cert),
                "NODE_ENV": "production", "PORT": str(apiport),
                "RENDER_SERVICE_ID": service, "RENDER_GIT_COMMIT": commit,
                "LENVER_PORTFOLIO_MODE": "postgres-v1",
                "LENVER_PORTFOLIO_SERVICE_ID": service, "LENVER_PORTFOLIO_COMMIT": commit,
                "LENVER_PORTFOLIO_PRODUCTION_SERVICE_ID": "srv-productionfixture",
                "LENVER_PORTFOLIO_LEGACY_SERVICE_ID": "srv-legacyfixture",
                "LENVER_PORTFOLIO_ENVIRONMENT_ID": environment,
                "LENVER_PORTFOLIO_TARGET_FINGERPRINT": fingerprint,
                "LENVER_PORTFOLIO_PRODUCTION_TARGET_FINGERPRINT": "b" * 64,
                "LENVER_PORTFOLIO_DATABASE_NAME": "lenver_fixture",
                "LENVER_PORTFOLIO_MIGRATION_URL": url("fixture_migrator", migration_password),
                "LENVER_PORTFOLIO_SERVICE_DRAINED": "YES",
                "LENVER_PORTFOLIO_FINANCIAL_KEY": key(),
                "LENVER_PORTFOLIO_DELETION_KEY": key(),
                "LENVER_PORTFOLIO_REFERENCE_KEY": key(),
                "LENVER_PORTFOLIO_JOURNAL_KEY": key(),
                "LENVER_APPLE_ENVIRONMENT": "staging", "LENVER_APPLE_DELETION_REVOCATION": "1",
                "APPLE_CLIENT_ID": "com.ferrari.lenver.staging",
                "APPLE_TEAM_ID": "ABCDEFGHIJ", "APPLE_KEY_ID": "KLMNOPQRST",
                "APPLE_REFRESH_TOKEN_ENCRYPTION_KEY": key(),
                "JWT_ACCESS_SECRET": key(), "JWT_ISSUER": "fixture", "JWT_AUDIENCE": "fixture",
                "RESEND_API_KEY": "fixture-only", "LENVER_IDENTITY_MAIL_FROM": "fixture@example.test",
                "FIXTURE_MAILBOX": str(root / "mailbox"),
            }
            apple = root / "apple-fixture.p8"
            run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                 "ec_paramgen_curve:P-256", "-out", str(apple)], label="fixture Apple key")
            apple.chmod(0o600)
            env["APPLE_PRIVATE_KEY_P8_FILE"] = str(apple)
            for role, name in zip(roles, ["DATABASE_URL", "IDENTITY_DATABASE_URL",
                                          "PROOF_ISSUER_DATABASE_URL", "DELETION_WORKER_DATABASE_URL"]):
                env[name] = url("fixture_" + role, passwords[role])
            original_binding = json.loads(run(
                ["node", str(BACKEND / "ops/portfolio-staging/prepare-release.cjs"), "--inspect"],
                env=env, label="inspect binding"))["proposed_release_digest"]
            run(["node", str(BACKEND / "ops/portfolio-staging/prepare-release.cjs"),
                 "--initialize-empty", "--approved"], env=env, label="initialize binding")
            next_env = {**env, "LENVER_PORTFOLIO_COMMIT": "b" * 40}
            next_binding = json.loads(run(
                ["node", str(BACKEND / "ops/portfolio-staging/prepare-release.cjs"), "--inspect"],
                env=next_env, label="inspect next binding"))["proposed_release_digest"]
            rebind = ["node", str(BACKEND / "ops/portfolio-staging/prepare-release.cjs"),
                      "--bind-release", "--approved"]
            run(rebind, env={**next_env, "LENVER_PORTFOLIO_PREVIOUS_RELEASE_DIGEST": original_binding},
                label="bind next release")
            run(rebind, env={**env, "LENVER_PORTFOLIO_PREVIOUS_RELEASE_DIGEST": next_binding},
                label="bind fixture release")
            # This stub is confined to the fixture process. All other fetches fail closed.
            preload = root / "mail-stub.cjs"
            preload.write_text("""
              const fs = require('node:fs');
              const base = process.env.FIXTURE_BACKEND;
              const { DatabaseService } = require(base + '/dist/common/database/database.service.js');
              const query = DatabaseService.prototype.query;
              DatabaseService.prototype.query = async function (...args) {
                try { return await query.apply(this, args); }
                catch (error) {
                  const permission = (error.message || '').match(
                    /^permission denied for (function|table|schema|sequence|relation) ([a-z_]+)$/);
                  const frames = [...(error.where || '').matchAll(
                    /(?:PL\\/pgSQL|SQL) function ([a-z_.]+)(?:\\([^)]*\\))? line ([0-9]+)/g)]
                    .map(m => m[1].replaceAll('.', '_') + '_' + m[2]);
                  fs.appendFileSync(process.env.FIXTURE_DIAGNOSTICS,
                    [error.code, permission ? 'denied_' + permission[2] : '', ...frames].join(' ') + '\\n');
                  throw error;
                }
              };
              const { tap } = require(base + '/node_modules/rxjs');
              const { ErrorLoggingInterceptor } = require(base +
                '/dist/common/logging/error-logging.interceptor.js');
              const intercept = ErrorLoggingInterceptor.prototype.intercept;
              ErrorLoggingInterceptor.prototype.intercept = function (context, next) {
                return intercept.call(this, context, { handle: () => next.handle().pipe(tap({
                  error: error => {
                    const known = ['Writer attestation required', 'Writer attestation is invalid',
                      'Invalid identity writer scope', 'Identity command is outside the attested operation',
                      'Current identity authority required'];
                    const permission = (error.message || '').match(
                      /^permission denied for (function|table|schema|sequence|relation) ([a-z_]+)$/);
                    const sqlFrames = [...(error.where || '').matchAll(
                      /(?:PL\\/pgSQL|SQL) function ([a-z_.]+)(?:\\([^)]*\\))? line ([0-9]+)/g)]
                      .map(m => m[1].replaceAll('.', '_') + '_' + m[2]);
                    const codes = [error.name, error.code, error.constraint,
                      permission ? 'denied_' + permission[1] + '_' + permission[2] : undefined,
                      ...sqlFrames,
                      known.includes(error.message) ? error.message.replaceAll(' ', '_') : undefined].filter(
                      v => typeof v === 'string' && /^[A-Za-z0-9_]{1,90}$/.test(v));
                    const frames = (error.stack || '').split(String.fromCharCode(10))
                      .map(s => s.match(/([A-Za-z0-9._-]+\\.js):([0-9]+):([0-9]+)/))
                      .filter(Boolean).slice(0, 6).map(m => m.slice(1).join(':'));
                    fs.appendFileSync(process.env.FIXTURE_DIAGNOSTICS, [...codes, ...frames].join(' ') + '\\n');
                  }
                })) });
              };
              const { RecoveryWriterEvidenceService } = require(process.env.FIXTURE_BACKEND +
                '/dist/modules/recovery/recovery-writer-evidence.js');
              const original = RecoveryWriterEvidenceService.prototype.run;
              RecoveryWriterEvidenceService.prototype.run = function (operation) {
                return original.call(this, async () => {
                  try { return await operation(); }
                  catch (error) {
                    const codes = [error.name, error.code, error.constraint].filter(
                      v => typeof v === 'string' && /^[A-Za-z0-9_]{1,90}$/.test(v));
                    const frames = (error.stack || '').split(String.fromCharCode(10))
                      .map(s => s.match(/([A-Za-z0-9._-]+\\.js):([0-9]+):([0-9]+)/))
                      .filter(Boolean).slice(0, 5).map(m => m.slice(1).join(':'));
                    fs.appendFileSync(process.env.FIXTURE_DIAGNOSTICS, [...codes, ...frames].join(' ') + '\\n');
                    throw error;
                  }
                });
              };
              global.fetch = async (url, options) => {
                if (String(url) !== 'https://api.resend.com/emails') throw Error('external fetch blocked');
                const message = JSON.parse(options.body);
                const match = message.text.match(/\\b[0-9]{6}\\b/);
                if (!match) throw Error('fixture code missing');
                fs.writeFileSync(process.env.FIXTURE_MAILBOX, match[0], { mode: 0o600 });
                return new Response('{}', { status: 200 });
              };
            """)
            env.pop("LENVER_PORTFOLIO_MIGRATION_URL")
            env["FIXTURE_BACKEND"] = str(BACKEND)
            env["FIXTURE_DIAGNOSTICS"] = str(root / "diagnostics")
            env["NODE_OPTIONS"] = "--require=" + str(preload)
            server = subprocess.Popen(["node", str(BACKEND / "dist/main.js")], env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            def request(path, body=None, token=None, key_id=None):
                headers = {}
                if body is not None:
                    headers["Content-Type"] = "application/json"
                if token:
                    headers["Authorization"] = "Bearer " + token
                if key_id:
                    headers["Idempotency-Key"] = key_id
                req = urllib.request.Request(f"http://127.0.0.1:{apiport}" + path,
                    data=None if body is None else json.dumps(body).encode(), headers=headers)
                try:
                    with urllib.request.urlopen(req, timeout=25) as res:
                        raw = res.read()
                        return res.status, json.loads(raw) if raw else None
                except urllib.error.HTTPError as error:
                    try:
                        response = json.loads(error.read())
                        safe = {k: v for k, v in response.items()
                                if k in ("status", "code", "statusCode") and
                                isinstance(v, (str, int)) and
                                re.fullmatch(r"[A-Za-z0-9_]{1,80}", str(v))}
                    except (ValueError, AttributeError):
                        safe = {}
                    return error.code, safe

            for _ in range(80):
                if server.poll() is not None:
                    raise RuntimeError("application exited before readiness")
                try:
                    if request("/ready")[0] == 200:
                        break
                except OSError:
                    pass
                time.sleep(.25)
            else:
                raise RuntimeError("readiness timeout")
            print("PASS TLS, restricted authorities and local admission", flush=True)

            def expect(status, result, label):
                if result[0] != status:
                    diagnostic = root / "diagnostics"
                    details = diagnostic.read_text()[-800:] if diagnostic.exists() else ""
                    raise RuntimeError(f"{label}: HTTP {result[0]} expected {status}; {result[1]}; {details}")
                return result[1]

            def holder(label):
                credentials = {"email": label + "@example.test", "password": "fixture-password-12345"}
                session = expect(201, request("/auth/register", credentials), "register")
                token = session["accessToken"]
                expect(202, request("/auth/verification", {}, token), "verification request")
                code = (root / "mailbox").read_text()
                expect(204, request("/auth/verification/confirm", {"code": code}, token), "verify")
                return session

            first = holder("first")
            second = holder("second")
            rotated = expect(200, request("/auth/refresh", {"refreshToken": first["refreshToken"]}), "refresh")
            token = rotated["accessToken"]
            opening = {"baseMinor": "10000", "coverageStart": "2026-01-01T00:00:00Z",
                       "referenceZone": "America/Sao_Paulo"}
            idempotency = str(uuid.uuid4())
            expect(200, request("/mvp/account/reserve", opening, token, idempotency), "reserve opening")
            account = expect(201, request("/mvp/account", opening, token, idempotency), "opening")
            duplicate = expect(201, request("/mvp/account", opening, token, idempotency), "opening replay")
            if any(duplicate[k] != account[k] for k in ("account", "base", "revision", "balanceMinor")):
                raise RuntimeError("opening replay differs")
            account_id = account["account"]["id"]
            isolated = request("/mvp/account/" + account_id, token=second["accessToken"])
            if isolated[0] not in (403, 404):
                raise RuntimeError("cross-holder access was not denied")
            ofx = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                   "<?OFX OFXHEADER=\"200\" VERSION=\"220\"?>"
                   "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF>"
                   "<BANKACCTFROM><BANKID>SYNTHETIC-BANK</BANKID><ACCTID>SYNTHETIC-ACCOUNT</ACCTID>"
                   "<ACCTTYPE>CHECKING</ACCTTYPE></BANKACCTFROM><BANKTRANLIST>"
                   "<STMTTRN><FITID>SYNTHETIC-FITID</FITID><DTPOSTED>20260203153025[-3:BRT]</DTPOSTED>"
                   "<TRNTYPE>DEBIT</TRNTYPE><TRNAMT>-12.30</TRNAMT><NAME>Synthetic</NAME></STMTTRN>"
                   "</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>")
            expect(200, request("/mvp/ofx-imports/preview", {"accountId": account_id, "ofx": ofx}, token),
                   "OFX preview")
            print("PASS synthetic password session, refresh replay, financial idempotency, isolation and OFX preview",
                  flush=True)
            old = request("/auth/refresh", {"refreshToken": first["refreshToken"]})
            if old[0] == 200:
                raise RuntimeError("refresh replay accepted")
            if request("/auth/session", token=token)[0] != 401:
                raise RuntimeError("replayed family remained active")
            fresh = expect(200, request("/auth/login", {
                "email": "first@example.test", "password": "fixture-password-12345"}), "login")
            expect(204, request("/auth/logout", {"refreshToken": fresh["refreshToken"]}), "logout")
            if request("/auth/session", token=fresh["accessToken"])[0] != 401:
                raise RuntimeError("logged out session accepted")
            print("PASS refresh replay revocation, logout and session denial", flush=True)

            # A real custom-format export and restore, confined to the disposable
            # cluster. Restore keeps owners and ACLs because definer ownership matters.
            backup_password = secrets.token_hex(24)
            psql(f"CREATE ROLE fixture_backup LOGIN PASSWORD '{backup_password}'; "
                 "GRANT pg_read_all_data TO fixture_backup;",
                 user="fixture_root", database="postgres")
            backup_env = {**env, "PGSSLROOTCERT": str(cert),
                          "LENVER_PORTFOLIO_BACKUP_KEY": key(),
                          "LENVER_PORTFOLIO_BACKUP_URL": url("fixture_backup", backup_password)}
            backup_command = ["node", str(BACKEND / "ops/portfolio-staging/backup.cjs")]
            sealed, plain = root / "snapshot.lvpg", root / "snapshot.dump"
            run(backup_command + ["backup", str(sealed)], env=backup_env, label="encrypted dump")
            run(backup_command + ["verify", str(sealed)], env=backup_env, label="verify dump")
            run(backup_command + ["unseal", str(sealed), str(plain)], env=backup_env, label="unseal dump")
            corrupt = root / "corrupt.lvpg"
            altered = bytearray(sealed.read_bytes())
            altered[-1] ^= 1
            corrupt.write_bytes(altered)
            rejected = subprocess.run(backup_command + ["verify", str(corrupt)], env=backup_env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if rejected.returncode == 0:
                raise RuntimeError("corrupted backup accepted")
            psql("CREATE DATABASE lenver_restore OWNER fixture_migrator;",
                 user="fixture_root", database="postgres")
            run(["pg_restore", "--exit-on-error", "-h", str(root), "-p", str(dbport),
                 "-U", "fixture_root", "-d", "lenver_restore", str(plain)], label="restore dump")
            counts = ("SELECT (SELECT count(*) FROM public.users), "
                      "(SELECT count(*) FROM public.portfolio_staging_journal), "
                      "(SELECT count(*) FROM public.accounts);")
            if psql(counts, user="fixture_root") != psql(counts, user="fixture_root", database="lenver_restore"):
                raise RuntimeError("restored counts differ")
            if psql("SELECT count(*) FROM public.portfolio_staging_binding();",
                    user="fixture_root", database="lenver_restore") != "0":
                raise RuntimeError("restored database was admitted under a different name")
            print("PASS authenticated encrypted dump, corruption rejection, isolated restore and closed binding",
                  flush=True)

            # Tampering is done only in this disposable fixture after the backup.
            psql("UPDATE public.portfolio_staging_journal SET record = "
                 "jsonb_set(record, '{signature}', to_jsonb('invalid'::text)) WHERE sequence = 1;",
                 user="fixture_root")
            if request("/ready")[0] == 200:
                raise RuntimeError("tampered journal admitted")
            print("PASS tampered journal closes readiness", flush=True)
        finally:
            if server is not None:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
            if started:
                run(["pg_ctl", "-D", str(pgdata), "-m", "fast", "-w", "stop"],
                    label="stop fixture postgres")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("FAIL", str(error), flush=True)
        raise SystemExit(1)
