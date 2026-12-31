# Lenver Backend

## Portfolio staging

The optional portfolio staging profile uses a single PostgreSQL database and a
locally verified journal. It does not provide independent custody or observation.
See the [decision](docs/adr/0008-portfolio-staging.md) and the
[operational runbook](docs/staging-portfolio.md). The default runtime remains
unchanged when this profile is not selected.

The NestJS and PostgreSQL backend for Lenver, a personal finance project. The API uses authenticated, idempotent financial writes and explicit ownership checks.

[Read the Lenver case study](https://github.com/lenver-hq/lenver-docs/blob/main/case-studies/lenver/README.md)

## Hosted service

**Base URL**

```text
https://fintech-api-87yw.onrender.com
```

The hosted examples preserve the Render hostname and response formats from
the recorded deployment. They do not establish current operational availability
or database readiness. Live service and dependency checks require separate
verification.

**Service status**

```bash
curl https://fintech-api-87yw.onrender.com/
```

```json
{
  "name": "lenver-api",
  "status": "running"
}
```

**Health check**

```bash
curl https://fintech-api-87yw.onrender.com/health
```

```json
{
  "status": "ok"
}
```

> Historically, the Render service could take a few seconds to respond after a period of inactivity.

## Current Scope

The OFX import endpoints support a limited XML banking profile for one BRL
checking account. Preview, reservation, confirmation, and receipt recovery are
documented in the [OpenAPI contract](./openapi.yaml). Confirmation commits the
batch and receipt atomically. A durable reservation can be recovered or closed
without retaining the source file. Reimported FITIDs are recognized and manual
matches require an explicit link. The [iOS PR #25](https://github.com/lenver-hq/lenver-ios/pull/25)
final report records a passing integrated simulator journey against a disposable
local PostgreSQL backend. Physical-device, manual VoiceOver, and TestFlight
gates remain open.

The API provides:

- Transaction creation with PostgreSQL persistence
- Email/password authentication with 15-minute HS256 access tokens
- Sign in with Apple through `POST /auth/apple`, issuing the same Lenver session contract
- Explicit Apple identity linking through `POST /auth/apple/link` for password-origin sessions
- Opaque 30-day refresh tokens with rotation and reuse-family revocation
- User-owned accounts and optional categories enforced by PostgreSQL constraints
- Idempotent writes using the `Idempotency-Key` header
- Conflict detection when a key is reused with a different payload
- Atomic persistence of transaction and idempotency records
- Structured request and error logging
- Request correlation through `X-Request-Id`
- Docker-based local environment with separate dependency, build, and runtime stages
- [OpenAPI 3.1 contract](./openapi.yaml) for the current public API

The published source includes the I1–I5 MVP account endpoints for a BRL opening balance, revisioned history, dated balance checks, retroactive expense recovery, and audited corrections. V6-A adds coordinated account deletion for synthetic local use; deletion routes and the simulated provider step remain disabled in production until the V6-B restore reconciliation and earlier promotion gates pass. See the [OpenAPI contract](./openapi.yaml) for the endpoints in your checkout. Deployment, legacy-data adoption, and operation against a live database require separate verification.

### Source checkpoint · 18 December 2026

Backend [PR #15](https://github.com/lenver-hq/lenver-backend/pull/15) is merged at [`c950c70`](https://github.com/lenver-hq/lenver-backend/commit/c950c70aecf7283c9f38d7017c6dbbcc5622f062); iOS [PR #17](https://github.com/lenver-hq/lenver-ios/pull/17) is merged at [`c7c18ff`](https://github.com/lenver-hq/lenver-ios/commit/c7c18ff9116fb266aaa724c2629a20991dc5ece8). The reviewed backend candidate records recovery integration **8/8** and coordinated deletion/J/K **12/12**, both without skips. The eight technical review findings were addressed, with a final technical GO for source integration. These are candidate validation results; this documentation update did not rerun them.

Implementation integration, local validation, Product acceptance, and operational qualification remain distinct. V6B remains **38/39**, D09 **0/2**, and V7 has not started. Independent J/K custody, qualification of active-lane writers/jobs, real restore exercises, and operational approval remain pending. These recovery dependencies apply to the recovery and operational criteria that require them; they do not block independent MVP deliveries. No deployment, remote migration, or promotion is implied. See the [current engineering verification record](https://github.com/lenver-hq/lenver-docs/blob/main/architecture/eng01/delivery-and-verification.md) and [Confluence technical status](https://ghcferrari75.atlassian.net/wiki/spaces/Lenver/pages/655361/Engenharia+Estado+t%C3%A9cnico+e+arquitetura).

#### Historical source checkpoint · 10 December 2026

[Backend PR #13](https://github.com/lenver-hq/lenver-backend/pull/13) and [iOS PR #15](https://github.com/lenver-hq/lenver-ios/pull/15) are merged into `main`. The squash commits preserve the reviewed source trees. This is source consolidation only. V6-B remains at 38/39 writer categories; independent J/K custody, active-lane writer/job disposition and both current D09 restore drills remain open. See the [engineering verification record](https://github.com/lenver-hq/lenver-docs/blob/main/architecture/eng01/delivery-and-verification.md) for scoped test outcomes and limitations. Integrated acceptance, legacy adoption and deployment retain separate gates.

### Local runtime qualification · 24 December 2026

Candidate `2b6d9cd` includes the file-backed synthetic evidence store in the
runtime composition. The preserved local qualification covered the matching
source changes and a disposable synthetic image. Independent compilation
reproduced the runtime files; the incremental build metadata differed in its
path list. This evidence does not qualify a deployed service or an independent
custody provider.

In the isolated fixture, the three database authorities negotiated TLS 1.3.
The signed admission and matching coverage seal were required. Missing, invalid,
or expired admission returned 503; restoring valid admission returned readiness
200. A mismatched coverage seal was rejected before startup. The financial MVP
route rejected unauthenticated access. No live provider or production deployment
was verified.

V6B remains 38/39 and D09 0/2. Active-lane writer/job disposition, independent
J/K custody, restore drills and operational approval remain open. The earlier
multi-stage Docker change alone did not qualify the final runtime. Staging
activation and promotion retain separate approval gates.

### Disposable synthetic lane admission

When `LENVER_SYNTHETIC_STAGING=1`, protected routes use a separate, signed
admission profile. Missing, expired, mismatched, or invalid evidence keeps the
lane closed; it never falls back to global admission. The
global recovery inventory remains 39 required / 38 integrated, and this profile
does not claim independent J/K custody or completion of D09 drills.

Configure the existing synthetic identity and database variables plus
`LENVER_SYNTHETIC_STAGING_ENVIRONMENT_ID`,
`LENVER_SYNTHETIC_STAGING_DATABASE_ID`,
`LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_ID`,
`LENVER_SYNTHETIC_STAGING_PRODUCTION_DATABASE_TARGET`,
`LENVER_SYNTHETIC_STAGING_PRODUCTION_HOST`,
`LENVER_SYNTHETIC_STAGING_PRODUCTION_SERVICE_ID`,
`LENVER_SYNTHETIC_STAGING_IOS_COMMIT`,
`LENVER_SYNTHETIC_STAGING_ADMISSION_PATH`, and
`LENVER_SYNTHETIC_STAGING_ADMISSION_PUBLIC_KEY_PATH`. The production database
target contains only protocol, host, port, database and TLS mode; it has no
credentials. In a production runtime, Render must supply its service ID,
external hostname and Git commit. Startup rejects a configured
staging/production service or database collision before opening database
connections; the provider baseline still requires external verification.

The packaged runtime composes its file-backed evidence store only while that
signed admission is current and the store contains the matching signed
`COVERAGE_SEAL`. Configure `LENVER_SYNTHETIC_STAGING_EVIDENCE_PATH`,
`LENVER_SYNTHETIC_STAGING_TRUSTED_HEAD_PATH`,
`LENVER_SYNTHETIC_STAGING_PINNED_HEAD_PATH`,
`LENVER_SYNTHETIC_STAGING_EVIDENCE_PUBLIC_KEY_PATH`,
`LENVER_SYNTHETIC_STAGING_EVIDENCE_PRIVATE_KEY_PATH`,
`LENVER_SYNTHETIC_STAGING_PIN_PUBLIC_KEY_PATH`,
`LENVER_SYNTHETIC_STAGING_PIN_PRIVATE_KEY_PATH`, and the existing
`LENVER_RECOVERY_REFERENCE_HMAC_KEY_PATH`. The evidence, trusted-head, and
pinned-head files must live in separate directories. Private key files must
not grant group or other access. This local store is disposable synthetic-lane
evidence; it is not an independent production custody provider and does not
close the J/K custody gate. Keep these lane keys separate from admission and
independent J/K custody keys.

The signed Ed25519 document binds the staging and production service IDs and
hostnames, backend and iOS commits, database IDs and target digests, current
PostgreSQL generation and schema marker, synthetic email allowlist, and the
global writer, synthetic writer, and synthetic query-set digests. It must record
`recoveryDeferrals.independentJKCustody` and
`recoveryDeferrals.d09RestoreDrills` as
`DEFERRED_FOR_DISPOSABLE_LANE`. Its `class39` inventory must be complete across
`application`, `platform`, `database`, `ci`, and `manual`; zero entries require
`NO_ACTIVE_WRITERS`, while any entries require `ALL_DISABLED_OR_FENCED`. The
signed evidence digests cover isolation, synthetic data, provider configuration,
database grants (zero direct DML grants), the writer inventory, and disposal.
The manifest expires within 24 hours. Sign offline with the existing canonical
Ed25519 document format using the responsible owner's pre-approved lane
admission key; keep the private key off Render and do not reuse or claim the
independent J/K custody keys.

Before signing, inspect the source artifacts: Render service and job
inventories, Neon project/branch/database identity and effective grants, CI
schedules, and manual writers. Obtain production baselines directly from the
provider control planes, not from the staging service's environment. The
signed digests bind those artifacts, but runtime validates the attestation and
digest format; it does not fetch or independently verify provider reports. If
an inventory source or artifact is unavailable, do not sign or open the lane.

`SYNTHETIC_STAGING_QUERY_ROUTES` lists the iOS reads, receipt lookups, and
previews allowed by the signed query-set digest. Preview handlers read the
account state and compute their token in memory. Receipt lookups run a locked
read transaction; `POST /mvp/audited-changes/receipt` is kept with synthetic
writers because contextual recovery records J/K evidence. It does
not enter the global writer inventory. Unknown routes, Apple, account deletion,
and direct SQL/job writers remain fenced. The route allowlist does not change
financial authorization or production admission.
Recheck the evidence and sign a new manifest after any service, database,
schema, candidate, allowlist, writer-set, or query-set change.

### Sign-in method operation receipts

OpenAPI 1.1.0 adds an optional UUID `Idempotency-Key` to Apple link/unlink,
password link confirmation and password unlink. Use a new UUID for each
deliberate change. Query `GET /v1/auth/method-operations/{operationId}` with
the same holder's active session family after a response is lost. An absent
receipt returns `unknown` and never replays the command. Use a password
session for a receipt-tracked Apple unlink so that the initiating family
remains usable.

Upgrade the schema in order using the tracked migrations. The receipt
migration requires `20261127_v1` and advances the marker to
`20261127_v1_method_receipts`. Then apply
`20261128_qualify_v1_relations.sql`, which requires that marker and advances it
to `20261128_v1_qualified_relations`. The current API and clean bootstrap
require the final marker. The migration replaces routines in place with
schema-qualified references, preserving their ownership, grants and trigger
bindings. Rehearse the upgrade and verify the restricted runtime can read and
insert method receipts before connecting the candidate to an existing database.

## Why Idempotency Matters

Financial clients often retry requests when a response is delayed or a connection is interrupted. Without idempotency protection, the same logical operation could be persisted more than once.

This API requires an `Idempotency-Key` for transaction creation and handles repeated requests as follows:

| Request                        | Result                                                        |
| ------------------------------ | ------------------------------------------------------------- |
| New key and valid payload      | Creates the transaction and returns `201 Created`             |
| Same key and same payload      | Returns the original transaction without creating a duplicate |
| Same key and different payload | Rejects the request with `409 Conflict`                       |

The API generates a deterministic hash from the request payload. The hash is stored with the idempotency record and used to distinguish a legitimate retry from conflicting key reuse.

The transaction and its idempotency record are persisted inside the same PostgreSQL transaction. A failure rolls back both operations.

`clientMutationId` is a required UUID generated by the client for one logical operation. It is part of the complete payload hash and must remain unchanged on every retry made with the same `Idempotency-Key`. The legacy `POST /transactions` path uses the idempotency key as the database uniqueness boundary. The revisioned MVP endpoint has its own documented contract.

## API

### List accounts

```http
GET /accounts
```

The endpoint requires a Bearer access token and returns only accounts owned by
the authenticated user. A user without accounts receives `200` with `[]`.

```json
[
  {
    "id": "10000000-0000-4000-8000-000000000001",
    "name": "Main",
    "currency": "BRL",
    "createdAt": "2026-09-10T15:00:00.000Z"
  }
]
```

The public response never includes `userId`.

### Create an account

```http
POST /accounts
Idempotency-Key: 10000000-0000-4000-8000-000000000001
```

```json
{
  "name": "Main",
  "currency": "BRL"
}
```

The authenticated principal determines ownership. `userId` is not accepted in
the request. Leading and trailing whitespace in `name` is removed before the
account is persisted. The current MVP accepts only `BRL`; the operation creates
only an account and does not create categories or transactions. A successful
request returns `201` with `id`, `name`, `currency`, and `createdAt`.

Persist one UUID and the creation terms before sending the request. Reuse both
after a timeout, lost response, or `503`. The same key and normalized terms
return the original `201` response. Reusing the key with different terms
returns `409 IDEMPOTENCY_CONFLICT`. A deliberate second creation requires a
new key, even when the terms match. Missing or invalid keys return
`400 IDEMPOTENCY_KEY_REQUIRED` before any account write.

Apply `20261206_v6b_replay_account_creation.sql` after the recovery provenance
migration, then deploy the API and move account-creation clients to the keyed
contract while admission stays closed. Keep any unresolved pre-cutover writes
out of the retry queue until reconciled. Existing account reads and the payload
of `GET /mvp/intents/pending` retain their contracts.

### Create a transaction

Use `expense` for an outgoing amount and `income` for an incoming amount.
The legacy values `debit` and `credit` are rejected with `400 Bad Request`.

```http
POST /transactions
```

#### Headers

```http
Content-Type: application/json
Authorization: Bearer <access-token>
Idempotency-Key: <uuid>
```

#### Example request

```bash
curl -i \
  -X POST https://fintech-api-87yw.onrender.com/transactions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <access-token>" \
  -H "Idempotency-Key: 00000000-0000-4000-8000-000000000004" \
  -d '{
    "accountId": "00000000-0000-4000-8000-000000000001",
    "categoryId": "00000000-0000-4000-8000-000000000002",
    "type": "income",
    "amountMinor": 15000,
    "currency": "BRL",
    "description": "Salary",
    "occurredAt": "2026-07-30T18:00:00.000Z",
    "clientMutationId": "00000000-0000-4000-8000-000000000003"
  }'
```

`amountMinor` is expressed in the currency's minor unit. For example, `15000` represents `R$ 150,00` when the currency is `BRL`.

The account and optional category must belong to the authenticated user. Transaction currency must equal account currency. Missing and foreign-owned resources both return `404` to avoid exposing ownership information. Idempotency keys are scoped by authenticated user.

#### Example response

```json
{
  "id": "6aef7ec3-58fb-4ac7-8ff2-920e90ce0b4c",
  "accountId": "00000000-0000-4000-8000-000000000001",
  "categoryId": "00000000-0000-4000-8000-000000000002",
  "type": "income",
  "amountMinor": 15000,
  "currency": "BRL",
  "description": "Salary",
  "occurredAt": "2026-07-30T18:00:00.000Z",
  "createdAt": "2026-07-30T18:00:01.421Z"
}
```

### Replay the same request

Send the same payload using the same idempotency key:

```bash
curl -i \
  -X POST https://fintech-api-87yw.onrender.com/transactions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <access-token>" \
  -H "Idempotency-Key: 00000000-0000-4000-8000-000000000004" \
  -d '{
    "accountId": "00000000-0000-4000-8000-000000000001",
    "categoryId": "00000000-0000-4000-8000-000000000002",
    "type": "income",
    "amountMinor": 15000,
    "currency": "BRL",
    "description": "Salary",
    "occurredAt": "2026-07-30T18:00:00.000Z",
    "clientMutationId": "00000000-0000-4000-8000-000000000003"
  }'
```

The API returns the transaction associated with the original request instead of inserting a second record.

### Test conflicting key reuse

Reuse the same key with a modified payload:

```bash
curl -i \
  -X POST https://fintech-api-87yw.onrender.com/transactions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <access-token>" \
  -H "Idempotency-Key: 00000000-0000-4000-8000-000000000004" \
  -d '{
    "accountId": "00000000-0000-4000-8000-000000000001",
    "categoryId": "00000000-0000-4000-8000-000000000002",
    "type": "income",
    "amountMinor": 25000,
    "currency": "BRL",
    "description": "Salary",
    "occurredAt": "2026-07-30T18:00:00.000Z",
    "clientMutationId": "00000000-0000-4000-8000-000000000003"
  }'
```

The API rejects the request with:

```http
HTTP/1.1 409 Conflict
```

Use a new idempotency key when repeating these examples after the first successful request.

## Request Correlation and Logging

Every response receives a new server-generated UUID in `X-Request-Id`. The current middleware does not propagate a client-supplied `X-Request-Id`; any inbound value is ignored.

For example:

```bash
curl -i \
  https://fintech-api-87yw.onrender.com/health
```

Structured logs include:

- Request ID
- HTTP method
- Request path
- Response status
- Request duration
- Error context when a request fails

This makes it possible to correlate client errors with backend events without relying on unstructured console messages.

## Architecture

The codebase follows NestJS module boundaries while keeping persistence behavior explicit.

```text
src/
├── app.controller.ts
├── app.module.ts
├── main.ts
├── common/
│   ├── database/
│   └── logging/
└── modules/
    ├── auth/
    └── transactions/
```

### Request flow

```text
HTTP request
    │
    ▼
Transactions Controller
    │
    ▼
Validation and application logic
    │
    ▼
PostgreSQL transaction
    ├── Check idempotency key
    ├── Compare request hash
    ├── Insert financial transaction
    └── Store idempotency response
```

The project currently uses explicit SQL through `pg` rather than an ORM. This keeps transaction boundaries, locking behavior, constraints, and rollback semantics visible in the implementation.

## Technology

| Area               | Technology                |
| ------------------ | ------------------------- |
| Runtime            | Node.js                   |
| Language           | TypeScript                |
| Framework          | NestJS                    |
| Database           | PostgreSQL                |
| Database client    | `pg`                      |
| API contract       | OpenAPI 3.1               |
| Containers         | Docker and Docker Compose |
| API hosting        | Render                    |
| Managed PostgreSQL | Neon                      |

## Local Development

### Requirements

- Node.js
- npm
- Docker
- Docker Compose

### Install dependencies

```bash
npm install
```

### Environment configuration

Configure these variables for the local process or Docker Compose. Use a local PostgreSQL connection string and local credentials:

```env
DATABASE_URL=postgresql://postgres:postgres@localhost:5432/fintech
JWT_ACCESS_SECRET=<at-least-32-characters-from-a-secret-store>
JWT_ISSUER=fintech-api
JWT_AUDIENCE=fintech-clients
LENVER_APPLE_ENVIRONMENT=staging
APPLE_CLIENT_ID=com.ferrari.lenver.staging
APPLE_TEAM_ID=<10-character-team-id>
APPLE_KEY_ID=<10-character-key-id>
APPLE_PRIVATE_KEY_P8=<secret-managed-private-key>
APPLE_REFRESH_TOKEN_ENCRYPTION_KEY=<unpadded-base64url-32-byte-key>
PORT=3000
```

For production, pair `LENVER_APPLE_ENVIRONMENT=production` with
`APPLE_CLIENT_ID=com.ferrari.lenver` and the Apple signing key for that App ID.
Use the existing database, JWT and refresh-token encryption configuration for
each environment. After building, run `npm run preflight:config` in the target
environment to check local configuration. It reports booleans and makes no
database or Apple requests.

Apple configuration is loaded when Apple sign-in, linking, or an Apple refresh
whose provider validation is at least 24 hours old requires it. Temporary failures
return `503` without consuming the Lenver refresh token, with a 60-second
process-local backoff; see the [Apple contract](docs/specs/apple-authentication.md).
Do not commit real credentials,
encryption keys, or production connection strings.

### Start with Docker

The checkout builds `lenver-api:local` and uses containers `lenver-api` and
`lenver-postgres`. Keep the Compose project name used by your existing checkout
to retain its `postgres_data` volume. The database is still named `fintech`.

```bash
docker compose up --build
```

If another PostgreSQL already uses host port `5432`, set
`LENVER_POSTGRES_HOST_PORT=5433` for the Compose command. The API still connects
to `postgres:5432` inside Compose. Clients running on the host, including a
locally started API, must use the selected host port in `DATABASE_URL`.

### Start the API without Docker

With PostgreSQL already running:

```bash
npm run start:dev
```

The API will be available at:

```text
http://localhost:3000
```

### Verify the local service

```bash
curl http://localhost:3000/
curl http://localhost:3000/health
```

## Available Scripts

```bash
# Development with file watching
npm run start:dev

# Production build
npm run build

# Run compiled application
npm run start:prod

# Lint
npm run lint

# Unit tests
npm run test

# End-to-end tests
npm run test:e2e

# PostgreSQL integration tests; database name must end in _test
TEST_DATABASE_URL=postgresql://localhost:5432/fintech_test npm run test:integration

# Test coverage
npm run test:cov
```

## Error Handling

The API returns consistent HTTP errors for invalid or conflicting requests.

Relevant transaction responses include:

| Status                      | Meaning                                         |
| --------------------------- | ----------------------------------------------- |
| `201 Created`               | Transaction created successfully                |
| `400 Bad Request`           | Invalid input or missing required data          |
| `401 Unauthorized`          | Missing, invalid, or expired authentication     |
| `404 Not Found`             | Resource unavailable to the authenticated user  |
| `409 Conflict`              | Idempotency key reused with a different payload |
| `429 Too Many Requests`     | Authentication endpoint rate limit exceeded     |
| `500 Internal Server Error` | Unexpected server or persistence failure        |

Errors retain the current NestJS envelope. Validation failures may contain an array of messages:

```json
{
  "statusCode": 400,
  "message": ["accountId must be a UUID"],
  "error": "Bad Request"
}
```

`POST /transactions` derives identity only from the validated JWT `sub`; identity fields supplied through the payload are rejected.

Internal errors are logged with request context. Infrastructure details and sensitive database information are not intended to be exposed in client responses.

## Design Decisions

### Store monetary values as integers

Transaction amounts are represented in minor units rather than floating-point values.

```text
R$ 150,00 → 15000
```

This avoids floating-point precision errors in financial calculations.

### Keep idempotency inside PostgreSQL

The transaction and its idempotency result are committed atomically in the same database transaction. The API cannot persist one without the other.

Redis may be introduced later for distributed coordination and caching, but it is not treated as the source of truth for the current implementation.

### Use database constraints as a final safeguard

Application checks improve error handling, while PostgreSQL constraints protect persisted data from invalid or duplicated states.

### Use explicit SQL transaction boundaries

The current implementation favors visible transaction control over ORM abstractions. This makes commit, rollback, locking, and failure behavior easier to inspect during this stage of development.

## Current Limitations

This repository is under active development. The current version does not yet include:

- Redis integration
- Automated GitHub Actions checks
- Concurrency stress-test coverage
- Production-grade readiness checks for external dependencies

`GET /health` currently verifies that the application process is responding. It does not yet confirm database readiness.

Authentication endpoints use process-local, per-IP rate limits: register/login allow 5 requests per 15 minutes, refresh allows 10, and logout allows 30. This is intentionally limited to the current single-instance architecture and must move to shared storage before scale-out.

## Roadmap

Legacy-data adoption requires validation of ownership, compatibility, and active writers. CI, shared rate limiting before scale-out, and separate readiness probes remain engineering follow-ups.

## Related repositories

- [Lenver iOS](https://github.com/lenver-hq/lenver-ios)
- [Lenver Docs](https://github.com/lenver-hq/lenver-docs)

## License

This project is currently maintained as a portfolio and learning project. No open-source license has been assigned yet.
