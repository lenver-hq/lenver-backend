# ADR 0008 · Portfolio staging operations

**Date** 2026-12-31  
**Status** Approved architectural decision, operational acceptance pending

## Context

Lenver is a portfolio project maintained by one developer with no additional
operating budget. Independently witnessed recovery remains a useful future
capability. Its separate custody and observation domains require infrastructure
and administration that this staging environment cannot currently demonstrate
within that budget.

## Decision

Use one free web service and one dedicated managed PostgreSQL staging target.
Retain separate, least-privilege SQL authorities, verified TLS, authenticated
and authorized requests, financial transactions and idempotency, account
deletion and Apple revocation. Keep a signed journal in the application
database and bind admission to the intended service, revision and database.
Keep the independent custody, observer and distributed recovery implementations
and their evidence available for future qualification.

Use operator-initiated encrypted logical exports and the provider's available
restore history. Demonstrate restoration to a separate target before accepting
staging. Fence traffic during recovery and require a reviewed reconciliation
before reopening. For disposable staging, a fresh empty environment is the
fallback when recovered identity and financial state cannot be reconciled.

## Consequences

The journal and database share a failure and administration domain. A complete
rollback can roll back the journal as well. The profile provides no independent
custody, operational observer, guaranteed recovery point or recovery time.
Free services can sleep or exhaust quotas. Manual recovery and timely
attention to Apple revocation remain operational responsibilities.

Acceptance requires evidence from the actual staging target, restricted roles,
backup and restore, and the integrated client. Previous qualification retains
its original scope. Distribution requires separate approval.
