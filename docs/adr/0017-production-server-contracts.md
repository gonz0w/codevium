# Production PostgreSQL contracts and implementation admission

Status: Accepted for implementation, October 18, 2026.
Actor: Codevium project agent under the owner's continued execution authorization,
B01 #50, AGENTS.md and [ADR 0016](0016-production-server-priority.md).

## Decision and evidence

Adopt the [production PRD/EDD/TDD packet](../milestones/B-production-server/README.md)
and [source-bound admission](../milestones/B-production-server/admission.md).
Implement directly in Go with PostgreSQL 18.6 and pgx/v5 v5.11.0/pgxpool, with
x/text v0.41.0 and x/sync v0.22.0 explicitly pinned. The server owns upgrades;
[dependency/license/security/removal review](../research/production-server/dependencies.md)
and [new exact-probe structured scans](../research/server-admission/results.json)
complete the prerequisite review. No generic backend interface or second production
SQLite implementation is admitted. Existing local code/checks/history stay intact.

The [original PostgreSQL experiment](../research/production-server/findings.md)
proves real pooled transactions, independent-project progress, shared authorization
ordering, duplicate/ambiguous COMMIT receipts, process/DB crash, bounded colocated
binary publication and DB-time owner/epoch claim primitives. The
[remaining admission probe](../research/server-admission/findings.md) executes the
complete DDL with non-owner login roles, authorized discovery, actor-specific
receipts, scoped FKs, immutable/completed-receipt and deferred acceptance/intent
constraints, separate quota/auth locking, signed monotonic witness publication,
pending-security failure and old-backup/fresh-anchor denial/current revocation.
All variants/results, sources, limits, advisory reports and cleanup are retained.
Cumulative measured research used 138.662 of the original 300 seconds.

Adopt short READ COMMITTED project-scoped transactions, explicit predicates and
forced RLS; use transaction-local certificate-derived actor/project scope. Current
anchor/security/principal/membership/charter checks and shared locks precede data
or replay. Mutable usage and queue counters are separate rows. Public receipt
reservations cannot commit incomplete; exact replay remains possible after an
original expiry while current security still applies. A COMMIT transport failure
is unknown until the original key resolves it. Use strict typed public/Admin
contracts and a separate bounded Admin credential pool; never upgrade an ordinary
pooled connection's role. Serialize rare security mutations with exclusive authority
locks, not every project command.

Store bounded immutable binary source/artifact content in PostgreSQL with atomic
references/receipts, fresh actual byte/hash verification, project quotas and
aggregate transfer reservations. Keep pinned history; no collector is selected.
Use DB-time leases and claim epochs, fair persisted project tickets, independent
bounded global queue slots, and provider-specific execution fences. Workers and
provider calls run outside SQL transactions; uncertain/partial effects retain debt.
Independent evidence plus governing acceptance and exact operation intent commit
together. A matching SQL fixture is not genuine validation evidence.

Use a fresh installer-owned nonportable activation anchor, private pinned recovery
issuer/floor, and independently protected signed monotonic security witness.
A portable application backup cannot activate itself or restore old access.
Publish current authority durably before acknowledging a security change; retain
pending operations and fail closed across publication/SQL ambiguity. Restore
verifies content/current security and reconciles resource incarnations/fences
before activation. This adds a small recovery directory on the already required
backup destination; no new always-on service/broker/consensus runtime is selected.

Freeze the exact 2,000 leased-agent/200-project capacity contract before product
measurement. Account for all 200/s heartbeats, binary uploads, actual Go/HTTP
validation, artifact traffic and separate delivery outcomes. Queue fairness has a
feasible dispatch/service budget. Introduce a separate bounded server source and
trusted execution profile; do not widen M2's fixed 50-file execution allowlist.

## Alternatives, operating cost and revisit triggers

Reject retaining the global SQLite writer, per-project SQLite routing, generic
backend adapters and writing a PostgreSQL protocol client: each adds operating or
implementation work without satisfying this admitted server boundary more simply.
Bounded colocated bytea avoids another storage service and a non-atomic publication
protocol. Revisit only for measured database/storage/memory/backup limits, with a
qualified replacement publication/retention/recovery protocol.

A DB backup alone can restore revoked access; a signature on an old backup does
not establish current authority. The fresh anchor plus independently protected
current witness addresses this under its explicit trusted-storage assumption.
Per-request remote witness reads would add latency/availability cost to routine
work. An old-epoch restored DB stays denied until the recovery controller installs
current state; ordinary process restart keeps authority stable. A compromised or
rolled-back trusted witness, lost recovery capability, unsupported filesystem,
failed cross-replica ordering or actual off-host recovery test reopens the design.
Do not quietly activate an older snapshot to regain availability.

PostgreSQL is the one primary control dependency; no HA/zero-downtime promise is
made. The lab image is not a qualified production OS base. A critical advisory,
unsupported compiler/driver/database, failed project isolation, immutable-identity
or atomic-intent invariant, exhausted resource budget or failed actual load gate
requires correction and affected qualification. Elixir, extensions, external
content service or a broker require measured justification in another decision.

## Scope and qualification

Admission permits B02 implementation without a human gate or intermediate merge.
It does not pass BS-T01..10/CV-T17, establish actual thousand-agent capacity, qualify
TLS production transport, shared/off-host storage, untrusted/BSD execution, a real
provider or FWS delivery. Those require the recorded actual server/worker/platform/
provider tests. Preserve prior failures and incomplete M2 gates. Keep this work
and dependent implementation on one integration PR; the owner's merge of prior
PR #52 is the existing branch boundary, not a reason for another research-only PR.

October 18 implementation clarification: first API wiring identified the need to
read the current authorized charter during discovery and retain originating action
for receipt-query authorization. The fourth full-DDL attempt passes those explicit
SELECT policies and receipt metadata under the original remaining experiment budget.
The amended machine record supersedes the initial admission in signed `c1da5d3`;
no data has been deployed and no live schema migration is claimed.
