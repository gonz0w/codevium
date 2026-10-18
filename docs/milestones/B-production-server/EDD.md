# Production server engineering design

Status: Draft, B01, October 16, 2026. This is a direct server implementation,
not an interchangeable SQLite/PostgreSQL storage interface.

## Transactions and project boundaries

Use Go 1.27.2, PostgreSQL 18.6 and pgx/v5 v5.11.0 with pgxpool, subject to the
research dependency review and admission. Separate migration/security-admin and
runtime roles. Runtime must be neither owner, superuser nor BYPASSRLS. Explicit
project predicates and composite project/object foreign keys are mandatory;
forced row security provides defense against omitted predicates. A transaction
sets project scope locally only after the authenticated API selects a permitted
project. Reset by commit/rollback; never leave tenant state on pooled sessions.
RLS is not a sandbox against an attacker holding the application's DB credential.

An API validates its mutual-TLS peer using the existing canonical identity and
certificate contracts, then reads current principal/membership/charter rows.
Shared authorization-row locks order commands against credential revocation,
epoch change and charter restriction. `FOR SHARE` is necessary: `FOR KEY SHARE`
does not block non-key security updates. Grant UPDATE only on a dedicated inert
lock column to permit locking while denying edits to authority fields. Use a
fixed lock order: principal, memberships ordered by project, charter, task/source
heads, resource intents. Multi-project operations are not implicitly supported;
explicit dependency snapshots must identify every authorized input.

Begin short READ COMMITTED transactions. Reserve `(project, principal, request)`
with a unique constraint and canonical body digest. An already committed receipt
returns the original response only after current authorization and body checks.
Conditional updates include expected head/version and task owner/epoch. Check
rows affected, never treat a no-op as success. Insert verified immutable content,
source references, checkpoint/effect metadata and response in this transaction.
Commit before sending success. A commit transport error yields an unresolved
request, not an assertion of rollback. The caller retries the same key; it must
not generate another operation identity. Retry whole deadlock/serialization
transactions only with the same key and a bounded deadline; do not retry a
causal/security conflict as if it were a transient storage error.

No global command mutex, global advisory lock or security-row exclusive write
on ordinary reads. Public request admission uses bounded per-project inflight
limits plus an aggregate API bound, with 429/503 and retry delay before acquiring
an unbounded queue. Pool limits are explicit per process and aggregate deployment;
adding API replicas cannot silently exhaust PostgreSQL connections.

## Content publication and retention

The initial lean candidate stores bounded content-addressed bytes in PostgreSQL
`bytea`, colocated with immutable revision and artifact references. Reuse existing
canonical source IDs; project is an access boundary and FK component, not a reason
to change content identity. Recompute hashes from actual bytes at publication and
read, reject non-canonical structures, preserve parent/dependency IDs. Never trust
a digest supplied by an agent. Content rows are insert-only for the application.
All project-scoped references must resolve before commit; publication failure
cannot leave a successful receipt or advance the head. Bounded uploads and binary content
reads have byte/request limits; reserve a conservative eight times object length against a 256-MiB content
budget per API process, independent of its request-count limit. The
[draft machine contract](contracts.md) allows one maximum object per API under
that reservation; total process RSS is separately gated. Never JSON/base64-expand
or sort full content values. Verify a full bounded object once per transfer
before exposing bytes; do not repeatedly reload it for every network chunk.
Maximum-size and concurrent-transfer tests must include driver/decoder copies; network/provider execution is outside SQL locks.

The production source profile must admit its own cardinality/size validation; the
128-file capacity fixture is not permitted by M2's fixed 50-file execution allowlist.
Preserve canonical identities and test the server profile explicitly rather than
automatically widening the old verifier.

Limit individual content objects to 32 MiB and aggregate project storage to the
admitted quota. A future external blob service requires separate evidence for
upload intent, immutable publication, atomic reachability, orphan reconciliation,
backup consistency and operating cost. It is not abstracted speculatively.

Initial retention deletes no referenced immutable history. Capacity exhaustion
rejects new publication explicitly. This bounds correctness without introducing
an unproved collector. Later collection requires a separately admitted mark/sweep
or tombstone protocol covering accepted history, evidence, artifacts, pending
operations, replay retention, leases and recovery/backup pins. Receipts cannot be
expired while their external effect is uncertain. Reject unsupported retention
configuration rather than silently deleting authority.

## Workers and external effects

Jobs and operation intents are durable SQL records. Project scheduler rows carry
ready/active counts, configured weight/quota and last-claim sequence. Brief
`FOR UPDATE SKIP LOCKED` project selection chooses eligible projects fairly;
claim an eligible job in the same transaction and increment its attempt epoch.
The scheduler locks a project only during claim/counter changes, not execution.
Heartbeats/checkpoints/completion require matching project/job/owner/epoch and
unexpired database-time lease. Use database time for lease decisions; expiry
allows replacement, and a new epoch fences the previous holder. Do not use a
worker wall clock as authority. Capability placement, per-project active limits,
queue caps, bounded backoff and retry ceilings remain persisted policy.

Workers execute outside transactions. A verifier cannot attest its own proposal;
input-bound policy, public-key identities, exact composition checks and atomic
acceptance/intent semantics reuse K04 contracts. Provider attempts carry stable
operation IDs and current resource fences from K03. Reconciliation distinguishes
committed, rejected, partial, ambiguous and cleanup-debt outcomes. Unsupported
provider fences block automatic retry. No database lease alone fences an external
system. Replacing SQLite internals must not weaken these public contracts.

## Trust and operations

Keep end-user agent credentials out of the DB transport and raw transcripts out
of stored logs. Agents have no database login. Production API and DB connections
require authenticated TLS with verified CA/name; the disposable loopback lab is
not production transport evidence. Runtime credentials are separate from admin,
backup, worker and verifier credentials, installed through private files or a
qualified secret mechanism. Durable authority is in PostgreSQL, not a directory
journal local to one API replica. The migration to that boundary needs concurrent
revocation/rotation tests across replicas; existing local tests alone are not proof.

One PostgreSQL primary on persistent storage is the initial control dependency.
Explicitly retain fsync, full_page_writes and synchronous_commit. Supervised
restart and independently protected backups are required. No HA/zero-downtime
claim is made for a single primary. API/worker processes fail closed during DB
loss; clients use durable request keys after recovery. Controlled schema migration
has one explicit maintenance actor; use a separate migration lock, version and
input checks, and restore-tested backup. A newer format must refuse older writers.

Backups capture metadata/content together and retain schema/version, identities,
receipts, authority epochs and reconciliation records. Copy a verified backup to
a separate protected destination, not merely another DB on the same primary.
Restore into a new database, verify row/content identity, install current trust
and increment/reconcile incarnations and resource fences before activation.
A restored historical security state must never silently reactivate revoked keys.
Cloud IAM, HA topology, independent off-host storage and real-provider recovery
remain qualification gates, not consequences of selecting PostgreSQL.

Metrics distinguish reads, committed commands, proposals/revisions, valid evidence,
governing promotions, intent commits, provider attempts and observed deliveries.
Record per-project pool/queue wait, tail latency, conflicts/replays, stale denials,
active leases, retry debt, DB/WAL/storage, process CPU/RSS and execution cost.
Never label accepted connections or metadata writes as delivered outcomes.
