# Production server engineering design

Status: Admitted for implementation, B01, October 18, 2026. This is a direct server implementation,
not an interchangeable SQLite/PostgreSQL storage interface.

## Transactions and project boundaries

Use Go 1.27.2, PostgreSQL 18.6 and pgx/v5 v5.11.0 with pgxpool, subject to the
research dependency review and admission. The [current format-2 DDL](schema.sql) separates migration owner, security
Admin, API and worker roles. API/worker pools are capped at 16/4 connections per
process; optional authenticated Admin handling uses a distinct max-2 connection
pool per API process, never SET ROLE on an ordinary pooled connection. Installation,
backup and migration reserve the remaining connections under the hard 96 limit.
The public API must not use Admin credentials for ordinary data paths. Runtime must be neither owner, superuser nor BYPASSRLS. Explicit
project predicates and composite project/object foreign keys are mandatory;
forced row security provides defense against omitted predicates. A transaction
sets project scope locally only after the authenticated API selects a permitted
project. Reset by commit/rollback; never leave tenant state on pooled sessions.
Discovery has explicit own-membership/current-charter SELECT policies; it does
not expose historical policies or other members' grants. RLS is not a sandbox against an attacker holding the application's DB credential.

An API validates its mutual-TLS peer using the existing canonical identity and
certificate contracts, then reads current principal/membership/charter rows.
Shared authorization-row locks order commands against credential revocation,
epoch change and charter restriction. `FOR SHARE` is necessary: `FOR KEY SHARE`
does not block non-key security updates. Grant UPDATE only on a dedicated inert
lock column to permit locking while denying edits to authority fields. Use a
fixed lock order: installer anchor, application metadata, principal, memberships
ordered by project, project authority/charter, task/source heads, resource intents.
Read/command paths take shared authority locks; rare security operations start
with exclusive anchor/application locks to avoid shared-to-exclusive upgrades.
Mutable project usage and scheduler counters are separate from authorization rows. Multi-project operations are not implicitly supported;
explicit dependency snapshots must identify every authorized input.

Begin short READ COMMITTED transactions. Reserve `(project, principal, request)`
with a unique constraint, originating action and canonical body digest. An already committed receipt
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
Each successful dispatch advances its ordering ticket (not an execution fence).
A project cannot immediately win another round ahead of eligible projects with an
older ticket. Reserve a free one of 400 independent queue-slot rows and update its
project ready count in the same transaction; release on claim/cancellation. There
is no global queue-counter writer. Per-project cap is 100, active cap <=16. The
[workload](workload.md) distinguishes 200 dispatch opportunities, one-second free-slot
dispatch and 400-second admitted queue wait. Qualification must measure them.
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
[Recovery](recovery.md) defines the installer-owned nonportable activation anchor,
signed monotonic current-security witness, pending security operation/receipt and
fresh-credential restore. Security mutations are typed [Admin operations](contracts.md),
not an agent-provided whole-registry overwrite. Their global serialization blocks
ordinary requests only while publishing rare security changes. Public request
reservations cannot survive without a response; pending security work intentionally
persists as recovery debt in a separate table. API roles cannot read full global
snapshot bodies. Project verifier keys are projected in the same security transaction.
No agent/runner/provider private key belongs in the database or portable backup.
Cloud IAM, HA topology, independent off-host storage and real-provider recovery
remain qualification gates, not consequences of selecting PostgreSQL.

Metrics distinguish reads, committed commands, proposals/revisions, valid evidence,
governing promotions, intent commits, provider attempts and observed deliveries.
Record per-project pool/queue wait, tail latency, conflicts/replays, stale denials,
active leases, retry debt, DB/WAL/storage, process CPU/RSS and execution cost.
Never label accepted connections or metadata writes as delivered outcomes.

## Installation and migration boundary

The installer validates an empty destination, reviewed schema digest/version and
separate non-owner roles before creating the private activation nonce/configuration.
Use explicit schema-qualified queries and a fixed safe search path. Migrations
require a dedicated maintenance lock, recovering mode and verified independently
protected backup. Fail a newer schema version rather than starting an older writer.
No live SQLite import is supplied. A portable dump includes only `codevium`; inspect
its archive TOC and reject any anchor, role credential or unexpected object before
restore. Provision the fresh `codevium_anchor` through installer-owned DDL, never
from the dump. Validate the complete current signed security snapshot, immutable
content/references and operation reconciliation before atomic activation. A failed
migration remains recovering and restores to a fresh authority; it does not downgrade
by deleting history or silently restarting an older binary.

N02 source admission adds the [minimal worker allocation contract](../N01-go-worker/allocation.md)
inside the same PostgreSQL authority. Format-1 evidence is retained; format-1
writers/databases refuse the new candidate and no live/automatic migration is supplied.
