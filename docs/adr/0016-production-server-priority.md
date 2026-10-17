# Production server priority and PostgreSQL direction

Status: Accepted product direction and execution priority; server implementation
requires B01 admission. Date: October 16, 2026.
Authority: owner instruction in the architecture discussion: production high
volume from the first release, thousands of agents across hundreds of repositories,
fast delivery and efficient token use. Bounded experiments remain authorized.

## Decision

The first production release must support the declared high-volume server
workload. Local proof completion is no longer the critical path. PostgreSQL is
the selected server metadata direction; do not build further production features
around a single SQLite writer or a global command mutex. SQLite remains historical
M2 implementation/evidence, with any future local mode justified separately.
Do not maintain two production storage backends by default.

Preserve immutable identities, scoped authority, dependency checks, independently
governed acceptance, durable receipts/intents, fencing and honest partial outcomes.
Reuse their contracts and regression cases. Their SQLite-specific mechanisms are
implementation details to replace, not production architecture constraints.

Use pooled PostgreSQL transactions scoped to project/work/resource invariants;
independent projects must progress concurrently. Use durable content-addressed
storage for source/artifact bytes, with explicit publication, reachability,
backup and garbage-collection semantics. Scale API and execution capacity
independently, with durable claims, backpressure, fairness and bounded retries.
Prefer Go and a small number of justified services. No broker, generic storage
abstraction, PostgreSQL extension or new orchestration platform is preselected.

This is an architectural direction, not admission of a driver, schema, deployment,
HA mechanism or production support claim. B01 resolves those through one bounded
transaction/failure/load experiment and admits the server PRD/EDD/TDD. PostgreSQL
alone cannot remove application serialization or qualify end-to-end capacity.

## Evidence and alternatives

- The owner establishes the required workload and first-release priority.
- [Current execution](../../internal/store/commands.go) holds one mutex across
  commands; [storage](../../internal/store/store.go) uses one connection and a
  local exclusive authority lock. This is a structural concurrency boundary.
- [ADR 0005](0005-state-composition-protocol-evidence.md) expressly limits SQLite
  to the bounded proof and requires a new design for multiple writers or hosts.
- [Recorded results](../implementation/work-results.json) leave governed
  throughput unqualified. They provide no thousand-agent/multi-project evidence.
- [SQLite's guidance](https://www.sqlite.org/whentouse.html) identifies concurrent
  writes and multi-server write-intensive workloads as reasons to consider a
  client/server engine. [PostgreSQL concurrency control](https://www.postgresql.org/docs/current/mvcc-intro.html)
  supports the selected direction, without establishing Codevium capacity.

Per-project SQLite shards would introduce routing, ownership transfer, backup and
cross-project coordination work before establishing the required server. Continuing
the global writer leaves independent projects serialized. Choose PostgreSQL now;
reopen only for a demonstrated unmet requirement, not another generic comparison.

## Execution and acceptance

B01 is ready immediately and does not depend on K05 completion. B02 implements
and qualifies the admitted production server in the same integration outcome;
research, design and implementation are checkpoints on one branch/PR. Existing
runner/project/delivery work follows the production design rather than waiting
for SQLite fixture throughput. Preserve all failed M2 evidence and open gates;
priority changes do not mark them passed or authorize weakening current checks.

CV-024 / CV-T17 add first-release production capacity to the product/test contracts.
Use 2,000 active agents across 200 repositories as explicit initial planning
dimensions, not a claim or an owner-specified exact capacity. B01 must freeze
request mix, think times, source/history sizes, same-project contention, burst and
sustained rates, latency/error/queue/resource budgets, test duration, host capacity,
and recovery/RPO/RTO before measuring. Count durable commands, revision publication,
governing acceptance and observed delivery separately; concurrent connections or
declared dimensions cannot establish active-agent capacity.

Exercise real PostgreSQL, multiple API/worker processes, project isolation,
duplicate/ambiguous commits, stale claims, authority changes, content publication
failures, database/API/worker restart and backup/restore under load. Budget compiler
and provider capacity explicitly; synthetic outcomes cannot qualify actual delivery.
Record exact supported platforms, topology, costs and remaining failure limits.

Timebox research around those unresolved boundaries. Run focused contract checks
during implementation and one assembled qualification at the release candidate;
repeat expensive suites only for affected changes or unresolved failures. Do not
spend further batches tuning the superseded local proof toward production scale.
