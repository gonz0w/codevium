# Production server test design

Status: Admitted for implementation, B01, October 18, 2026. The adjacent `budgets.json` freezes the
candidate production workload before its measurement. Admission does not mark
any of these product gates passing. B01's direct-SQL lab is supporting mechanism
evidence only; B02 must execute real authenticated API and worker paths.

| Test | Requirement | Independent acceptance oracle |
|---|---|---|
| BS-T01 | BS-01/02 | Two API processes use current mTLS identities and non-owner DB credentials. Cross-project reads/writes/receipt IDs/blob references and missing/pooled tenant scope deny. Concurrent revocation/rotation orders correctly; historical replay cannot bypass current authority. Authentication completion rechecks fresh DB time after authorization locks: expire a client/intermediate/root or project charter while blocked and require denial before a transaction is handed to the operation. Scripted certificate/clock tests are source regressions; actual blocked-transaction/native checks remain required. |
| BS-T02 | BS-02/04 | Hold project A's state while B durably commits within 1 s. Concurrent same-key/same-body requests return one receipt/effect; changed body rejects. Blackhole server-confirmed COMMIT acknowledgment, kill before COMMIT, then independently count rows and resolve by the same key. |
| BS-T03 | BS-03/06 | Independently compute canonical source/tree/revision identities from actual bytes. Test same-base contention, causal dependencies, canonicality, maximum sizes, post-publication corruption, unauthorized IDs and content/FK/receipt rollback. Accepted source cannot be overwritten by proposals. |
| BS-T04 | BS-05 | Two or more actual worker processes contend for persisted jobs. Lock one project/job; others continue. Kill a claimant at every durable boundary. Reclaim by DB-clock lease and increment epoch; stale heartbeat/result/provider attempt cannot succeed. Eligible projects cannot starve under the hot-project workload. |
| BS-T05 | BS-06/08 | Read/hash maximum 32-MiB incompressible content, reject +1 and quota overflow, enforce aggregate byte budgets. No JSON/base64 materialization or sort of full binary contents. Retention cannot remove live or uncertain references. Restore must preserve fresh byte hashes and all logical references. |
| BS-T06 | BS-07 | Real Go build plus independent HTTP oracle, signed exact-input evidence; deny self-attestation, tampering, stale policy/dependencies/claims and replay into another project. Acceptance and operation intent either both commit or neither. Count verified promotions separately from source publications. |
| BS-T07 | BS-05/07/08 | Real worker replacement/cancellation and qualified provider boundary: stable operation identity, resource fence, actual inventory/receipt reconciliation and honest partial/unknown/cleanup outcomes. Synthetic adapters remain explicitly labeled and cannot qualify a real provider. |
| BS-T08 | BS-08/10 | DB/client/API/worker process termination during load, with zero acknowledged-commit loss. Independently export a consistent metadata/content backup outside the primary failure domain; restore into a new instance, current security and external fences reconcile before activation. Measure recovery time and backup age. |
| BS-T09 | BS-09 | CV-T17: frozen sustained/burst workload over actual APIs, source/history and artifacts, multiple API/worker processes, independent durable counts, per-project fairness and classified overload. Record latency from scheduled arrival through durable response, including queue/pool wait and all retries. |
| BS-T10 | BS-10 | Recorded install/upgrade/rollback/backup/rotation procedure on each claimed OS/architecture, migration version/fence refusal, fresh dependency/advisory scan and actual platform/provider matrix. A cross-build is insufficient. |

## Frozen production capacity procedure

The exact fixture, route/byte mix, lease scheduling, independent oracle and queue
semantics are normative in [workload.md](workload.md) and [budgets.json](budgets.json).
Create 200 authorized repositories and 2,000 distinct clients with live owned tasks.
The 1,800-second window schedules 500 agent HTTP requests/s, including the required
200 heartbeats/s. Request intervals are independently phased; the four-second
aggregate mean is not a uniform think time. Report all route/byte counts, lag,
incomplete requests, denials, conflicts and retries from scheduled arrival.

Half of payload writes target ten hot projects, with 16 same-base contenders in
fault phases. Heartbeats stay with each agent's owning project. Repeat 1,000/s
bursts for 30 seconds every 300 seconds; account for worker/control and binary
source/artifact traffic separately without excluding their resource/latency cost.
Clear API backlog within 60 seconds. Fair scheduling is bounded by 200 dispatch
opportunities and one second with a free matching slot/no prior eligible backlog;
admitted executor queue wait/drain is at most 400 seconds, with 400 global and
100/project queue caps. First qualify >=1.25 actual build jobs/s spare service
capacity. Do not promise 200 build starts in ten seconds on a one-build/s service.

The candidate 4-vCPU/8-GiB PostgreSQL primary, two APIs, four worker controllers and
16-vCPU execution capacity have not been provisioned or qualified. The small B01
VM cannot pass this gate. No paid resource or sibling deployment is authorized.
Observe CPU/RSS, IO/WAL/disk, query/queue/pool wait, security recovery debt and
execution/model cost, and preserve every failed attempt.

The draft per-project content quota is 512 MiB: a hot project can retain about
90 distinct 4-MiB delivery artifacts plus source/history during this window.
The earlier 256-MiB draft would exhaust before the full hot-project trial. This
planning correction precedes production measurement and does not change the
B01 lab's 256-MiB owned-data cap or any existing M2 gate.

Concurrently drive one actual Go-build/independent-HTTP-validation promotion per
second and one synthetic observed delivery per second, with distinct 4-MiB
artifacts and retained input/evidence/intent lineage. Count attempted and completed
builds, successful evidence, governing acceptance, intent commits and observations
separately. Do not relabel synthetic delivery as real FWS/cloud support. Real
provider, isolated native BSD execution and self-hosting gates remain in the
canonical dependent issues. Qualification must retain failures rather than lower
these rates to fit the available machine.

Inject API and worker death, connection loss and database restart under traffic.
Measure the relevant RTO from loss to correct durable progress; a readiness ping
alone cannot pass recovery. Recover receipts/claims with exact original identities,
verify no duplicate acceptance/effect and no stale success, and retain all unknown
outcomes and cleanup debt. After an independently protected backup, restore a new
instance, compare canonical rows and fresh content hashes, apply current security
and fences, then resume clients. Explicitly restore a pre-revocation backup into a fresh
anchor: deny requests until current signed witness/floor and provider fences are
installed, and keep the revoked identity denied afterward. Inject witness-publication
and activation failure; pending operations must survive process replacement and
replay without rollback or duplicate authority. Test persistent TLS connections
across root revocation, exact request replay after original expiry/incarnation
change, and unknown receipt queries while another request is in flight. Off-host backup RPO is at most 300 seconds and
restore RTO at most 600 seconds; same-cluster dump/restore does not qualify that.

## Existing evidence and test reuse

Reuse K01 canonical identity/path/object corruption contracts, K02 certificate,
receipt, stale ownership, revocation and process replacement contracts, K03 typed
plan/effect/incarnation/partial-failure oracles, and K04 independent execution,
signed predicate, exact composition and atomic acceptance/intent contracts. Port
the assertions onto real PostgreSQL and server processes, not SQLite mocks. Keep
existing M2 tests/evidence intact, including K05's unqualified governed throughput
and retained observer failures. Their mechanism-specific mutex, local trust journal,
file lock, single connection and fixture timing are not production assumptions.

Evidence binds executable inputs, compiler/modules/image/schema, exact topology,
fixture/observer configuration, outcomes and all failed attempts. A candidate can
be admitted for implementation while these product tests remain unpassed. No
full production or scale claim follows from the B01 metadata result.

## First-work implementation increment

The owner-approved [frozen first-work contract](first-workflow.md) is traced to
BS-T01/02/03/04/08. `internal/server/workflow_test.go` exercises the actual staged
transaction functions through the existing pgx boundary: atomic controller
creation and quota/queue/ID rollback, nested exact payload fields, durable receipt
recovery, claim capacity and owner fencing, context-only checkpoints, task-backed
private publication, verified revision retrieval and checkpoint recovery through
a new API object. `command_assembly_test.go` also caps heartbeat at the narrowed
checkpoint deadline; the opt-in native heartbeat fixture now supplies a real
immutable checkpoint rather than a NULL checkpoint.

These are source/ordering regressions. Scripted rows do not qualify SQL/RLS,
concurrency, database durability, process restart, mTLS or COMMIT ambiguity.
The actual two-API PostgreSQL/fault/native acceptance for the new first-work
inputs remains NOT RUN, and the public dispatcher stays heartbeat-only. No
existing native result, failed attempt, capacity budget or BS gate is replaced.

The focused actual case is now implemented in
`internal/server/workflow_integration_test.go` and selected only by the separately
admitted `--first-workflow` option of the existing driver. It exercises actual
PostgreSQL/RLS, mTLS, concurrent claims, ambiguous COMMIT, pre-COMMIT process death,
restart and different-principal resume; see the frozen first-work contract above.
Its execution remains NOT RUN. The test-only child uses the same HTTP router;
production command activation remains held. Omitted-scope RLS is checked only
after independently counted durable task creation, with an authenticated scoped
positive control and a post-COMMIT unscoped pool check.
