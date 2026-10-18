# Production server test design

Status: Draft, B01, October 16, 2026. The adjacent `budgets.json` freezes the
candidate production workload before its measurement. Admission does not mark
any of these product gates passing. B01's direct-SQL lab is supporting mechanism
evidence only; B02 must execute real authenticated API and worker paths.

| Test | Requirement | Independent acceptance oracle |
|---|---|---|
| BS-T01 | BS-01/02 | Two API processes use current mTLS identities and non-owner DB credentials. Cross-project reads/writes/receipt IDs/blob references and missing/pooled tenant scope deny. Concurrent revocation/rotation orders correctly; historical replay cannot bypass current authority. |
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

Create 200 authorized repositories and 2,000 distinct credentialed clients. Each
repository begins with 128 independently generated 8-KiB files and 100 immutable
history revisions, changing one file per revision while retaining causal parents.
Use a recorded deterministic seed and hash all fixtures. Execute the 1,800-second
steady window at 500 scheduled requests/s with one outstanding request per agent;
55% reads/discovery/history, 20% checkpoints/heartbeats, 10% exact-key replay,
10% new revision proposals, 5% validation/delivery status. Fairly distribute
clients and verify every client/repository performs actual requests. Report
rounding, scheduling lag, incomplete requests, denials and conflicts; do not
silently drop delayed requests or exclude retries from latency.

Half of mutations target ten hot projects with 16 same-base contenders in the
fault phases. Repeat a 30-second 1,000-request/s burst every five minutes. Admit
bounded work and classify every rejection; drain overload within 60 seconds and
serve eligible quiet-project jobs within 10 seconds. Include application byte
budgets, pool saturation and persistence failures, not just a large connection
count. Observe CPU/RSS, IO/WAL/disk, query/queue wait and execution/model cost.
Budgets name a candidate 4-vCPU/8-GiB PostgreSQL primary, two APIs, four worker
controllers and independently provisioned execution capacity. That topology has
not been provisioned or qualified; the smaller B01 VM cannot establish this gate.
No paid resource or sibling deployment is authorized by this test design.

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
and fences, then resume clients. Off-host backup RPO is at most 300 seconds and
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
