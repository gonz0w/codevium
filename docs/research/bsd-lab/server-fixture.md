# BSD server component fixture and resource-observer design

Status: Source-only design, October 19, 2026, under
[ADR 0018](../../adr/0018-bsd-lab-platform-profiles.md). B02 #51 owns server work;
N01 #20 owns isolated execution. No runtime profile is admitted or executed.
Existing assertions, budgets and required CI remain authoritative.

## Component boundary and assertion transfer

Propose one exclusive FreeBSD 15.1 amd64 guest containing PostgreSQL, two actual
mTLS API processes plus replacement, an independent test driver and the compilers/
component workers needed by the chosen cases. Freeze exact patch/image, native Go,
pgx/PostgreSQL 18.6 packages, schema/roles, configuration, binaries and execution
map before admission. Unavailable exact dependencies are blockers, not permission
to substitute or claim availability from a cross-build.

The host only launches/transports/retains evidence under the
[VM contract](vm-ownership.md). No Linux Podman service is required by the proposed
profile. No product-controlled program/compiler/workload executes on the Mac.
Independent oracles derive expected bytes, durable counts and authority outcomes
separately from candidate self-report/generated tests.

The future packet must distinguish privileged fixture setup from unprivileged
runtime identities, preserve current mTLS and non-owner DB roles, and verify
PostgreSQL CA/name TLS. Use fixture-only trust inside the guest. No production
credential, agent forwarding, network exposure or role expansion is authorized.

| Production gate | Component assertions to port | Remaining integrated gate |
|---|---|---|
| BS-T01/02 | Current mTLS/project/RLS scope; persistent-connection revocation; independent-project durable progress; duplicate/changed-key denial; server-confirmed lost COMMIT and pre-COMMIT death with independent rows/receipt reconciliation | Full concurrency/security matrix remains open. |
| BS-T03/05 | Fresh canonical bytes, immutable publication, max 32-MiB incompressible content and +1 refusal, quota/reservation recovery, corrupt/foreign IDs and exact rollback | History/retention/restore and complete source paths qualify when implemented. |
| BS-T04/07 | Actual claims/epochs/cancellation when implemented; stale work denied, ambiguous effects and debt retained | Multiple workers/fair scheduling and real provider fences cannot pass through fake adapters. |
| BS-T06 | Real admitted Go build, independent HTTP oracle and signed exact-input evidence | Governing acceptance and intent must actually commit together; no self-attestation. |
| BS-T08/10 | Implemented process/DB restart, installation/rotation/refusal and fresh-anchor cases | Colocated copies do not establish independent backup/restore or OS support. |
| BS-T09 / CV-T17 | No component substitution | The complete frozen workload/topology remains required. |

Main baseline `1ce25fee139c7042cdc4cc175a1621ce7424eee9` covers server reads;
active draft PR #54 carries publication/receipt continuation. Before implementation,
reconcile against its exact reviewed source. This independent docs-only branch
does not copy/merge that runtime work. Unsupported cases stay NOT_IMPLEMENTED/
NOT_RUN, never passed by omission.

## Native resource-observer contract

Bind one semantic metric manifest and observer configuration to exact inputs.
Record units, native OS/kernel/tool identity, ownership, scope, origin/window,
inclusions/exclusions and bounded raw observations. Separate measurement failure,
workload failure, guest cleanup and host containment.

| Existing bound / evidence | BSD obligation before a pass |
|---|---|
| Positive per-API/control kernel high-water RSS, at most 512 MiB each; API high-water sum at most 1 GiB | Retain peaks for every required original/replacement identity and the conservative sum of individual peaks. Sampled maxima cannot certify kernel peaks. Missing, zero or ambiguous counters fail. |
| Database charged-memory peak at most 768 MiB; no OOM kill | Linux cgroup `memory.peak` includes more than PostgreSQL RSS. Establish equal-or-conservative BSD accounting of all DB descendants and applicable shared/cache/kernel charges, with complete scoped termination evidence. Until proved, return NOT_ESTABLISHED and fail. Never default missing OOM evidence to zero or replace it with a log grep. |
| Owned DB data at most 256 MiB; guest free space at least 4 GiB | Preserve the existing exact data/WAL/temp/log scope with bounded native observations. Missing/unreadable counters or unexplained exclusions fail. The 512-MiB production project quota is a different bound. |
| CPU, compiler waits, aggregate memory, retained state | Retain all applicable M2/production budgets. Distinguish per-process peaks, concurrent aggregate, conservative peak sums, charged memory and guest RAM. Exact aborted CPU stays unknown unless proved; conservative bounds cover the entire owned interval and descendants. |
| Separately ported M2 resource lane | Retain 30 normal/six interrupted schedules, five-ms poll policy, 50-ms active gap limit, original workload/CPU/RSS/storage gates and all failed history. Completion of the separate Mac lane is not a BSD lab beta gate. |

The existing component profile requires three API lifetime peaks plus its control
peak. Preserve its inherited [setup scope](../production-server/experiments/scope.md):
DB at most two CPUs, 64 connections and 256 process IDs; Go `GOMAXPROCS=4`;
owned new footprint at most 1 GiB; setup/download at most 600 seconds and
512 MiB compressed. The current bootstrap also has a 900-second container
lifetime ceiling and verified durability settings (`fsync`, `synchronous_commit`
and `full_page_writes` enabled). BSD enforcement/observation must be explicit,
not assumed equivalent to Podman flags. Bind each applicable cap to the exact
selected source; unresolved enforcement blocks readiness. These ceilings do not
grant acquisition, add time to the 180-second component measurement, or renew the
historical B01 300-second cumulative research budget.

Native per-process usage/peak/current-RSS interfaces are candidate inputs, not
an admitted observer. Before implementation selects them, cite the chosen release's
kernel interfaces/units and show how short-lived, replaced, reaped and detached
processes are covered. Establish final usage through the original sole native
owner where available. PID polling cannot prove complete lifetime coverage or
between-sample maxima. This design enables no kernel facility or security change.

Require a finite monotonic identity/measurement log and terminal coverage barrier.
Birth/exec aliases cannot permit identity reuse. Gaps, overflow, missing final
usage, observer replacement or an unreadable tail invalidate the metric. Stop
admission, retain failures and continue independently owned finalization under
the original deadline. Observer failure cannot revoke cleanup duties or renew time.

**Admission blockers:** complete BSD database charged-memory/OOM scope and
short-lived process accounting remain unproved. The first implementation must
fail closed for them. A decoder or synthetic trace cannot issue a passing BSD
qualification receipt.

## Time, evidence and planned failures

The future packet copies applicable limits from its exact current source, including
the server contract's 120-second test window and 180-second measured cap, plus
inherited setup/transport/work/cleanup limits. They do not extend a parent deadline.
New VM setup/teardown needs an explicitly bounded enclosing packet. Unresolved
values make it NOT_READY; these component numbers alone authorize no fixture.

Use one monotonic origin with finite work/cleanup/proof reserves. Charge retries,
queueing and transport; delayed phases receive less time. Unretirable native calls
block readiness. No fresh origin, automatic native retry or restart is admitted.

Evidence binds complete governed source/tool/package/image/schema/observer inputs,
actual guest topology/patch, test IDs/seeds/fault points, raw bounded logs/metrics,
independent outcomes, original owners/sole waits, closure and all unknown/failures.
No old Mac/Linux receipt or tree-identical squash supplies a new BSD run.

Independently specify offline cases for malformed/truncated/negative/zero/overflow
counters, wrong units, identity reuse, omitted short-lived work, missing/duplicate
final usage, concurrent versus summed peaks, missing shared/cache charges, unavailable
OOM proof, observer restart/gaps, blocked readers, capacity/deadline exhaustion,
changed input inventories, stale receipts and cleanup failure after workload pass.
These establish decoder/model behavior only.

Later scoped native cases must challenge actual DB/API/process replacement,
detachment and observer interruption. Forced VM retirement may establish outer
containment, while inner product/measurement cleanup stays failed. No native case,
build, probe or VM is authorized by this docs-only change.

## Capacity and bounded next implementation

The [production TDD](../../milestones/B-production-server/TDD.md),
[workload](../../milestones/B-production-server/workload.md) and
[budgets](../../milestones/B-production-server/budgets.json) remain normative:
200 repositories, 2,000 clients, 500 requests/s for 1,800 seconds including 200/s
heartbeats, 1,000/s bursts for 30 seconds every 300 seconds, two APIs, four worker
controllers and prescribed primary/execution capacity. Preserve scheduled-arrival
tail latency, queue/pool/retry cost, fairness, actual validation/promotion/delivery
counts, resource/cost and failure/restore gates. Off-primary backup RPO/RTO and
fresh-current-trust activation require their actual topology. One small BSD
component VM cannot qualify those integrated gates.

Next prepare source-only strict metric decoders, an inert ownership/measurement
state model with independently specified synthetic cases and a native-interface
feasibility table. Leave production entry points, runtime dispatch, default
profiles and CI untouched. Do not certify BSD absence or passing qualification.
Reconcile B02's exact source and resolve blockers before reviewing a finite native
effect/input/budget/cleanup packet under separate execution authority.
