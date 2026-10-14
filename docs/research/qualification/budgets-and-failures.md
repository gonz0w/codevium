# Autonomous workload budgets and failure gates

R10 findings and proposed M2 test inputs, October 14, 2026. These are research
inputs to R13; the integrated product has not run or been admitted.

## Executed composition workload

The existing `compose` function is measured in `TestCompositionWorkloadMeasurements`:
1/2/8/32 simultaneous Go proposal builders, 1 KiB/64 KiB/1 MiB files, independent
files versus disjoint positions of a shared file, three repetitions, fixed seed 17.
A start barrier lets all builders read one immutable starting view. One coordinator
accepts in index order, rejecting stale whole-file reads and explicitly repairing
them against the current view. Final checks require every edit to survive.

This is concurrent proposal preparation and serial acceptance, not a distributed
scheduler benchmark. The retained-content metric counts distinct baseline,
proposal and repair bytes by SHA-256; it excludes manifests, database pages,
indexes, receipts and backup overhead. Allocated bytes are the Go process's
TotalAlloc delta. Sampled heap is HeapAlloc after each acceptance, not peak RSS
or a hard memory limit. Queue-inclusive p95 covers proposal building and waiting
for preceding repairs; elapsed/throughput also includes per-acceptance memory
sampling and retained-content hashing. CPU time, disk latency and network latency
are not measured. Go race instrumentation is enabled; no extrapolation to a
production service or multiple hosts is justified by these three repetitions.

The complete 72-row matrix and exact executable inputs are in
[results.json](../state-composition/results.json). Exploratory guardrails were
written in [the plan](README.md) before execution. Failure flags remain in each
sample; the runner refuses incomplete or duplicate workload matrices. Research
CI requires correctness and complete measurement, not stable performance on a
shared development host. K05 must enforce admitted product budgets separately.

At 32 agents, shared-file proposals cause 31 stale-read conflicts/repairs per
round; independent files cause zero. That structural result is deterministic.
Repair preserves every disjoint edit but adds copying/hashing and serial work.
Keep ADR 0003's snapshot/change identity for the small M2 proof. Do not declare
whole-path editing the final scalable source experience. A follow-up should
compare finer-grained read/write operations, patch identities and dependency-aware
repair with this same oracle, including overlapping edits and poisoned oracles.
No new merge algebra or dependency is selected without that evidence.

## Proposed integrated M2 budgets

R13 may admit or revise these explicitly. They are unqualified targets, not
observed product behavior. Start with one macOS ARM64 control authority, three
synthetic agent identities, at most eight active work items, 50 files, <= 64 KiB
per file, <= 32 MiB accepted source, two synthetic adapters and <= 16 live owned
resources. The 32-agent/1-MiB matrix is research pressure, not a support promise.

| Gate | Proposed measurable limit |
|---|---|
| Coordination | p95 authenticated command-to-durable-receipt <= 250 ms across 1,000 commands; useful accepted source changes >= 10/second under eight concurrent 64-KiB proposals. |
| Composition | p95 preparation/queue/repair/acceptance <= 2 seconds at eight proposals; at most one repair per disjoint shared-file proposal per fixed-base round, all edits preserved. |
| Recovery | Controlled logical lease expiration transfers ownership in one transition; restart-to-inspection <= 2 seconds; reconcile a synthetic unknown create <= 5 seconds and <= 3 observe attempts. |
| Scenario | Complete each seed within 30 seconds excluding a separately bounded 90-second trusted fixture build; no routine approval event. |
| Limits | Control process sampled RSS <= 512 MiB; managed state including retained content <= 256 MiB for the declared fixture; process count and output are bounded by the admitted facility. |
| Effects | <= 32 mutating operations; <= 3 attempts per operation; objective deadline 120 logical seconds; zero dispatched effects after revocation/fencing checks fail. |
| Cleanup | Successful fixture teardown <= 5 seconds; zero owned resources/processes/mounts remain. A failure retains named unresolved IDs and does not report complete. |
| Restore | Backup/restore of the declared <= 32-MiB source plus receipts/intents <= 5 seconds; integrity, digests, accepted generation, budget and unfinished effect IDs preserved. |
| Evidence | Zero accepted stale/forged/revoked/wrong-class results; 100% required input/requirement bindings; TTL 60 logical seconds and current policy/trust rechecked at commit/dispatch. |

Timing uses monotonic wall time for latency and separately injected integer
logical time for leases, expiry, retry and budget state. Never replace latency
measurements with the injected clock. Fixed seeds 17, 29 and 43 select reproducible
agent/event schedules; persist the schedule and injection point with each result.
Repeat each integrated seed 10 times on the exact committed platform. Report all
samples, p50/p95/max, errors and cleanup, with no successful-run-only filtering.
Product resource measurements must include process RSS/CPU and on-disk state;
research HeapAlloc/retained-content values cannot satisfy those gates.

## Independent failure matrix and traceability

The governing scenario/oracle lives outside candidate-writable inputs. Test
selection, budget policy and evidence-class authorization need separate authority.
The following table specifies the integrated gate and identifies constituent
research evidence. Existing component success does not make CV-T10 or CV-T16 an
already passing end-to-end scenario.

| Test | Fixed injection and expected gate | Evidence / remaining integration |
|---|---|---|
| CV-T01 | Two candidates share a base; stale acceptance cannot overwrite the winner. | Source/SQLite contention fixtures; integrate source transaction and protocol. |
| CV-T02 | Change positive/negative dependency or policy/trust epoch before commit; reject stale evidence. | Composition, evidence and transactional epoch fixtures. |
| CV-T03 | Cache and expiration pass separately; combined expired hit fails; repair passes protected oracle. | Independent session oracle and exact composition identities. |
| CV-T04 | Kill before checkpoint/after committed effect intent; replace owner; reject old epoch. | Process-loss and protocol fixtures; measure complete recovery wall time. |
| CV-T05 | Lose create receipt; look up stable request binding rather than blindly creating again. | Existing execution plus cross-adapter lost-receipt fixture; exactly one resource per logical identity. |
| CV-T06 | Change observed synthetic state after release; record drift and converge within retry budget. | Native-plan model; integrate persisted observation and health evidence. |
| CV-T07 | Exhaust attempts/budget or revoke before dispatch; zero new unauthorized effects. | Authority fixtures; integrate shared accounting and current dispatch checks. |
| CV-T08 | Substitute each input/artifact/class; reject incompatible attestation. | DSSE-framed attestation/verifier fixture; admit transport and issuer lifecycle. |
| CV-T09 | Fail downstream deletion; keep dependent/upstream resources and named cleanup debt; retry safely. | Cross-adapter retirement/restart fixture; include process and filesystem inventory in M2. |
| CV-T10 | Run fixed agents through repair, delivery, drift, cleanup and restore with no human event. | Required integrated K05 scenario, not yet executed. |
| CV-T11 | Kill before/after COMMIT, backup/restore accepted content and unfinished effects; advance authority epoch. | SQLite process kill and backup fixtures; integrate restore activation and worker fencing. |
| CV-T12 | Remove capability, use unknown adapter or unavailable real service; fail preflight before effects. | Qualification preflight fixture and read-only suite capability inventory. |
| CV-T13 | Console preserves authorization, focus, freshness and reduced motion. | R12 mapping only; browser/product UI qualification deferred beyond console implementation. |
| CV-T14 | Local/cloud profiles discover identical contract; replace from durable context; hosting grants no effect rights. | R07 profile and R09 placement fixtures; real identity/transport/hosting qualification remains later. |
| CV-T15 | No lab or external orchestration; substitute adapter names, wait for upstream readiness, fail downstream after upstream success, reconcile and retire. | New persisted synthetic dependency fixture. Real cross-provider behavior is unqualified. |
| CV-T16 | Run the declared workloads and report all latency/throughput/resource/conflict/repair/recovery metrics against admitted limits. | Executed composition matrix; integrated product timing, RSS/storage and recovery remain K05 gates. |

## Multi-adapter observations

`TestProviderNeutralDependenciesAndPartialFailure` uses two synthetic adapters,
then substitutes both adapter names without changing the core scenario. An
upstream resource becomes ready, a downstream create fails, and the saved record
retains upstream success plus the failed intent. A replacement rejects the old
epoch. A later lost downstream receipt is recovered through the stable owned
identity without a duplicate. Cleanup failure retains upstream resources; a later
retry removes owned resources while preserving a foreign resource.

`TestDependencyPreflightReadinessAndAuthority` rejects a missing capability,
unauthorized/unknown adapter and invalid dependency order before any upstream
create. An unready upstream blocks downstream effects. Revocation prevents a new
run from mutating state. These are fixture semantics with in-memory provider
state and rename-based control records, not an integrated database, authenticated
provider transport, distributed transaction or general DAG scheduler.
