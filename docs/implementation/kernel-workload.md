# Native command and proposal workload

K05's workload lane runs the compiled authority and real mutual-TLS machine
contract. It is part of `make product` and `make verify`. Exact executable inputs,
platform, all timings and composition identities are recorded under
`compiled_workload` in [work-results.json](work-results.json). This is component
qualification; K05 and M2 remain open.

## Workload and independent checks

The harness in [tools/kernel-workload](../../tools/kernel-workload/main.go) creates
one private disposable authority, enrolls the existing three fixture profiles and
uses delegation to obtain eight active tasks. Eight workers start at a barrier
and each write 125 distinct checkpoints. Each latency sample starts before client
serialization and ends after the authenticated durable response. The harness
retains all 1,000 durations, p50/p95/max and their resulting receipts in memory.
The admitted command p95 limit remains 250 ms.

Before the crash, the first and last receipt from each worker must replay the
exact response. Changing the payload under the same request identity must fail.
After SIGKILL and wait, an independent read-only SQLite connection checks every
request digest, canonical response and exactly one checkpoint audit event. Restart
must retain the eight final contexts, invalidate ownership, reject all eight old
incarnation commands and permit fresh claims. This does not assume a lost response
can be replayed under an obsolete incarnation.

Composition uses seeds 17/29/43, three repetitions per seed, and independent-file
versus shared-file placement: 18 **proposal** rounds, separate from the required
30 full delivery scenarios. Eight builders prepare and publish concurrently.
Every resulting full dataset has exactly 50 regular files of 64 KiB. A recorded
PCG permutation selects serial prefix-composition/repair order. Original proposal,
composition and explicit repair revision IDs are retained. The shared-file case
requires seven rejected overlapping whole-path proposals and one explicit repair
per rejected proposal; the independent-file case requires none. The factory does
not infer semantic merges from disjoint positions in a file.

An independent oracle specifies each expected full file, including all untouched
bytes, for every prefix. After shutdown it reads each durable tree and blob through
a read-only connection, checks canonical tree identity, modes, exact file count,
lengths and expected blob hashes. A structurally valid composition that drops an
edit must fail. Queue timing includes concurrent preparation, uploads, waiting,
prefix composition and explicit repairs; it ends at the successful composition
response. The later independent disk oracle is outside that timing. Each round
reports all eight durations, elapsed time, proposal edit rate and conflict/repair
counts. The two-second composition target is enforced for this component lane.

Content is constant across a seed's repetitions; each repetition still creates
new immutable change/revision identities and a distinct request history. The first
round uploads content, while subsequent rounds can reuse already visible immutable
blobs. No cache is represented as a fresh cold upload. All rounds share retained
history and their storage costs. Unique regular-file logical bytes after shutdown
include the entire authority root: DB/WAL/SHM when present, source/artifacts,
scratch/staging, security, logs and provider directories. Hard links count once by
device/inode; symlinks and other unexpected types fail the inventory. External
pinned tools/caches and the report outside the authority are excluded. This final
inventory is not a peak-storage or RSS/CPU measurement.

## Findings and implementation decision

An exploratory version changed all 50 file payloads on every repetition. It
reached 33,497,490 retained blob bytes and failed uploads during the seventeenth
round, near the admitted 32-MiB source pool bound. Its failed private report and
authority were retained. The final workload repeats the declared per-seed payload
instead; it does not raise any product limit. This exploratory run used uncommitted
tooling and is not qualification evidence.

The initial complete exploratory run measured roughly 34-ms command p95, but
shared-file proposal rounds achieved approximately 6–9 edits/second. Inspection
found that blob visibility summed four complete witness counts, including scans
of private upload receipts even for already published source. The implementation
now checks bounded existence witnesses in order and stops at the first match.
Principal/objective restrictions and completed-upload requirements are unchanged.
Regression coverage checks private partial/completed uploads, cross-principal API
denial, unreferenced blobs, published sharing and query-error refusal. No schema,
dependency, cache service or acceptance interface is added.

At signed executable candidate `d752ab6db0068bfd14263d9377592ce3252b8f18`, the
recorded command p50/p95/max were 31.31/33.72/36.51 ms. All 1,000 receipts survived
SIGKILL; 16 exact replays and eight stale-incarnation rejections passed. The 18
rounds produced 144 independently checked composition prefixes and 63 explicit
shared-file repairs. The maximum queue duration was 963.18 ms, and proposal rates
ranged from 8.31 to 27.45 edits/second. Final managed logical bytes were 21,186,551.
These are measurements of the declared component workload on the pinned native
profile, including retained history and warm reuse; they are not a general SLO.

## Remaining qualification

`component_gates_passed` covers the durable command, structural composition,
repair and final inventory checks described here. Every proposal rate is reported,
including rates below the admitted ten accepted changes/second target. The report
also records whether every proposal round reached that numerical target.

`governing_acceptance_throughput_qualified` remains **false**. These nonexecuted data
proposals do not match the governed Go fixture allowlist, so their composition
responses are not source promotions and cannot pass the accepted-change throughput
gate. That gate needs a separately admitted workload/independent contract or an
explicit evidence-backed design decision; a proposal benchmark cannot weaken the
current proof boundary. The existing compiled lifecycle still requires independent
Go build/oracle evidence for promotion.

The [30-scenario native lifecycle lane](native-resources.md) and
[interrupted resource lane](interrupted-resources.md) separately record native
process RSS/CPU, build/control time separation and scenario storage/recovery
budgets at their exact executable inventory. Their evidence does not turn this
component's proposal rates into governing acceptance throughput; that gate and
the complete M2 failure-matrix audit remain open. This component does not qualify
arbitrary source execution, real providers, multiple hosts or production scale.

[ADR 0010's governing timing and coverage audit](qualification.md) now records
actual promotions in the separate native Go/HTTP lifecycle. It charges preparation,
negative/positive validation and observed commit without build-time subtraction.
That three-agent/five-file rate remains distinct from this eight-builder proposal
workload and cannot qualify the admitted governed workload or its 10/second gate.
