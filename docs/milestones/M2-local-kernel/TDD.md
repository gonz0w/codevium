# M2 independent test and qualification design

Status: Admitted for bounded implementation; [admission record](admission.md). Product tests are
unimplemented until K01–K05 record passing evidence. Related: [PRD](PRD.md),
[EDD](EDD.md), [schema](schema.sql), [numeric gates](budgets.json).

## Evidence classes and test ownership

The existing research fixtures establish design inputs, not passing product gates.
[Native admission probes](../../research/admission/README.md) qualify the selected
Go driver/TLS mechanisms only on their pinned macOS ARM64 profile. K01–K05 tests
exercise the implemented packages/API and actual compiled sample service. The
independent oracle and budgets are controller-governed artifacts; candidate tests
cannot redefine an expected result or weaken a failing budget.

No real-model, native BSD isolation, real-provider, power-loss, multi-host or
browser-console result is inferred. Cross-builds, hypothetical facility offers,
synthetic agent placements and signed evidence labels cannot upgrade those classes.
CV-T13 is deferred to the actual console slice under R12's acceptance plan.

## Requirement/test/issue traceability

| Requirement | Gate | Mandatory implemented fixture | Issue |
|---|---|---|---|
| CV-001 | CV-T03, CV-T10 | Persisted objective/charter/independent contract, terminal output and event history. | K02, K04, K05 |
| CV-002 | CV-T01, CV-T11 | Blob/tree/revision round trip, accepted pointer, killed writer and backup/restore reachable source. | K01, K05 |
| CV-003 | CV-T01, CV-T02, CV-T03, CV-T16 | Three isolated source views, positive/negative reads, member identity, conflicting writes, shared-file repair and measured queue cost. | K01, K04, K05 |
| CV-004 | CV-T04, CV-T05, CV-T14 | Persisted checkpoint/receipt, old epoch/incarnation rejection, unknown-effect reconciliation and client replacement. | K02, K03, K05 |
| CV-005 | CV-T05, CV-T06, CV-T09, CV-T15 | Two persistent synthetic adapters, staged dependencies, replacement/import/drift/retirement and partial failure. | K03, K05 |
| CV-006 | CV-T02, CV-T08 | Actual artifact substitution, independent signature/issuer/class/current epoch and exact input bindings. | K04, K05 |
| CV-007 | CV-T07, CV-T10 | Automated promotion/repair and durable budget/revocation blocks; zero approval events. | K02, K04, K05 |
| CV-008 | CV-T12, CV-T14 | Authenticated schema/facility/adapter discovery and unsupported operation rejection. | K02, K03, K05 |
| CV-009 | CV-T12, CV-T15 | Synthetic adapter operation matrix; explicitly no FWS provisioning support. | K03, K05; real D01 later |
| CV-010 | CV-T13 deferred | Future authorized API projections and real browser gates; no UI required for M2. | R12 input; later console slice |
| CV-011 | CV-T04, CV-T07, CV-T14 | Current certificate/charter/epoch checks, bounded queues/effects, credential exclusions and trusted fixture allowlist. | K02, K03, K04, K05 |
| CV-012 | CV-T11 | Current security journal/activation, source and recovery rows, corrupt/unsupported backup rejection, private key exclusion. | K01, K02, K05 |
| CV-013 | CV-T14 | Identical local/cloud machine contract, capability discovery and durable checkpoint resumption without transcript. | K02, K05 |
| CV-014 | CV-T12, CV-T15 | Core runs with arbitrary synthetic adapter names and zero lab/external orchestrator dependencies. | K03, K05 |
| CV-015 | CV-T10, CV-T15 | One durable source→build→acceptance→plan→delivery→repair→cleanup lifecycle with explicit partial outcomes. | K02–K05 |
| CV-016 | CV-T16 | Complete admitted workload/latency/throughput/RSS/CPU/storage/conflict/repair/recovery observations and limits. | K05 |

## K01 source/store gates

Test empty/binary/executable files, empty directories, relative symlinks, rename,
exact modes, stable change identity across revisions and canonical member ordering.
Round-trip through the real admitted SQLite driver, close/reopen and materialize
from persisted objects. Different causal members cannot reuse composition identity
merely because source bytes match. Verify every typed ID and manifest-entry/blob
relationship; reject missing/incorrect blobs, malformed canonical JSON, missing
or foreign-object dependencies, duplicate entries and corrupt content before output.

Reject absolute/traversing/case-colliding paths, symlink ancestors/escape targets,
preexisting destinations and controller/governing directory overlap. Assert the
foreign sentinel remains unchanged. Immutable updates, failed inserts, concurrent
acceptance from one base and injected COMMIT failures preserve the old accepted
view; at most one wins, with exactly one reservation/request receipt. Historical
reads are stable. An unsupported schema and a second writer fail before mutation.

Owner-only initialization and scratch capabilities must not expose arbitrary host
paths. A source tree may be stored without becoming executable. Exhaust source,
file/chunk/request/state bounds; incomplete uploads and changed same-ID payloads
cannot become referenced source or silently pass on replay. This is storage and
path correctness under the trusted local profile, not a native hostile-user test.

## K02 identity, work and recovery gates

Use real ephemeral loopback TLS with the pinned Go standard library. Unknown CA,
missing/expired/aliased/unregistered certificate, TLS 1.2, revoked/newly rotated
fingerprint and wrong role/scope must fail. Explicitly demonstrate reused HTTP
connections for revocation and expiry, and deny them before allocation/receipt
reveal. Requests with a forged identity header/body gain no authority. Assert
current registry/policy inside the same mutation boundary as state/accounting.

Exercise duplicate/unknown/case-aliased/trailing JSON, wrong schema, oversized
headers/body/output, wall expiry, unsupported action and stale task/source/base
preconditions. Errors are bounded/redacted and preserve state. Concurrent duplicate
requests yield one mutation/receipt; changed payload under one ID conflicts.
Read/discovery refresh current preconditions without requiring stale ones.

Persist and restart before/after each checkpoint/claim/COMMIT. Claim at controlled
logical lease expiry advances owner epoch; old owners cannot publish/dispatch.
Client B recovers candidate/read-set/pending-effect context without client A's
transcript. Narrow child scope/deadline/shared budget, reject escalation and stop
new descendant work after parent cancellation. Attempt/lease/budget state cannot
reset across retries, replacement or restored authority. Every blocked transition
has a durable reason/next action, never a required approval event.

Publish current security journal, kill before DB synchronization, reopen and deny
dispatch on mismatch. Missing/invalid/permissive journal or credential files block
activation. Rotate/revoke in the journal then sync DB; old keys remain denied.
Control restart/restore generates a fresh incarnation and fences every provider
before active dispatch. Old incarnation cannot be reused even if a backup has the
same numeric task epoch. Restore logical time from the nondecreasing high-water.

## K03 infrastructure gates

Exercise every admitted synthetic operation, typed value/state/field rejection,
unknown properties, missing/cyclic dependency, staged output binding and whole-DAG
capability/grant preflight. Invalid downstream capability must prevent upstream
mutation. Reobserve generations/readiness before effects; stale plans, foreign
ownership or changed capability content reject/replan.

Kill worker before intent, after intent, after provider durable mutation and before
receipt, after receipt and before reconciliation. Provider state is independently
persistent and survives control replacement. At each boundary verify exact request,
parameter, resource and reservation identities. Same token with changed parameters
conflicts. Zero duplicate resources after ambiguous create; unresolvable ambiguity
blocks instead of inventing absence. Provider fencing rejects stale incarnation/
worker epochs under its mutation lock; already completed effects stay visible.

Fail downstream after upstream success, reload the control process, reconcile and
retry against both adapters; assert preserved upstream state and no hidden rollback.
Change upstream readiness between plans, substitute adapter names and repeat without
lab services or external Git/IaC/CI orchestration. Replacement keeps old service
until new readiness; old-service retirement failure remains debt. Import is explicit
and separately authorized. Reverse cleanup retains dependencies on downstream
failure, preserves foreign resources and proves final owned absence.

## K04 oracle, build and promotion gates

The governed fixture manifest pins exact base/candidate/repair source variants,
stdlib-only build module/tool/argv and independent oracle artifacts. Attempts to
change the oracle/policy/fixture manifest under ordinary agent authority fail.
A non-allowlisted tree or source-provided script never starts a process. Watchdog,
output and trusted process-group cancellation leave a verifiable cleanup inventory.
Source outside the fixed fixture may be stored, but never executed by M2.

Build and hash the actual fixed Go service variants. Independently issue session
requests at the logical boundary before/at/after expiration, including cache hits,
and inspect escaped status HTML. A and B pass separately, A+B fails the same
oracle, and repair produces fresh source/composition/artifact/evidence identities
that pass. Generated tests or a changed textual merge cannot replace that oracle.

Verify the full predicate: signature/purpose/schema; issuer epoch/revocation/class/
scope; source/composition/member, oracle/policy/tool/environment/capability/trust
bindings; actual artifact bytes; required IDs/outcome/time. Tamper every field and
substitute bytes independently. A signed simulator/candidate result cannot become
native/provider/independent evidence merely by changing a label. Revoke/change
policy between verification and acceptance; atomic commit must reject stale proof.
Promotion/repair under standing authority proceeds without a human event.

## K05 integrated scenario, budgets and measurement

Run the PRD's full scenario through the real API/CLI, store, scheduler, fixture
build/oracle and persistent providers with the console absent. Seeds 17/29/43 each
run ten times and select recorded deterministic interleavings/failure points.
Store the complete schedule, injections and results, including failed runs. Use
controlled logical time for state and real monotonic time for latency. Never use
a fake clock to make an elapsed-time gate pass.

Load [budgets.json](budgets.json) as the governed numeric policy and enforce every
applicable field. Use 1,000 durable commands for command p95. For composition, use
eight concurrent proposal builders/tasks across the registered fixture profiles,
64-KiB files, independent/disjoint shared-file cases, then require preserved edits,
<= one repair per stale disjoint proposal, p95 <= 2 s and >= 10 accepted changes/s.
The separate 32-agent/1-MiB research matrix is comparative pressure, not an M2 SLO.

Measure control and trusted-build RSS independently with bounded native macOS
process sampling; report CPU user/system seconds and sampling period (<= 50 ms),
plus `getrusage` child usage at wait. Enforce <= 30 CPU seconds for the control
process and <= 180 CPU seconds for the trusted build per full scenario. Go heap is additional diagnostic data, never
a replacement for RSS. Measure actual project bytes including DB/WAL/SHM, retained
source/artifacts, staging, security/provider state and logs; avoid double-counting
hard links, and list exclusions. External pinned tool caches are reported separately
and excluded from the managed-state cap. Verify build <= 90 s, control scenario
<= 30 s excluding build, and each process/state/resource bound. No unsupported
performance claim follows from a sample that omits a metric.

Restart-to-authenticated-inspection <= 2 s; unknown-effect reconciliation <= 5 s
with <= 3 observes; cleanup <= 5 s with zero owned resources/processes/mounts;
backup/restore <= 5 s for the declared dataset and records. Charge attempts/effects
against persistent limits and require zero stale accepted effects and zero approval
events. A failed cleanup/metric remains a failed or blocked gate, not successful
completion with a warning. Report p50/p95/max and all counts, RSS/CPU/bytes, attempts,
conflicts/repairs and cleanup for the exact source/tool/platform candidate.

## Backup, restore and migration

Use real driver backup with committed source, checkpoints, reservations, request
receipts and an unfinished operation. Kill before/after COMMIT and validate reopening
old/new state respectively. Independently check SQLite integrity/foreign keys,
manifest/blob hashes and restored accounting. Replace a source blob/snapshot digest,
remove a reachable object or raise schema version; restoration must fail closed.
An injected migration failure rolls back schema/version together; no downgrade.

Activate a backup while current security has a later revocation/time high-water.
The old principal/lease/incarnation cannot resume; unfinished dispatch becomes
unknown and is reconciled against live provider state before active mode. Backup
before a successful provider mutation and lose its receipt; restoration still finds
one resource via the saved operation. Also inject a current owned resource missing
from restored intents: retain orphan debt and block new dispatch, without deleting
foreign state or fabricating post-backup accepted source. Missing current security
never falls back to backup credentials. Exclude every private key/secret canary
from database backup and exported evidence.

## Recorded evidence and completion rule

K05's [delivery trace](../../implementation/delivery.md) maps the implemented
release/readiness/COMMIT/restore/drift/retirement cases to these gates. The compiled
CLI scenario also enforces selected restart, reconciliation, backup/restore and
cleanup elapsed limits for its exact accepted artifact and retained provider state.
That single capability run does not establish the complete 30-run matrix,
workload distributions or native RSS/CPU/storage qualification. The separately
[recorded interruption cases](../../implementation/verifier-recovery.md) cover
signer loss, compilation cancellation, paused-build owner rotation, group/cache
retirement, replacement races, foreign ownership refusal and persistent exhaustion.
All launches must respect the additional four-session/three-replacement bound;
missing counters cannot reset it, and current-security restore must preserve it.
Keep the full integrated gates open until all required evidence
exists at one candidate.

The [native workload lane](../../implementation/kernel-workload.md) adds 1,000
real TLS checkpoint receipts, SIGKILL durability/epoch checks and 18 seeded
50-file/64-KiB proposal rounds with an independent byte oracle. Its queue timings
end at structural composition; its later disk oracle is outside that timing.
These nonexecuted data proposals are outside the Go fixture allowlist. Report
their rate explicitly as proposal throughput and leave governed accepted-change
throughput unqualified. Do not relabel these 18 component rounds as the 30 full
scenarios or use their post-shutdown inventory in place of peak process resources.
This narrows evidence claims without changing any admitted numeric gate.

The [native resource lane](../../implementation/native-resources.md) executes the
30 full seeded schedules with actual compiler wait accounting and five-ms native
sampling, retaining real sample gaps, conservative control CPU bounds, complete
RSS/state traces, operation accounting and every failed result. Missing metrics,
unproved owned absence or a measured gate over budget fail the lane. The additional
64-receipt diagnostic limit bounds retained accounting without changing authority.
Its normal-wait CPU evidence does not cover aborted compilers in the separate
interruption cases. Governed acceptance throughput remains separately unqualified.
Under [ADR 0008](../../adr/0008-native-sampling-and-terminal-accounting.md), enforce
50 ms for actual ticks and active-to-active reading gaps; separately retain and
bound terminal visibility by cleanup, charge control CPU uncertainty and require
independent absence. Check compiler wait maximum RSS as well as sampled aggregate.
Unreadable terminal RSS is not evidence of a hard peak-memory limit.
Require actual PID-bound native idle/system sleep assertions on AC throughout
qualification and check release under a deliberate exception. Keep failed
sleep-interrupted matrices; a previously passing recording does not erase a
later independent verification failure at the same executable inputs.
Verify the observer's explicit native user-interactive QoS request through the
pthread API; record work/wait phase maxima and retain all coverage failures.
Neither scheduling hints nor passing self-tests substitute for 30 measured
scenarios and their independent CI rerun under the unchanged 50-ms limit.
Native cadence cases must establish that work consumes the existing five-ms poll
period: remaining wait is four ms after one ms of work and zero after exactly
five ms or an overrun. Do not deliberately add a new sleep to an overdue poll.

[ADR 0009](../../adr/0009-interrupted-build-resource-accounting.md) extends native
measurements to the six existing controller/delivery-controller/signer/cancel/
rotation/exhaustion schedules. The interrupted interval starts before any owned
launch, includes the recorded actual compiler observation, and ends only after
every affected session proves group/cache/scratch absence. Cancellation/exhaustion
must reach terminal cleanup first. Charge all online CPU capacity for the whole
interval, then add every available compiler wait without subtracting overlap.
Gate this conservative CPU bound at 180 seconds and the whole interrupted phase
at 90 seconds. Missing retirement, invalid time/capacity, missing normal waits or
wait/interval composition mismatch fails. Preserve all six outcomes and samples,
even after an earlier failure; the report is input/digest-bound and independently
rerun by CI alongside all 30 normal-wait scenarios. Exact aborted CPU remains
unattributed. Keep governed throughput and the full failure-matrix audit open.

[ADR 0010](../../adr/0010-governed-throughput-and-qualification-audit.md) makes
the [reviewed failure/measurement catalog](qualification-matrix.json)
executable. Require exact passed product tests (skips do not count), matching
candidate/input inventories and digest-bound native reports. Recompute complete
seed/repetition schedules, resource gates and wait/capacity accounting; reject
unproved retirement even if a report says passed. Add native process kills before
and after promotion COMMIT; independently inspect all-or-none head, causal members,
evidence, operation intent, reservation and request receipt before activation.
Verify zero external effects and old-incarnation rejection after activation.
These tests use private transaction artifacts and cannot replace actual Go/HTTP
acceptance execution.

For each normal lifecycle retain first-proposal, negative-observation,
repair-ready and committed-promotion observation monotonic endpoints. Count one
distinct accepted revision with exact original parent/tree/member/proof bindings;
recompute full-interval/phase durations and rate without subtracting any build.
Record actual workload dimensions and min/p50/p95/max/aggregate observations.
The fixed three-agent/five-file lane cannot qualify eight-builder 50-file/64-KiB
governed throughput, even if a sample is fast. Replays and proposals do not count.
Keep 10 accepted changes/second unchanged. Regression cases must reject missing
tests, duplicate schedules/promotions, mixed candidates, changed digests and
false cleanup/accounting. `make verify` enforces coverage; `make qualify` also
requires complete M2 and must fail while the governed workload is unqualified.

Reports include exact candidate and executable input hashes, Go/compiler/SDK/OS,
driver module and SQLite identities, schema/budget/oracle/fixture manifests, seed/
logical-clock schedule, commands, actual native measurements, failure boundary,
events, cleanup/restore inventories and artifact digests. Test evidence stays inside
its permitted class. Keep reports sanitized; failed transient/unknown effects remain
linked until explained. Re-run vulnerability/security checks against the implemented
runtime before qualification; the R13 snapshot does not cover future code.

R13 admits this bounded plan because required choices are resolved and mechanisms
have native evidence. It does not close any K01–K05 gate or claim product readiness.
Completing M2 requires all admitted cases at one signed candidate and an evidence
review by the authorized project agent; no routine human approval stage is added.

[ADR 0011](../../adr/0011-bounded-validation-source-transfer.md) requires maximum-size fifty-file transfer and metadata response-size
coverage, empty/deduplicated blobs, identity/offset/total/length/truncation/file
limit rejection, malformed tree rejection, cancellation and authorization errors.
Use authenticated published-source inspection and retain upload privacy/current
revocation tests; run normal/interrupted compiled lifecycles with fetched bytes.
These cases refine CV-T01/CV-T08/CV-T14/CV-T16 and do not qualify throughput.

[ADR 0012](../../adr/0012-eight-builder-governed-fixture.md) requires exact legacy compatibility, strict profile/manifest/oracle/
allowlist/requirement rejection, fifty complete 64-KiB files, distinct one-path
role edits, independent HTTP feature falsification and actual negative/repair
builds. Run eight authenticated owned clients with a proved launch barrier and
charge their native resources; verify all eight candidate writes/causal members
and full source bytes before counting dimensions. Execute thirty normal and six
interruption schedules on this profile plus an authenticated legacy lifecycle.
The unchanged rate gate counts one accepted revision per cohort; never infer a
qualified workload from dimensions or fast mock timing. Refines CV-T01/CV-T02/
CV-T03/CV-T04/CV-T08/CV-T10/CV-T14/CV-T16 without changing numeric budgets.

[ADR 0013](../../adr/0013-current-verification-and-qualification-history.md) separates current verification from retained qualification history. Every current correctness/resource/cadence gate still applies; known unresolved observations remain input-bound full-M2 blockers across clean caches and source changes. Passing current CI does not resolve them.

[ADR 0014](../../adr/0014-bounded-batched-source-reads.md) admits bounded batched source reads with complete per-read byte/identity/tree/mirror verification, preserving current authority, stored identities and every numeric gate. Maximum-size and post-read corruption contracts remain required; query counts and exploratory profiles do not establish governing throughput.

Inject text, integer and real values into the non-STRICT SQLite BLOB column after
a valid read. Verify the fixture's actual storage class and require fresh tree
reads to reject it, including multibyte text whose character count under-reports
its bytes. SQL must withhold these values before Go receives a source payload.

[ADR 0015](../../adr/0015-fresh-byte-credential-derivations.md) requires pinned
baseline canonical bytes and policy IDs for both manifest profiles; fresh
credential tamper after warm success (same-size/mtime mismatched key, valid other
identity, missing, permissive, symlink and noncanonical files); success after
restoration; tamper exactly at COMMIT with checkpoint/version/receipt rollback;
32-entry retention across 96 distinct byte inputs and concurrent race coverage.
Preserve immediate rotation/revocation, wall expiry and cancellation guards.
These refine CV-T04/CV-T08/CV-T11/CV-T16 and add no numeric gate change. Run the
full normal/interrupted/legacy native qualification and independent CI at the
signed executable inventory. Nested private spans cannot establish M2 throughput.
