# Testing and evidence strategy

Acceptance measures the behavior of the exact candidate composition and its
external effects. Agent confidence, a clean textual merge, or a previous revision's
tests cannot substitute for the applicable contract.

See [cross-client recovery and discovery](../product/forge-console.md#milestone-evidence)
for G01 and O01. Test CV-T13 independently of Forge.

## Selected assignment checks

For [G04](../backlog/README.md#selected-assignment-before-full-discovery),
use two authorized clients and one selected task. Compare the cited versions
after restart. Replace a decision while source stays fixed. Check that both
clients discard stale facts. Test project isolation and revocation before
reuse. Reconcile an uncertain progress update through the original receipt.
Record missing facts and unsupported operations. Reuse matching pilot evidence.
G01 still requires discovery without a preselected work file and integrated
artifact checks. All production qualification gates remain in force.

## Alpha test cadence

Group related stories into one working candidate. The
[alpha milestone](../backlog/README.md#single-server-alpha) uses the following
cadence to get feedback quickly while keeping the release evidence meaningful.

| When | Evidence to collect |
|---|---|
| During edits | Run the affected package or contract cases and a regression for each fix. For example, compare Git tree hashes for the importer or check access denial for the console. Record what ran and what is pending. |
| At a changed boundary | Test the affected integration directly. Exercise restart for persistence changes, cross-project denial for access changes, fencing for lease changes and rollback for schema changes. Stop on lost data, uncertain writes, stale acceptance or isolation failures. |
| At a PR boundary | Group commits before pushing. Run the required checks for the assembled candidate under the [existing CI rules](../engineering/ci.md). Preserve DCO, signed history, review and any required native runs. |
| At L06 | Run the full private pilot on a frozen build. Record versions, host and worker profiles, timings, budgets, hashes, failures, restoration and cleanup. Repeat invalidated evidence after fixes. |
| At production qualification | Run BS-T01 through BS-T10 and CV-T17 under the [production TDD](../milestones/B-production-server/TDD.md). Keep sustained load, full fault matrices and independent recovery campaigns here unless a changed contract requires earlier evidence. |

For L06, install cleanly on FreeBSD amd64, create two projects, verify access separation and
import a disposable Go snapshot. Drive two independent agents from the same
base through conflict, repair, isolated validation and signed acceptance.
Compare the CLI, console and exported bytes. Restart the service, reboot the host, verify automatic startup and
restore a protected
backup to clean storage, check current revocation and fencing, then rehearse
upgrade and rollback. Compare the original and recovered revision IDs and
receipts. Keep Git available and record a hold if any step lacks evidence.
No repetitive full campaign is scheduled per story. Mandatory checks still
apply to each submitted candidate.

## Layers

| Layer | Evidence |
|---|---|
| Foundation | Content/configuration/backlog validation, shell/workflow lint, secret scans, guard regressions. |
| Component | Source materialization, transitions, authorization, evidence bindings, planner behavior. |
| Failure | Crash boundaries, duplicate delivery, unknown mutation outcome, stale workers, cancellation. |
| Native runner | Actual isolation, process lifetime, filesystem/network policy, platform behavior. |
| Provider | Real operation coverage, eventual consistency, ownership, drift, import, recovery, cleanup. |
| Autonomous scenario | Objective completion across code, infrastructure, evidence, rollout, repair, and retirement. |
| Scale and restore | Declared concurrency/workload budgets, contention, backup consistency, retention and recovery. |

## Stable acceptance cases

| ID | Required result | Requirements |
|---|---|---|
| CV-T01 | Independent agent work cannot overwrite an accepted revision. | CV-002, CV-003 |
| CV-T02 | A dependency change invalidates stale acceptance assumptions and evidence. | CV-003, CV-006 |
| CV-T03 | Combined session/cache changes fail the independent contract until repaired. | CV-001, CV-003 |
| CV-T04 | Worker replacement preserves work and rejects stale effects. | CV-004, CV-011 |
| CV-T05 | Ambiguous create recovery leaves one resource binding without blind duplicate creation. | CV-004, CV-005 |
| CV-T06 | Infrastructure drift converges according to policy with recorded effects. | CV-005, CV-007 |
| CV-T07 | Budget exhaustion/revocation prevents new unauthorized effects. | CV-007, CV-011 |
| CV-T08 | Evidence identifies exact composition, tools, policy, environment, and artifact. | CV-006 |
| CV-T09 | Temporary resources are retired and cleanup failures remain actionable. | CV-005 |
| CV-T10 | The proving scenario completes without a human approval event. | CV-007 |
| CV-T11 | Restore preserves reachable accepted state and in-flight effect recovery records. | CV-002, CV-012 |
| CV-T12 | Adapter capability gaps are explicit and claims for FWS or any other provider match tested operations. | CV-008, CV-009, CV-014 |
| CV-T13 | Optional console uses APIs with authorization, focus and reduced-motion behavior. | CV-010, CV-011 |
| CV-T14 | Local and cloud agent client profiles use the same authenticated work/checkpoint contract; replacement preserves durable context and scope. | CV-004, CV-011, CV-013 |
| CV-T15 | Core lifecycle runs without lab services or external Git/IaC/CI orchestration; adapter substitution preserves dependencies and reports partial outcomes and unsupported operations. | CV-005, CV-009, CV-014, CV-015 |
| CV-T16 | Declared agent workloads meet admitted latency, throughput, resource, conflict/repair and recovery budgets with measured results. | CV-003, CV-016 |
| CV-T17 | The production server sustains the B01-admitted active-agent/multi-repository workload on real PostgreSQL with multiple API/worker processes; verify project isolation, fairness, durable publication/acceptance, stale/duplicate/ambiguous work, bounded overload and recovery/restore under load. Record rates, tail latency, resources, costs and topology; connections alone do not qualify capacity. | CV-004, CV-011, CV-012, CV-016, CV-017, CV-024 |

[ADR 0016](../adr/0016-production-server-priority.md) makes CV-T17 a first-release
gate owned by B01/B02. B01 [admits the exact workload and budgets](../milestones/B-production-server/admission.md)
under ADR 0017, including 200/s lease heartbeats, binary/source/artifact traffic,
feasible fair dispatch/service bounds, current-trust restore and per-route sizes.
BS-T01..10 map to CV-T17; mechanism evidence does not pass integrated server tests. Use 2,000 active agents across 200 repositories as initial
planning dimensions. Preserve separate command/publication/acceptance/delivery
counts and all failures. [B02 component evidence](../implementation/production-server.md)
adds actual PostgreSQL TLS and two-process discovery/content/receipt checks.
Publication tests cover current actor/action authority, duplicate races, independent
project commits, quota rollback, server-confirmed lost COMMIT acknowledgment,
pre-COMMIT API death, expired/incarnation replay and canceled maximum uploads.
These extend BS-T01/02/03/05/08 component coverage; they do not pass the full gates.
They do not complete any integrated BS-T01..10/CV-T17 gate. Existing M2 evidence
does not qualify this gate.

R10 records [composition measurements and the integrated failure/budget matrix](../research/qualification/budgets-and-failures.md),
including reproducible seeds, timing controls and proposed numerical targets.
These are planned integrated acceptance IDs, not passing product tests.
The governing acceptance contract must be independent of candidate-provided tests;
changes to it need separate authority and revision tracking.

Test evidence records exact source revision, content/composition identities,
platform, toolchain, dependency versions, environment/trust scope, policy, seed,
commands, outputs, cleanup, and artifact digests. Native/platform/provider claims
require native/platform/provider execution. Mocks and cross-builds are labeled.

## Research comparisons

The [autonomous development studies](../research/questions.md#autonomous-development)
use the cases below as controls. Their results do not count as passed
qualification cases. Freeze the baseline, expected outcomes, failure schedule,
resource limits and comparison criteria before each run. Include blocked and
inconclusive trials. Distinguish fixture behavior from actual agent performance.

| Studies | Existing controls | Additional observation |
|---|---|---|
| A01, A02, A06 | CV-T03, CV-T07, CV-T14 | Omitted or invented constraints, reproducible decisions and invalid knowledge reuse after replacement. |
| A03, A07 | CV-T02, CV-T03, CV-T16 | Cost per valid composition, false notices and starvation at matched concurrency or resource limits. Keep CV-T17 unchanged. |
| A09 | CV-T08, CV-T12, CV-T15 | False healthy verdicts when readiness, deployed behavior and plan conformance disagree. |
| A04, A08 | CV-T04 through CV-T07, CV-T09 | Time from fault to sustained recovery, secondary failures and outstanding cleanup per incident. |
| A05, A10 | CV-T08, CV-T16 and [S01 comparative proof](../product/forge-replacement.md#comparative-proof) | Later change cost, recurrence and false blocks on held-out cases under the same independent checks. |

## Factory direction traceability

[ADR 0004](../adr/0004-agent-first-software-factory.md) adds CV-013 through CV-016.
R04 specifies shared-file conflict/repair behavior for R10 workload measurement.
R07/R09 specify CV-T14's protocol, placement and trust boundaries. R06/R11 inform
CV-T15's adapter and dependency qualification; R10 specifies its independent
synthetic cases, including failures across adapter boundaries. R10 also sets
CV-T16's numerical budgets; no unmeasured speed or scale claim is accepted.
R13 must admit the bounded M2 coverage and name later qualification work. Simulated
local/cloud client profiles and multiple synthetic adapter instances can validate
contracts in M2, but do not qualify real cloud agents, lab services or providers.
Real deployment and multi-host evidence remain M3–M5 work as applicable.

K04 component and compiled API coverage for CV-T02/CV-T03/CV-T08 is mapped in
[the validation guide](../implementation/validation.md#qualification-trace). Exact
candidate results remain separate from K05 integrated/quantitative qualification.
The [native workload lane](../implementation/kernel-workload.md) adds CV-T14/T16
evidence for 1,000 durable API commands, crash/receipt/epoch recovery and concurrent
64-KiB source proposals with independent full-byte checks. Its recorded proposal
rate cannot qualify governed promotion throughput, and its 18 component rounds
cannot substitute for the 30 full lifecycle/resource scenarios.
The [interrupted resource lane](../implementation/interrupted-resources.md) adds
ADR 0009's conservative CPU capacity bound through independently proved session
retirement. It retains all six existing fault schedules, complete native samples
and missing/failed wait receipts, and rejects over-budget bounds even with no
final compiler wait. Exact aborted CPU attribution remains unclaimed.

The [native resource lane](../implementation/native-resources.md) records those
30 complete normal-wait source/build/evidence/delivery/restore/drift/cleanup runs
with per-run CPU/RSS/state/timing gates and full traces. It preserves failed
attempts, stays distinct from the conservative interrupted-build bound, and keeps
governed throughput unqualified.

The [qualification audit](../implementation/qualification.md) and
[reviewed 36-case catalog](../milestones/M2-local-kernel/qualification-matrix.json)
make declared M2 failure/measurement coverage executable at the same candidate.
The audit consumes exact passed test IDs and digest-bound native matrices; it
recomputes schedules and budget/accounting gates. Native promotion process-kill
tests separately establish all-or-none head/proof/intent/reservation/receipt.
Their private transaction artifacts do not become compiled service evidence.
Governing throughput uses distinct accepted revisions and the full monotonic
first-proposal-to-observed-commit interval, including builds/oracle/upload.
Coverage can pass while M2 remains unqualified. `make qualify` refuses completion
until the admitted governed workload/rate and all other required gates pass.

[ADR 0014's source-read contracts](../adr/0014-bounded-batched-source-reads.md)
extend CV-T01/CV-T08/CV-T11/CV-T16 with all fifty maximum-size files and corruption
injected after a successful read on the same open store. Require later reads to
reject changed bytes, missing/oversized blobs and manifest/entry mismatches;
also preserve empty/deduplicated content, directories, executable modes and links.
Deterministic database-call counts and isolated exploratory CPU/allocation profiles
remain distinct from complete governed lifecycle and qualification evidence.
