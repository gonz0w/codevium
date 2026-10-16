# Eight-builder CI observer delay

Issue K05 remains open. The signed `56cd117` local qualification passed thirty
normal and six interrupted schedules. Independent
[CI 38832086321](https://github.com/gonz0w/codevium/actions/runs/38832086321)
at merge candidate `dc2ef94` failed controller-interruption sampling: 73.438 ms
against the unchanged 50-ms limit. Its other five interrupted schedules passed;
the normal matrix did not run. The
[sanitized failure record](eight-builder-ci-failure.json) retains the candidate,
complete executable inventory, all six resource outcomes and relevant slow ticks.
The local passing matrix cannot clear that failed independent verification.

The trace shows a 52.091-ms observer wait, followed by 73.436 ms of observer work
with only five live processes. Aggregate timing cannot establish whether the work
blocked in a process query, output or scheduling. Do not attribute it to eight
concurrent clients or claim an observer fix from this evidence.

## Bounded follow-up

The [predeclared investigation](https://github.com/gonz0w/codevium/issues/19#issuecomment-6205629988)
allows at most 300 seconds of private native diagnostics. Two local full-lifecycle
observations with temporary per-call instrumentation completed in 54.395 seconds
and did not reproduce the delay: maximum tick gaps were 12.776 and 14.812 ms.
Current-process and runner-process background scheduling queries returned zero;
an inherited Darwin background policy was not established. These exploratory
observations do not clear the failure or qualify a changed observer.

The [sanitized diagnostic results](observer-diagnostic-results.json) retain that
prototype, a tooling-authoring failure before native execution, two corrected
local controller-interruption observations and the
[actual CI diagnostic dispatch](https://github.com/gonz0w/codevium/actions/runs/38834421599).
The latter executed signed `9225f24` and passed both observations in 52.253 seconds,
with tick gaps of 17.806 and 14.960 ms. The corrected local tool passed both in
51.372 seconds, with gaps of 12.538 and 12.177 ms. All six native diagnostic
observations used 158.019 seconds of measured execution including their setup;
tool authoring and investigation time are outside that execution total. The early
prototype lacked explicit errno preservation and establishes no stronger claim.
No run reproduced or explained the 73.438-ms failure. No observer correction was
adopted, and the product executable inventory remains unchanged.

The subsequent required [CI 38834425933](https://github.com/gonz0w/codevium/actions/runs/38834425933)
at merge candidate `09ba1a5` observed six passing interruption schedules. It still
failed qualification because the original failure at identical executable inputs
remains unresolved. Its normal matrix did not run. The diagnostic result record
retains that failed overall result, every schedule's resource summary and the
private full-report digest. This demonstrates preservation of a failed inventory;
it does not establish a recovery or permit selecting only passing attempts.

`tools/observer-diagnostics.py` makes the next test reproducible on the actual CI
worker. It checks the pinned native compiler/SDK/Go profile, builds the current
CLI and a private instrumented observer, runs the native observer self-test and
owns temporary sleep assertions. A 280-second alarm bounds two executions of the
exact controller-interruption shape. Existing process ownership, cleanup and
resource checks still run. Each attempt checkpoints its resources, errors and
numeric raw-trace summaries under ignored owner-private `.tools/observer-diagnostic-*`.
Private failed fixtures and original raw samples remain retained by the harness.

Instrumentation times basic-process queries, resource queries, child enumeration,
output and observer thread CPU. Wrappers preserve arguments, results and errno.
Only the observer path changes in an in-memory harness copy; original source,
qualification binaries, matrices and failure latches remain intact. The report
binds original and instrumented source hashes, candidate, CLI/observer binary
hashes and product input inventory. Changed instrumentation anchors require review.
Time instrumentation adds overhead; these observations cannot qualify performance.

Run locally with `python3 tools/observer-diagnostics.py`. To use the CI worker,
explicitly dispatch the existing Repository foundation workflow on the research
branch with `observer_diagnostics=true`. Its check is named `observer-diagnostics`;
it never emits `repo-hygiene` or substitutes for the required check. Normal PR,
push and default dispatch execution still run complete `make verify`.
The diagnostic step additionally has a five-minute CI timeout. The executed
`9225f24` probe used the 280-second process alarm; the step timeout and saved
private in-memory harness were added afterward as tooling safeguards.
Every diagnostic report is permanently marked `qualified=false` and
`diagnostic_only=true`, including successful observations. Further implementation
requires a supported cause/decision and fresh candidate-bound qualification;
repeating identical inputs cannot erase the retained CI failure.

## Stuck-PR bookkeeping correction

The owner reported PR #47 stuck after those checks completed. The runner was online, the PR conflict-free and every current interruption schedule passing; cached historical evidence alone forced `all_runs_passed=false` and prevented the normal matrix. [ADR 0013](../../adr/0013-current-verification-and-qualification-history.md) corrects this current-result/history conflation. The original sampling failure moves into the portable full-qualification blocker inventory with its exact digest, remaining unresolved across cache or source changes. Fresh current failures still fail CI at the unchanged gates. This is a verification-bookkeeping fix, not a fix or waiver of the underlying sampling observation.

## Local normal-schedule recurrence

The later `dec1db45c28fe8067b836e85a1b6c5e7cdb9525f` recording failed normal
seed 43/repetition 2 at 114.844 ms, with 114.842 ms of observer work and thirteen
live readings at that tick. The other 29 normal runs and six interrupted runs
passed. The [complete failure witness](publication-sampling-failure.json) binds
the archived failed matrix, original executable inventory and raw trace digest.
Two [bounded exact-schedule diagnostics](publication-cost/observer-recurrence/results.json)
passed reference gates in 26.578 seconds, but did not reproduce or explain the
observation. The [method and limitations](publication-cost/README.md) retain the
predeclared scope and exact instrumented source. No observer correction is
adopted. Both this local observation and the earlier CI observation remain in
the portable full-M2 blocker inventory, regardless of fresh current results.
