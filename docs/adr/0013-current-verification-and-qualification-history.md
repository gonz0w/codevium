# Current verification and retained qualification failures

Status: Accepted for bounded M2 verification, October 15, 2026.
Actor: authorized project agent responding to the owner's stuck-PR report.
Issue: K05. No numeric budget or product execution boundary changes.

## Evidence and defect

[CI 38835047737](https://github.com/gonz0w/codevium/actions/runs/38835047737)
completed all six interruption schedules successfully, then failed the required
check because a previous attempt at the same executable inputs had failed. The
same occurred in CI 38834425933. No runner or job is stuck. The `all_runs_passed`
field combined the current observations with an irreversible private-cache latch.
It prevented the normal matrix from running and made successful current
verification depend on which ignored files a worker happened to retain.

The original 73.438-ms observation against the 50-ms gate remains an unresolved
qualification failure. The [retained investigation](../research/qualification/observer-delay.md)
did not establish a cause or a fix. Removing cache files, relabeling the original
attempt, or adding unrelated inputs would not resolve that evidence.

## Decision

`all_runs_passed` describes this complete attempt only: every required schedule,
current correctness/resource/cadence gate, cleanup and unchanged-input check must
pass. A fresh failure still fails `make verify`. Keep every failed attempt and
its immutable archive. Report historical same-input failures separately and emit
an explicit qualification warning. They cannot change a current passing result
into a fabricated current failure or stop the remaining current checks.

Full M2 qualification additionally requires no unresolved failure history. Keep
known unresolved observations in a tracked, input-bound
[qualification blocker inventory](../milestones/M2-local-kernel/qualification-blockers.json),
with exact evidence path/digest. The audit verifies those bytes and reports each
blocker, including private same-input history present in the current matrices.
A clean cache cannot hide the committed blocker; a source change cannot clear it.
Clearing a committed blocker requires evidence-backed disposition under a new
recorded decision, not deletion to get a green result. No override flag or human
approval step is added.

`make verify` requires current coverage and every current numerical gate.
`make qualify` also requires the historical blockers to be resolved and the
unchanged throughput target to pass. Green capability CI is not M2 qualification,
as already established by ADR 0010. The audit must independently reject completed
qualification with an unresolved blocker even if mocked throughput is sufficient.

## Validation and limits

Add regression tests for successful current normal/interrupted matrices after
retained failures, preservation of the original bytes, new failures still failing,
missing/altered blocker evidence and history independently preventing completion.
Record fresh source-bound thirty/six matrices and independent CI at the revised
verification inputs. Preserve the earlier local pass and failed CI reports.

The fresh signed `684812b` recording passed all thirty/six scenarios but spanned
approximately 1,243.502 seconds from recording-log creation to final write. The
previous twenty-minute CI job watchdog could not accommodate even that product
run plus foundation/research. Set the orchestration watchdog to thirty minutes;
retain every individual M2 scenario/compiler/resource/cadence/throughput budget
and the separate five-minute diagnostic-step timeout. This is a finite batch
watchdog adjustment supported by actual execution, not a product budget change.

This fixes CI result bookkeeping and portability. It does not fix the underlying
sampling delay, lower 50 ms, change the observer, qualify throughput or establish
a provider/platform/SLO. Revisit the blocker only with evidence explaining or
correcting the failed measurement; revisit the policy for a different admission.
