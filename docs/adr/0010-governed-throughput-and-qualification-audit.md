# Observed governing throughput and explicit M2 qualification

Status: Accepted for bounded M2 measurement and audit, October 15, 2026.
Actor: authorized project agent under the continuing owner instruction.
Issue: K05. No runtime/API, numeric budget, dependency or service changes.

## Evidence and mismatch

The eight-builder 50-file/64-KiB proposal workload ends at structural composition.
It cannot execute its data trees under the governed Go fixture allowlist. The
compiled lifecycle instead runs three feature agents against five fixed source
files, obtains negative independent Go/HTTP evidence, assigns a bound repair,
then atomically accepts one new revision with proof, reservation and infra intent.
Counting eight proposals, a repair, request replays or builds as eight accepted
changes would misstate that contract. Identical source with different causal
members cannot silently reuse a governing proof.

The [bounded native spike](../research/qualification/governed-throughput-probe.json)
ran seeds 17/29/43 once each at signed input candidate `1d6b046`, using the merged
runtime unchanged. All three full lifecycles and owned cleanup passed in 68
seconds under the declared 300-second limit. From first proposal work through
observed committed promotion, the durations were 13.126, 14.101 and 13.307 seconds
(rounded upward), or approximately 0.071–0.076 promotions/second. Compilation,
independent HTTP checks, binary upload, signing and observation were charged.
This misses 10/second and does not match the admitted workload dimensions.
These three exploratory observations are not qualification or a steady-state SLO.

## Decision and independent contract

Keep the admitted target and the exact allowlist/oracle/evidence boundary. Do not
lower a numeric gate, enable arbitrary execution, cache a proof across different
causal inputs or equate proposal timing with governing acceptance. A future
workload/architecture or budget revision needs its own evidence-backed admission.

For each normal native lifecycle, capture monotonic nanoseconds before any
proposal agent runs, when the negative proof is observed, after the repaired job
is inspected and when committed accepted state is observed. Count exactly one
distinct accepted revision bound to the initial parent, repaired tree/causal
members, positive governing composition and actual artifact. Retain the negative
composition too. Charge the whole interval without subtracting compiler time;
report phase durations and actual dimensions. Observation includes polling/client
latency, so it conservatively understates the rate. It is a measured fixed-fixture
promotion rate, not the absent eight-builder governed throughput workload.

Add a controller-owned [reviewed coverage catalog](../milestones/M2-local-kernel/qualification-matrix.json)
mapping M2 failure/measurement contracts to exact executed test IDs and complete
native reports. Require passed tests rather than test-file/name existence; skipped
tests do not qualify. Bind catalog/tool inputs to the same executable inventory,
recheck report digests/candidates, complete seeded schedules, actual budget gates,
compiler accounting and independently proved interrupted retirement. Reject
missing tests, duplicate schedules, mixed candidates/inputs and altered accounting.

Emit failure coverage and throughput as separate machine fields in work-results.
Routine capability CI must enforce the reviewed failure coverage. An explicit
`make qualify` also requires `m2_qualified=true`; current native timing must keep
that field false. A green capability build cannot imply completed K05/M2. CV-T13
remains the explicitly deferred console gate. Authorized project-agent review is
permitted; no routine human approval stage is introduced.

## Failure audit finding and scope

The audit found COMMIT-error tests for atomic governing promotion but no actual
process-kill pair at that boundary. Add native kills immediately before/after
promotion COMMIT and independently reopen the DB: accepted head, proof, intent,
reservation and request receipt must agree, no provider effect may have been
dispatched, and new activation must reject the old incarnation. These use private
transaction artifacts to isolate SQLite/process-loss atomicity. The separately
compiled Go/HTTP lifecycle remains required; those private artifacts never become
service acceptance evidence. Format 1 rejects unsupported upgrades and has no
migration implementation to qualify.

## Consequences and revisit

K05 remains open for the admitted governed workload/throughput gate. The audit
reports precisely which reviewed cases ran at the candidate; it is not a proof
that test names alone establish behavior or that the coverage catalog can never
miss a requirement. Future requirement changes must update catalog/design/tests
together. Preserve every failed execution and the distinction between exploratory,
component and complete native evidence. No general throughput, hostile isolation,
BSD/cloud hosting, real provider or production-scale claim follows.
