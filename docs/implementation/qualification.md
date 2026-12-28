# M2 qualification and governing promotion measurements

K05 uses [ADR 0010](../adr/0010-governed-throughput-and-qualification-audit.md) and
the [reviewed coverage catalog](../milestones/M2-local-kernel/qualification-matrix.json)
to distinguish executed failure coverage from completed M2 qualification. The
catalog maps 40 source, protocol, authority, infrastructure, evidence, restore,
delivery and workload cases to exact passed product tests/native reports. Private
transaction artifacts establish their stated mechanisms; compiled Go/HTTP and
complete synthetic lifecycle evidence remain separate requirements.

`tools/product-check.py` embeds `m2_qualification` in
[work-results.json](work-results.json). The audit rejects missing/skipped required
tests, mixed candidates/inputs, changed report digests, incomplete or duplicate
native schedules, violated resource gates, inconsistent compiler accounting and
unproved interrupted retirement. Capability CI fails when reviewed failure
coverage is incomplete. It does not report M2 qualified merely because that
coverage is complete.

## Recorded outcome

Signed executable candidate `9b3c45219aa44bbed885bfc7afe1f6c33dafc164`
recorded all six interrupted and all 30 normal full lifecycles on the explicit
[eight-builder profile](governed-workload.md), plus an authenticated legacy
lifecycle. It passed 382 Go cases across 11 race-tested packages, vet,
Staticcheck and three bounded fuzz targets. The advisory scan reported zero
source/binary findings. The audit covers **40/40 reviewed cases** and reports
**executed governed workload: true**, **M2 qualified: false**. Report/catalog
digests and complete inventories were checked. The standalone audit returns zero;
`--require-complete` returns one for the unchanged unmet throughput gate and both unresolved historical sampling observations.

Earlier [CI retained a sampling failure](../research/qualification/observer-delay.md)
which diagnostic-only observations did not explain. The first local `dec1db4`
recording also failed sampling at 114.844 ms in one of thirty normal runs. Its
complete failed matrix and exact-schedule diagnostics are retained in the linked
research. ADR 0013 now retains both unresolved observations in the input-bound
qualification blocker inventory. The current passing audit and matrices cannot
resolve either observation or qualify M2.

Thirty distinct governing promotions charged 226.816 seconds across serial runs,
or approximately 0.13227 promotions/second. Rate min/p50/p95/max was
0.11396/0.12844/0.15862/0.15871 per second. Each run used eight separate authenticated
builder clients, fifty complete 65,536-byte source files and eight independent
HTTP requirements. Source padding is synthetic pressure, not real project
complexity. One cohort is one accepted revision. The workload now executes, but
its rate misses the admitted 10 accepted revisions/second target. K05 remains open.

[ADR 0014](../adr/0014-bounded-batched-source-reads.md) reduces complete verified
tree reads from 102 database calls to 3 while preserving fresh byte/tree/mirror
checks and rejecting non-BLOB storage before SQL returns source bytes. The
[typed private comparison](../research/qualification/source-read-cost/typed/README.md)
observed median 2.141 versus 3.770 ms/read and roughly half as many allocations.
The current full recording also passes those corruption contracts. Its overall
promotion-rate observations are not a controlled baseline/prototype comparison;
host/cache/load differences remain possible and no causal end-to-end speedup is
claimed from them.

Across this recording, median first-proposal-to-observed-promotion time was
7.749 seconds: negative observation 5.912 seconds, repair preparation 0.208 seconds
and positive observation 1.624 seconds (medians need not add). The sum of actual
compiler spans per lifecycle had median 3.944 seconds. The remaining charged
interval includes source preparation/transfer, oracle, artifact publication,
commit and external harness observation; it is not pure server CPU or latency.
The private full-path investigation below identified redundant security and
manifest derivations; ADR 0015 reduces that work while preserving fresh current
authority. Artifact reuse, publication or scheduling changes still require
separate measured admission and exact proof/current authority boundaries.

## Governing throughput

Every normal native scenario captures four real monotonic endpoints: before the
first proposal agent runs, negative proof observation, inspected repaired job and
committed promotion observation. The latter includes the public inspection's
polling/client latency. Only a distinct accepted revision with the exact original
parent, repaired tree/member dependencies, passing governing composition and
actual artifact counts. Proposals, repair assignments, builds, repeated responses
and identical artifact bytes never increase that count. All phase time, including
cold/warm compilation, the independent HTTP oracle and binary publication, stays
in the denominator. This is independent of the resource lane's admitted exclusion
of actual compiler spans from the control-only wall-time gate.

Reports retain every promotion window, phase durations, accepted identity, actual
dimensions and rate. The audit independently recomputes integer durations,
distinct revision counts and rates, then reports min/p50/p95/max and the serial
aggregate. These are fixed-fixture observations, not a steady-state or parallel
throughput claim. A dimension label or fast mechanism timing cannot qualify the larger workload.
The audit requires native paused-client/release evidence, exact registered/waited
processes, independent edits and causal composition, complete source transfer,
profile/requirement/proof bindings and phase intervals covering actual compiler
waits. It also retains the authenticated legacy compatibility result.
The target remains 10 accepted changes/second and remains unqualified.

The [three-seed feasibility probe](../research/qualification/governed-throughput-probe.json)
completed unchanged native full lifecycles in 68 seconds under its 300-second
limit. Measured promotions took approximately 13.13–14.10 seconds, far below the
admitted rate. The exact executed private
[instrumentation archive](../research/qualification/governed-throughput-probe.py.txt)
matches its recorded SHA-256. To reproduce, use its pinned candidate and tools,
copy the archive to `.tools/spikes/K05-governed-throughput/probe.py`, then run it
with Python. It patches only the existing harness in memory, retains results
under that ignored directory and never changes the runtime or oracle. It is
exploratory evidence, not a passing K05 report.

## Audit and completion commands

```sh
make verify
python3 tools/qualification-audit.py
make qualify
```

The standalone audit checks the committed report's complete executable inventory
against the checkout and both native report digests before evaluating coverage.
`make qualify` runs full verification then requests complete M2 qualification;
it must fail while governed throughput is unqualified. Its failure is an expected
unmet product gate, not a reason to weaken required capability CI or claim M2
completion. No failed performance target is silently waived.

## Additional process-loss regression

`TestKilledPromotionCommitPreservesAtomicSourceProofIntentAndReceipt` kills a
separate native writer before/after governing promotion COMMIT. Reopening verifies
all-or-none head/proof/intent/reservation/receipt, exact causal lineage, zero
dispatched effects and old-incarnation rejection after activation. Existing real
deferred-FK COMMIT-failure tests remain. This is trusted native process-loss
atomicity, not hardware power-loss, hostile isolation or compiled-service proof.

CV-T13, real providers, arbitrary execution, other platforms, production scale
and the forge-replacement milestone remain outside this qualification claim.

[ADR 0011](../adr/0011-bounded-validation-source-transfer.md) adds bounded
validation source transfer to the reviewed catalog. The maximum-size source
tests establish transfer and canonical response bounds; ADR 0011 retained the original five-file execution allowlist.
[ADR 0012](../adr/0012-eight-builder-governed-fixture.md) separately admits the
explicit larger profile and preserves legacy initialization. All thirty normal runs
independently fetched and checked complete source bytes through the authenticated
API, with metadata-only inspection, exact chunk bounds and full digests recorded.

## Current verification and historical qualification

[ADR 0013](../adr/0013-current-verification-and-qualification-history.md) defines `all_runs_passed` as the complete current attempt. Private same-input history is separately visible. The audit validates the [committed blocker inventory](../milestones/M2-local-kernel/qualification-blockers.json) and exact evidence bytes against the executable input map; it reports `qualification_history` independently of current coverage. `m2_qualified` requires complete coverage, admitted throughput and no unresolved historical blocker. `make verify` still fails any new correctness/resource/cadence failure; `make qualify` additionally refuses unresolved history. A green PR cannot clear the original 73.438-ms CI failure or the retained 114.844-ms local recurrence, or claim completed M2.

## Current security and manifest work reduction

[ADR 0015](../adr/0015-fresh-byte-credential-derivations.md) admits only bounded
exact-byte credential derivations and selected-profile construction. The
[private full-path investigation](../research/qualification/publication-cost/README.md)
retains original method/input hashes, partial CPU windows, baseline canonical
bytes and independent security contracts. It measured reduced nested server
work but no meaningful full-lifecycle improvement. Current-byte reads/hashes and
all current authority/COMMIT checks remain required. The signed current recording
passes both new reviewed cases, all thirty normal/six interrupted schedules and
legacy compatibility. Independent CI must rerun the assembled candidate; no
diagnostic or current passing trial qualifies M2 or clears historical failures.

### Composition latency in CI run 52188631183

[Run 52188631183](https://github.com/gonz0w/codevium/actions/runs/52188631183)
stopped at the kernel workload on merge `6e08ca5`, before native scenarios
or PostgreSQL. The [sanitized workload](../research/qualification/composition-ci-52188631183.json)
retains all 1,000 command samples, 18 rounds, original input hashes and
the report digest. Independent placement, seed 43, repetition 0 measured
2,837.507–3,104.662 ms across eight builders. Nearest-rank p95 was
3,104.6615 ms against 2,000 ms. The other 17 rounds passed that limit.
All 1,000 receipts survived restart. Command p95 was 31.748375 ms.

The listener stopped and the original run was reconciled after checking
the process list and empty guest. The cause remains unknown. This is a
separate composition hold in addition to the five sampling observations.
Later passing runs cannot clear it under ADR 0013.
