# M2 qualification and governing promotion measurements

K05 uses [ADR 0010](../adr/0010-governed-throughput-and-qualification-audit.md) and
the [reviewed coverage catalog](../milestones/M2-local-kernel/qualification-matrix.json)
to distinguish executed failure coverage from completed M2 qualification. The
catalog maps 37 source, protocol, authority, infrastructure, evidence, restore,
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

Signed executable candidate `d277353d668980541af1f2fcd930adc71007180f`
recorded all six interrupted and all 30 normal full lifecycles, 330 passing Go
cases across 11 race-tested packages, vet, Staticcheck and three bounded fuzz
targets. Its advisory scan reported zero source/binary findings. The embedded
audit reports **37/37 reviewed cases covered** and **M2 unqualified**; both native
report digests, complete input inventories and the catalog digest were checked.
The standalone audit returned zero, while `--require-complete` returned one as
required for the unmet throughput gate.

The 30 distinct governing promotions charged 375.162 seconds in total across
serial runs, for approximately 0.07997 promotions/second. Their observed rate
min/p50/p95/max was 0.06876/0.08015/0.08618/0.08841 per second. Every run used three
builders and five files, with the largest file 1,267 bytes. These measured
dimensions and rates do not qualify the eight-builder 50-file/64-KiB workload or
10/second target. Full windows, phases and identities remain in the native report.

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
throughput claim. The three-agent/five-file Go workload does not qualify the
admitted eight-builder 50-file/64-KiB workload, regardless of a fast timing sample.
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
tests establish transfer and canonical response bounds; actual compiled
lifecycles still execute the fixed five-file allowlist. All thirty normal runs
independently fetched and checked complete source bytes through the authenticated
API, with metadata-only inspection, exact chunk bounds and full digests recorded.
