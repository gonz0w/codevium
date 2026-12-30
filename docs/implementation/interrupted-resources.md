# Interrupted trusted-build resource qualification

K05 extends the native observer to the existing controller-loss,
delivery-controller-loss, signer-loss, cancellation, paused-build issuer rotation
and four-session exhaustion schedules. [ADR 0009](../adr/0009-interrupted-build-resource-accounting.md)
admits this bounded method under the unchanged M2 budgets. Exact-candidate
qualification is recorded separately from this admission.

## CPU accounting and retirement boundary

A signer killed during compilation cannot preserve a final compiler wait receipt.
Missing receipts and unsampled short children cannot mean zero CPU. Capture
monotonic nanoseconds before initialization or any owned launch; retain the actual
compiler PID/observation time inside that interval. Close it only after the
existing independent inventory proves every interrupted session's process group,
scratch and cache absent. Cancellation/exhaustion must finish their terminal
cleanup first. Session nonces/group identities and each checked absence are kept.

Charge every online CPU for the whole interval, then add every available compiler
wait's user/system CPU. This intentionally includes initialization, control, idle
and overlapping replacement work. It does not subtract overlap or invent an
observed user/system split. The integer nanosecond calculation is independently
recomputable from the retained endpoints, capacity and receipts. Missing retirement,
nonpositive/changed capacity or invalid endpoints fail; observed wait CPU stays
separate from the conservative upper bound.

The fixed trusted Go compiler and descendants inherit the owned group. This is a
budget bound for that admitted fixture, not exact aborted CPU attribution or an
arbitrary-code isolation guarantee. Normal-wait qualification still requires its
two complete successful compiler receipts. Resumed interruption cases likewise
require successful waits bound to their negative and repaired compositions;
failed/signaled waits remain recorded and charged. Cancellation/exhaustion cannot
advance accepted source or publish governing proof.

## Resource and lifecycle gates

The six schedules use ADR 0008's verified temporary power assertions, native
observer QoS, start-bound deadlines and independently proven process absence.
They retain aggregate sampled control/executor RSS, all actual gaps, terminal
visibility, control CPU bounds, complete managed-state/cache traces, compiler wait
receipts and persistent effect/attempt/reservation accounting. RSS is sampled
usage, not hard peak-memory enforcement.

Enforce the original control/build CPU, RSS, state, sampling and cleanup budgets.
The entire initial interrupted phase also fits the 90-second build gate, a
conservative bound on every aborted compiler inside it. Subtract only actual
recorded compiler elapsed spans from the 30-second control scenario gate;
unmeasured aborted time stays charged to control. Unproved cleanup is failure.

`tools/product-check.py` atomically checkpoints each active schedule and completed
outcome. It runs all six cases even if an earlier one fails, archives failed
reports before replacement, and cannot erase a same-input failure by retrying.
The compact `interrupted-scenarios.json` report retains all samples. Work-results
binds its exact input inventory and digest; ordinary CI verifies that binding and
independently executes both the six interrupted and 30 normal-wait schedules.

## Evidence, execution and limits

Signed executable candidate `9b3c45219aa44bbed885bfc7afe1f6c33dafc164`
passed all six schedules on the explicit eight-builder/fifty-file profile on
the pinned native macOS ARM64 host. The
[recorded interrupted report](interrupted-scenarios.json) retains every result,
capacity endpoint, retirement inventory, wait receipt and resource sample;
[work-results.json](work-results.json) binds its input inventory and digest.
The conservative trusted-build CPU bounds were:

| Schedule | CPU upper bound | Admitted bound |
| --- | ---: | ---: |
| Controller loss | 52.274 s | 180 s |
| Delivery controller loss | 52.565 s | 180 s |
| Signer loss | 51.890 s | 180 s |
| Cancellation | 38.570 s | 180 s |
| Issuer rotation | 56.889 s | 180 s |
| Four-session exhaustion | 56.876 s | 180 s |

Values are rounded upward. Every schedule passed the unchanged resource,
timing, composition, persistent-accounting and cleanup gates. Cancellation and
exhaustion retained no completed compiler waits; their full capacity windows
remain charged, and neither advanced accepted source or governing evidence.
Exact aborted compiler CPU remains unqualified.

The [bounded five-case spike](../research/qualification/interrupted-resource-probe.json)
used the unchanged merged native binary and privately patched test harness. It
supports feasibility, not qualification. A subsequent exploratory integration run
retained four harness-branch errors and two passing outcomes before the condition
was corrected. These private exploratory failures are not passing evidence.

After signing executable inputs, refresh the explicit source/binary advisory scan
and record the product lane:

```sh
python3 tools/scan-product.py
python3 tools/product-check.py --record
make verify
```

The fixture remains fixed Go/HTTP with synthetic providers; no runtime/API,
dependency, provider or human approval stage is added. Governed acceptance
throughput and unresolved qualification history remain open; current reviewed failure coverage is recorded separately. Exact aborted
CPU, hard memory confinement, arbitrary execution, other platforms, real providers
and production scale remain unclaimed.

[ADR 0013](../adr/0013-current-verification-and-qualification-history.md) fixes the historical-cache deadlock: `all_runs_passed` describes the current six schedules, while earlier same-input failures remain separately reported and block full M2 qualification. Every current budget still applies. The original failed report is archived, and known unresolved observations also live in the portable qualification blocker inventory.

The [six interruption results for 88680e4](native-scenario-failures/failed-interrupted-31bdfedf23a2dbf9.json)
include one failed sample during rotation. The gap reached 56.973 ms
against the 50 ms limit. Maximum observer work was 56.971 ms and the
maximum terminal visibility gap was 18.266 ms. The cause remains unknown.
The normal matrix did not start. The [qualification inventory](../milestones/M2-local-kernel/qualification-blockers.json)
retains this failure across input changes.

On `4f9d668`, all six interruption schedules and all 30 normal schedules
passed. Rotation’s maximum sampling gap was 8.520 ms. This observation
does not explain the earlier failure. All ten qualification blockers remain.
