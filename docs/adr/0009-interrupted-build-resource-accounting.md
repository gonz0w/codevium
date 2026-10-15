# Conservative accounting across interrupted trusted builds

Status: Accepted for bounded M2 qualification, October 15, 2026.
Actor: authorized project agent under the continuing owner instruction.
Issue: K05. No numeric budget, product API, runtime dependency or service changes.

## Evidence and problem

The 30 normal-wait scenarios do not establish aborted-compiler CPU. Killing a
signer or its whole session can lose the compiler's final wait receipt; a missing
receipt cannot mean zero CPU. Native sampling can also miss short children.
The existing fixed supervisor keeps compiler descendants in its owned group;
retirement independently proves group/cache/scratch absence before replacement.

A [five-case native spike](../research/qualification/interrupted-resource-probe.json)
on merged PR 43 completed in 76 seconds within its 300-second bound. Controller
loss, signer loss, cancellation, paused-build issuer rotation and four-session
exhaustion all had native samples and zero owned cleanup debt. Conservative
build CPU estimates were approximately 59–82 seconds against the existing 180
seconds. These are feasibility observations, not qualification. Its cancellation
prototype sampled the boundary early; charging the entire reported cleanup again
makes that exploratory estimate conservative. The implementation must instead
record the endpoint after independently proven retirement.

## Decision and independent contract

For each existing interruption schedule, capture monotonic nanoseconds before
initialization/any owned launch. End the interrupted interval only after every
session affected by that schedule has proven group, scratch and cache absence.
For cancellation/exhaustion, that means the terminal cleanup check, not the
cancel request or start of cleanup. Retain every session's immutable nonce/group
identity and the checked absence outcome. A missing/unproved endpoint fails.

Charge the capacity of every online CPU for that entire interval, including
initialization, control work, idle time and any replacement overlap. Add all
available compiler wait user/system CPU afterward. Do not subtract overlap or
invent a user/system split for unobserved work. In integer units:

```
interrupted_capacity_ns = cpu_count * (retired_ns - started_ns)
build_cpu_upper_ns = interrupted_capacity_ns + sum(wait_user_us + wait_system_us) * 1000
```

Require positive CPU count and duration, stable native host capacity, verified
retirement and the existing 180-second build CPU gate. The fixed trusted compiler
and descendants inherit the owned group. This is not an upper bound for arbitrary
source that can escape that ownership boundary, nor exact CPU attribution.
Completed-wait receipts remain diagnostic evidence with their existing bounds;
keep failed/signaled waits and missing-wait counts honest. Resumed validation must
still have complete successful waits for its exact negative/repair compositions.
Cancellation/exhaustion require unchanged accepted source and no governing proof.

Reuse ADR 0008's verified power/QoS/deadline observer for aggregate sampled RSS,
state inventory, control CPU, cadence, terminal visibility and owned cleanup.
Do not subtract unmeasured aborted compiler time from the 30-second control gate;
subtract only actual recorded compiler elapsed spans. Conservatively bound each
aborted phase by the existing 90-second compiler gate too. All other limits stand.
Retain every interrupted result and full samples in a separate input-bound report;
CI independently reruns the schedules alongside the 30 normal-wait lifecycles.

## Limits and revisit

Exact aborted wait CPU is unavailable and remains explicitly unclaimed; passing
this method qualifies a conservative budget bound for these fixed schedules.
Sampling is not hard peak-memory enforcement. Governed acceptance throughput and
the full failure-matrix audit remain open. Revisit for arbitrary execution,
escapable descendants, different host capacity/OS, hard quotas or real providers.
