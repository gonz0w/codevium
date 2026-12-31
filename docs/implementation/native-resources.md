# Native lifecycle and resource qualification

K05 uses a bounded native observer and actual compiler wait accounting for its
30 full lifecycle scenarios. The lane is part of `make product` / `make verify`.
The [recorded scenario report](native-scenarios.json) retains every seeded result,
schedule, resource measurement and aggregate RSS/state sample. The source/input
identity and distribution summary are bound by [work-results.json](work-results.json).
K05 remains open for governed acceptance throughput; the reviewed
failure-matrix audit passes at this candidate, while this lane does not claim
arbitrary execution, real providers, host isolation or production scale.
The separate [interrupted resource lane](interrupted-resources.md) uses ADR 0009's
conservative capacity bound when signer loss prevents a final compiler wait.
Normal-wait data does not itself establish that bound or exact aborted CPU.

## Recorded outcome

Signed executable candidate `9b3c45219aa44bbed885bfc7afe1f6c33dafc164`
passed all 30 schedules on the pinned native macOS ARM64 profile using the explicit
[eight-builder/fifty-file governed profile](governed-workload.md). The complete
executable inventory matches work-results. Observed maxima were:

| Measurement | Maximum | Admitted bound |
| --- | ---: | ---: |
| Aggregate control RSS, sampled, including agent clients | 203.844 MiB | 512 MiB |
| Aggregate trusted executor RSS, sampled | 431.516 MiB | 1,024 MiB |
| Conservative control CPU | 9.064 s | 30 s |
| Compiler wait CPU, user + system | 17.825 s | 180 s |
| Managed state inventory | 112.875 MiB | 256 MiB |
| Scenario time excluding actual compiler spans | 11.738 s | 30 s |
| Sampling/active-reading gap | 10.278 ms | 50 ms |
| Terminal visibility gap | 31.260 ms | 5,000 ms |

Observer work and wait maxima were 3.359 and 9.814 ms.
Values are rounded upward; full samples and distributions remain in the reports.
Every run proved zero remaining owned provider resources, processes and build
caches. All registered control roots, including proposal/repair clients, had exact
PID-bound wait receipts; 14 discovered short processes lacked an RSS sample in
this matrix. Compiler wait accounting still includes reaped compiler descendants;
hard peak RSS is unclaimed. Owner initialization/inspection drivers and the observer retain the
existing external harness scope; scenario wall time still includes initialization.
These are sampled bounded-fixture observations, not hard peak-memory guarantees,
a steady-state SLO, general source complexity or production-scale qualification.

## Scope and schedule

Seeds 17/29/43 each run ten times. Each repetition deterministically selects agent
proposal order, a dropped reply or provider exit after a durable mutation, the
adapter receiving drift, and drift size. Random credentials and immutable change
IDs remain independent of schedule seeds. Every run executes the actual TLS API,
eight isolated source proposals with a proved owned-client launch barrier, negative Go/HTTP oracle result, bound repair,
positive independent evidence and atomic source/artifact/intent acceptance. It
then injects the provider failure through offline fixture administration, restarts
the authority, reconciles the same mutation identity, rejects an old incarnation,
releases both dependent resources, backs up/restores accepted state, repairs drift,
observes health and retires the temporary environment to completion.

Fault injection respects the provider's existing exclusive lock. Stopping before
injection fences the unstarted accepted intent; activation records its independent
no-effect outcome and replans. That historical operation stays in the ledger.
Recovery assertions identify the actual unknown operation rather than require an
empty prior history. Attempts, reservations and final spend remain recorded.

Full runs let both compilers finish so wait accounting is complete. The separate
compiled interruption cases still kill an actual compiler/signer and exercise
cancellation, rotation and exhaustion at the same candidate. This report does not
claim exact wait CPU for an aborted compiler whose owning signer was killed.

## Native process measurements

The observer is a small test-only C program compiled with the admitted Clang/SDK.
It adds no product dependency or service. Its private stdin registers controller
PIDs; `libproc` discovers only their descendants and retains PID/start-time
identity across reparenting. PID reuse ends the old identity. It never signals
processes, except signal zero to independently query absence. A missing/denied
resource reading retains uncertainty until absence is proved; it cannot establish
successful cleanup. Fork-to-setsid transitions promote the fixed verifier session
and its descendants into the executor class.

Basic process information can disappear while an exited process remains as a
zombie. The observer still reads the native resource snapshot, bound to its
previously observed Mach process-start identity. An exit snapshot preserves actual
resource coverage but does not establish PID absence; cleanup still requires
independent absence. The native self-test exercises this state before and after
`wait4`, including final CPU units and identity binding.

Sampling is configured at five milliseconds. Reports retain actual ticks and
active-to-active reading gaps and enforce the admitted 50-ms limit. Terminal
visibility is separately recorded, bounded by cleanup and charged to the CPU
uncertainty bound under [ADR 0008](../adr/0008-native-sampling-and-terminal-accounting.md).
Aggregate executor RSS
includes supervisor, signer, compiler descendants, service and diagnostic children;
this conservatively exceeds compiler-only RSS. Control and provider/auxiliary RSS
are separate. RSS is a sampled aggregate, not a hard peak-memory guarantee.
Discovered processes that exit before a valid reading are counted explicitly.
Children created and reaped entirely between polls can escape RSS sampling;
compiler wait accounting still includes their CPU. No exact peak-RSS claim follows.

The observer explicitly sets and verifies its single sampling thread's native
`QOS_CLASS_USER_INTERACTIVE` profile. Product processes keep their own scheduling
policy. This prevents the measurement thread from silently inheriting ordinary
or background scheduling as though that were an admitted monitoring profile.
It is a scheduling request, not a real-time guarantee: the 50-ms actual-gap gate
still fails if the host cannot service it. Tick records retain the previous
sampling-work and wait durations separately; result summaries expose their
maxima so a subsequent delay can be diagnosed without weakening coverage.
Each poll's work consumes its five-ms period. The loop waits only to a future
deadline measured from that poll's start; overdue work gets no extra sleep.
The observer fixes the Mach wake target before the poll. A separate
writer drains up to four pending 64 KiB chunks in order. The poll fails on
overflow. The harness requires successful output and close before accepting
the trace. See the [delay experiments](../research/qualification/observer-delay.md#client-certificate-trials).

Mach CPU counters are converted using the native timebase. A self-test compares
live counters with `getrusage` and verifies that waited descendant CPU reaches
`wait4`. Counter/image changes start conservative accounting segments instead of
discarding earlier CPU. Control CPU additionally charges every online CPU for
each interval spanning a counter/image reset and the interval between its last
successful reading and proven exit. The gate uses
that upper bound, not sampled CPU alone. Per-control readings and exit intervals
allow the bound to be recomputed. `RUSAGE_CHILDREN` deltas at controller waits are
reported separately and are not double-counted as control self CPU.

The verifier now retains owner-private `security/validation.usage` receipts with
exact composition identity, actual compiler elapsed duration, exit status and
`ProcessState.SysUsage` CPU/max-RSS at wait. Compiler CPU includes its reaped
descendants; it closes short-child gaps that sampling cannot cover. At most 64
receipts are retained, with a required private-file boundary and fail-closed writes.
These diagnostics are outside signed governing predicates and grant no acceptance
authority. They survive scratch/cache retirement; restored copies are deduplicated
by immutable receipt identity when measuring the scenario. No SQL schema changes.

The SDK and native probes are authoritative for this qualification. Apple's
[libproc implementation](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/libproc/libproc.c)
also documents the distinction between PID counts returned by the child-list
wrapper and buffer bytes accepted as its argument; confusing them omits children.

## State, timing and failure handling

A separate sampler inventories the complete private scenario directory, including
both authority roots, backups, DB/WAL/SHM, security, providers, logs, retained source,
artifacts and staging. Logical regular-file bytes count once by device/inode;
unexpected symlinks/special files fail. Concurrent disappearance during trusted
build/restore/retirement is expected. Owned external build caches are inventoried
separately and must be absent after successful cleanup. The pinned compiler/module
and developer tool caches outside the scenario are excluded from managed state;
they are not product allocations made by this objective.

Real monotonic elapsed time includes bootstrap, API clients and measurement
overhead. Only actual serial compiler execution spans are subtracted from the
scenario's 30-second control gate. Each compiler retains the 90-second limit;
their full-scenario CPU sum must fit 180 seconds. Control CPU, RSS, managed bytes,
recovery, restore, cleanup and persistent attempt/effect gates retain the admitted
limits. Logical time is used only for the existing scheduler contract.

The runner atomically checkpoints the active schedule and every completed outcome,
including full samples, after each run. An interrupted write preserves the prior
checkpoint under `.tools/native-progress-*.json`. The report stores all 30 outcomes even if a run fails. A failed recorded attempt
is archived before replacement. Repeating identical executable inputs cannot erase
an unresolved earlier failure and produce a qualification claim. Failed private
fixtures retain their bounded logs and ownership/state evidence; they are not
declared successful teardown. Exploratory development caught counter-unit, exec,
exit-permission and fork/session observation races before recording a clean
candidate. Regression coverage guards the accounting and uncertainty boundaries.

The [first signed recording attempt](native-resource-attempt-804ff92.json) was
interrupted after 12 reported passing subruns when review found a missing CPU bound
at counter resets. It remains explicitly incomplete and unqualified. Its initial
runner retained completed metrics only in memory; that evidence gap motivated the
atomic per-run checkpoints. Both corrections precede the final recording; no
numeric limit was raised.

The [next complete attempt](native-scenario-failures/0798ee0.json) retained all 30
completed lifecycles and two failed coverage gates: 58.438 and 50.943 ms. Actual
observer tick gaps in those two runs were 14.817 and 21.954 ms. A controlled child
probe reproduced the basic-info/zombie distinction; the resource API continued
returning valid final snapshots. The observer was corrected to query those
snapshots under the existing birth binding. The 50-ms coverage gate is unchanged.
Numeric-only raw observer samples are also retained privately under ignored
`.tools/native-resource-raw/` for diagnosis after disposable fixture cleanup.

The larger eight-builder candidate's independent CI retained a 73.438-ms active
sampling failure in controller interruption after its local thirty/six matrices
passed. The [bounded investigation](../research/qualification/observer-delay.md)
records that unresolved failure and diagnostic-only follow-up. Passing local
evidence does not override independent CI. The initial diagnostic follow-up changed neither the threshold nor the latch; ADR 0013 below subsequently corrects current-result bookkeeping while retaining the full-qualification blocker.

The [112e0fb attempt](native-scenario-failures/112e0fb.json) retained another 30
completed lifecycles and one 55.931-ms terminal-visibility failure, with a maximum
actual tick gap of 14.011 ms. ADR 0008 separates those quantities while preserving
the original failure. Fresh recording is required; it is not retrospectively
marked qualified. Active sampling still has its original 50-ms gate, and terminal
uncertainty remains visible, CPU-charged and bounded by the cleanup contract.

The [6c90243 recording](native-scenario-failures/6c90243-recording.json) passed
30 runs, but its [independent verification](native-scenario-failures/6c90243-verification.json)
then failed 18 of 30 schedules during repeated host sleep/wake cycles. Native tick
gaps reached minutes; expired request envelopes and validation timeouts also
failed honestly. The [sanitized host incident](native-scenario-failures/6c90243-host-suspend.json)
retains time/reason categories from the local power log. The passing recording
alone cannot qualify this candidate; both complete matrices remain retained.

Qualification now owns temporary native idle/system sleep assertions on AC power,
verified against its exact `caffeinate` PID before execution. The guard watches
the qualification parent and is reaped on success or failure. A native regression
checks actual assertion ownership and release on failure. This uses the admitted
OS utility, adds no product service, and changes no machine power configuration.
Forced sleep or another scheduling outage can still fail the unchanged sampling
gate. The new assertion scope and workload condition require fresh recording and
verification at the changed executable input inventory.

The [748aa80 recording](native-scenario-failures/748aa80-recording.json) passed
30 runs, but [independent CI](native-scenario-failures/748aa80-ci.json) retained
one 106.505-ms actual sampling failure among its 30 completed lifecycles. CI used
the PR merge candidate `fc16e85e3045123983cf03b0b33eb818c3aed7d4`;
its complete executable inventory matches the signed 748aa80 recording exactly.
This failure is not terminal visibility and is not waived. The trace does not
separate observer work from scheduling wait, so the cause is not proved. The
explicit observer QoS and phase diagnostics above require fresh recording and CI;
the earlier passing matrix cannot erase a failed independent verification.

The [fd3154c matrix](native-scenario-failures/failed-qualification-bbfa757b10570938.json)
completed all 30 lifecycles but retained one 65.038-ms sampling failure: 32.105 ms
of work plus 32.933 ms before the next tick. QoS alone was insufficient. The
post-work relative sleep consumed an additional period even when the poll was
already overdue. ADR 0008 adopts the start-bound deadline correction above;
no failure is relabeled and the same actual-gap gate still applies.

Trace rows use microseconds relative to the first sample. Process columns are
`[elapsed_us, control_rss_bytes, executor_rss_bytes, auxiliary_rss_bytes]`; state
columns are `[elapsed_us, managed_bytes, excluded_owned_cache_bytes]`.
Before drain, state samples include a conservative 320 KiB allowance for
the writer queue and formatter. The final inventory follows observer flush.
Every successful run verifies absence of owned processes, resources and
caches before discarding private credentials and state.

Under [ADR 0013](../adr/0013-current-verification-and-qualification-history.md), current complete observations and historical qualification are reported separately. Current numeric failures still fail capability CI. Earlier failed reports remain failed and archived; same-input history emits an explicit warning and blocks full qualification. Known unresolved evidence is additionally tracked and input-bound so a clean cache or a changed verification script cannot clear it.

### Claim recovery candidate

The [first recording of 1264b14](native-scenario-failures/failed-qualification-d9c4e6230bc9d3ab.json)
completed all 30 schedules. Seed 17, repetition 1 had a 90.685 ms sampling
gap against the 50 ms limit. Maximum observer work was 90.682 ms and
maximum wait was 33.050 ms. The cause remains unknown. Cleanup counters
were zero. The [same-input retry](https://github.com/gonz0w/codevium/blob/5618f14/docs/implementation/native-scenarios.json)
passed all schedules. The [blocker inventory](../milestones/M2-local-kernel/qualification-blockers.json)
binds the full failed report so a fresh checkout or a new source revision
retains the hold without relying on private progress files.

The [first recording after adding the blocker](native-scenario-failures/failed-qualification-3b0c006c19b5517a.json)
on `8c7517e` completed all 30 schedules with a second failure. Seed 29,
repetition 6 had a 60.325 ms gap. Maximum observer work was 60.321 ms
and maximum wait was 36.770 ms. No owned processes or resources remained.
The inventory retains both failures independently of subsequent runs.

The [first API-loss product recording](native-scenario-failures/failed-qualification-da66f90f2e7411f6.json)
on `c278446` completed all 30 schedules. Seed 29, repetition 6 recorded
a 102.408 ms gap against the unchanged 50 ms limit. Maximum observer work
was 102.386 ms and maximum wait was 9.786 ms. Cleanup counters were zero.
The same schedule previously exceeded the limit on `8c7517e`. The cause
remains unknown. The inventory retains the two observations separately.

### Rotation sampling in CI run 52305042349

[PR #136 CI](https://github.com/gonz0w/codevium/actions/runs/52305042349)
on merge `750ee9c` completed [all six interruption schedules](native-scenario-failures/failed-interrupted-c38f386775186629.json).
Only rotation failed. The maximum sample gap reached 202.185 ms against
50 ms. Maximum observer work was 202.180 ms and maximum wait was
12.242 ms. These maxima do not establish the cause. CI stopped before
the normal matrix and PostgreSQL. The [qualification inventory](../milestones/M2-local-kernel/qualification-blockers.json)
retains this seventh blocker across input changes and later passing runs.

### Sampling gap in CI run 52367613699

[PR #142 CI](https://github.com/gonz0w/codevium/actions/runs/52367613699)
on merge `24e3ac1` completed [all 30 normal schedules](native-scenario-failures/failed-qualification-dff9fac6795860c4.json).
Only seed 43, repetition 1 failed. The maximum sample gap reached
122.689 ms against the unchanged 50 ms limit. Maximum observer work
was 122.686 ms and maximum wait was 6.271 ms. These maxima do not
establish the cause. CI stopped before PostgreSQL. The [qualification
inventory](../milestones/M2-local-kernel/qualification-blockers.json)
retains this eighth blocker across input changes and later passing runs.

### Sampling gap during local project revocation verification

The [local product matrix](native-scenario-failures/failed-qualification-ff390460a48045d5.json)
on `ab1ce83` completed all 30 normal schedules. Only seed 17,
repetition 9 failed. The maximum sample gap was 54.307 ms against the
50 ms limit. Maximum observer wait was 51.134 ms and maximum observer
work was 5.771 ms. These measurements do not establish the cause.
Both owned cleanup counters were zero. The [qualification inventory](../milestones/M2-local-kernel/qualification-blockers.json)
retains the ninth blocker across input changes and later passing runs.

### Sampling gap during client issuer expiry verification

The [local recording on ac3a767](native-scenario-failures/failed-qualification-d5fb08bdf321ecee.json)
completed 30 normal schedules. Seed 17, repetition 3 recorded a 54.406 ms
sampling gap against the 50 ms limit. Maximum observer wait was 52.790 ms
and maximum observer work was 36.173 ms. The cause remains unknown.
No owned processes, build caches or resources remained after cleanup.
The [qualification inventory](../milestones/M2-local-kernel/qualification-blockers.json)
retains the failed recording across source changes and subsequent runs.

The [next recording on 8b3fba2](native-scenario-failures/failed-qualification-bcdb24170449a017.json)
passed all six interruption schedules and 29 of 30 normal schedules.
Seed 17, repetition 3 passed this time. Seed 43, repetition 7 failed.
Consecutive process sample timestamps show two gaps over 50 ms, first
107.517 ms and then 67.050 ms. Maximum observer wait was 107.249 ms
and maximum observer work was 67.047 ms. The summary does not identify
the cause of either gap. Owned cleanup counters were zero. Both recordings
remain separate qualification blockers.

### Verification after isolating trace writes

The [normal recording](native-scenarios.json) on `06b9ac5` passed all
30 schedules. The largest actual gap was 10.428 ms. Seed 17, repetition 3
measured 6.483 ms and seed 43, repetition 7 measured 7.552 ms. All six
[interruption schedules](interrupted-scenarios.json) passed with a maximum
gap of 9.356 ms. The recording used the original 50 ms limit on a host
with a coordinated quiet window. This result cannot separate the effects
of the host workload from the [observer changes](../research/qualification/observer-delay.md#client-certificate-trials).
All 12 historical qualification blockers remain open.
