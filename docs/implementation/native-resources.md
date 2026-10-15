# Native lifecycle and resource qualification

K05 uses a bounded native observer and actual compiler wait accounting for its
30 full lifecycle scenarios. The lane is part of `make product` / `make verify`.
The [recorded scenario report](native-scenarios.json) retains every seeded result,
schedule, resource measurement and aggregate RSS/state sample. The source/input
identity and distribution summary are bound by [work-results.json](work-results.json).
K05 remains open for governed acceptance throughput and the remaining complete
failure-matrix audit; this lane does not claim arbitrary execution, real providers,
host isolation or production scale.

## Recorded outcome

The fresh executable candidate must pass all 30 schedules and independent
verification on the pinned native macOS ARM64 profile. The report's
complete executable input inventory matches the linked work-results record.
Observed maxima across those runs were:

| Measurement | Maximum | Admitted bound |
| --- | ---: | ---: |
| Aggregate control RSS, sampled | 62.954 MiB | 512 MiB |
| Aggregate trusted executor RSS, sampled | 430.704 MiB | 1,024 MiB |
| Conservative control CPU | 8.482 s | 30 s |
| Compiler wait CPU, user + system | 22.041 s | 180 s |
| Managed state inventory | 105.521 MiB | 256 MiB |
| Scenario time excluding actual compiler spans | 15.685 s | 30 s |
| Sampling/active-reading gap | 38.463 ms | 50 ms |
| Terminal visibility gap | 54.577 ms | 5,000 ms |

Values are rounded upward; full samples and p50/p95/max distributions remain in
the reports. Every completed run established zero remaining owned provider
resources, processes and build caches. Retained final authority/state bytes are
reported separately from disposable resources. Between zero and two discovered
short processes per run lacked an RSS sample; the wait receipts still account for
compiler descendant CPU. These results establish this bounded synthetic workload,
with the sampling limitations below, rather than a hard peak-memory guarantee.
The table above describes the historical `6c90243` recording; its subsequent
verification failed and it is not the final qualification claim.

## Scope and schedule

Seeds 17/29/43 each run ten times. Each repetition deterministically selects agent
proposal order, a dropped reply or provider exit after a durable mutation, the
adapter receiving drift, and drift size. Random credentials and immutable change
IDs remain independent of schedule seeds. Every run executes the actual TLS API,
three isolated source proposals, negative Go/HTTP oracle result, bound repair,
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

Trace rows use microseconds relative to the first sample. Process columns are
`[elapsed_us, control_rss_bytes, executor_rss_bytes, auxiliary_rss_bytes]`; state
columns are `[elapsed_us, managed_bytes, excluded_owned_cache_bytes]`. The final
inventory follows observer flush, and every successful run verifies absence of
owned processes/resources/caches before discarding its private credentials/state.
