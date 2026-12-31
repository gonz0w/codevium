# Native sampling cadence and terminal visibility

Status: Accepted for bounded M2 qualification, October 15, 2026.
Actor: authorized Codevium project agent under the owner's instruction to continue.
Issue: K05. No numeric budget is changed.

## Evidence

The [0798ee0 matrix](../implementation/native-scenario-failures/0798ee0.json)
completed 30 lifecycles but failed two coverage measurements. An owned-child native
probe showed that basic process information disappears for zombies while resource
snapshots remain queryable. A birth-bound resource fallback and before/after-wait
native regression corrected that observer defect.

The [112e0fb matrix](../implementation/native-scenario-failures/112e0fb.json)
then completed 30 lifecycles with one failure. Its raw retained samples identify a
55.931-ms interval from a final active reading to confirmed PID absence; the
observer's largest actual tick gap was 14.011 ms. The failure field combined
sampling cadence, active read gaps and terminal visibility into one quantity.
Those have different physical meanings. Both failed matrices remain unqualified.

## Decision

Enforce the existing 50-ms sampling limit against actual observer tick intervals
and successful active-to-active reading gaps. A process observed active again
after an unreadable interval over 50 ms still fails; a configured five-ms timer
alone is insufficient.

Separately report the interval ending in a kernel exit snapshot or proven PID
absence. This terminal visibility interval is not a period between two live RSS
readings. Bound it by the existing five-second cleanup/retirement limit, retain
every unreadable event and require independent PID absence before cleanup passes.
An exit snapshot by itself is not absence. A missing/unresolved terminal observation
continues to fail. All measurements and failures stay in the per-run report.

Charge every online CPU for unobserved control intervals spanning counter/image
resets and final disappearance. Compiler wait receipts include reaped descendant
CPU and maximum RSS; enforce their individual maximum RSS against the existing
trusted-build memory bound as an additional check on short compiler processes.

RSS evidence remains native sampled aggregate usage. It cannot establish a hard
peak-memory limit during unreadable terminal intervals or for a child that begins
and ends entirely between polls. Record that limitation; do not claim OS-enforced
memory confinement. Real untrusted execution and hard host quotas remain N01/M3.

## Consequences and revisit

This refines the measurement contract rather than relabel a failed run as passed.
It requires a fresh 30-run recording at the changed executable input inventory.
The original failed results and raw diagnostic evidence remain retained. The
50-ms cadence, CPU/RSS/state budgets, five-second cleanup gate, immutable subjects,
fencing and governing acceptance boundaries are unchanged.

K05 remains open for governed throughput, aborted-compiler CPU and its complete
failure-matrix audit. Revisit this decision when qualifying a different OS/kernel,
arbitrary source execution, hard resource enforcement, or a provider/facility that
cannot establish terminal identity and absence independently.

## Explicit observer scheduling profile

The later 748aa80 recording passed all 30 scenarios, but independent CI at the
same complete executable input inventory found a 106.505-ms actual tick delay.
This is an observation failure, not terminal visibility, and remains failed.
The observer inherited ordinary scheduling priority. The original trace cannot
distinguish time blocked inside a native read from time waiting to be scheduled;
do not claim a proven root cause or discard the failure.

The authorized project agent admits an explicit native user-interactive QoS
request for the single test observer thread, verified through the native pthread
API at startup and in its self-test. The monitored product processes retain
their scheduling policy. Record sampling-work and wait durations separately.
This adds no service, dependency, persistent setting or numeric budget increase.
It does not establish a real-time host guarantee. Fresh recording and independent
CI must pass the same 50-ms actual tick/active-reading gate at the changed inputs.

## Deadline cadence correction

The [fd3154c matrix](../implementation/native-scenario-failures/failed-qualification-bbfa757b10570938.json)
completed 30 lifecycles with one 65.038-ms sampling failure despite the verified
QoS request. Its new phase trace records 32.105 ms inside sampling followed by
32.933 ms outside sampling. The relative loop always added a new five-ms sleep
after work, including when work had already consumed the intended period.
Scheduling hints alone did not qualify the observer; preserve that failure.

The authorized project agent adopts deadlines measured from each poll's start.
Work consumes the existing five-ms period. Wait only for a future deadline using
the native Mach deadline primitive; an overdue poll gets no additional deliberate
sleep. There is no busy catch-up burst. Native self-test cases independently
specify remaining wait after short, exactly full-period and overdue work,
including the observed 32.105-ms work duration. Actual gaps and phase durations
remain recorded and the 50-ms gate is unchanged. A native read or scheduling
delay can still fail it. Fresh recording and CI are required.

## Isolate trace writes and fix the wake target

Accepted for the test observer on December 31, 2026 under
[the B02 investigation](https://github.com/gonz0w/codevium/issues/51#issuecomment-8258314555).
[Controlled delays](../research/qualification/observer-delay.md#client-certificate-trials)
exposed two ways the observer itself can extend a gap. The old loop wrote to
the filesystem on the polling thread. It also added a previously calculated
remaining wait to a fresh clock reading. A pause between those operations
could move the requested deadline forward.

Capture the absolute Mach deadline before sampling. Keep the monotonic
timestamps and actual interval checks. Hand off complete trace chunks to
one private writer thread in the observer process. Keep four 64 KiB slots,
including the active write. A single slot cannot absorb a second flush while
the first is in progress. Four slots give bounded headroom for short stalls.
Fail on queue exhaustion, write or close errors, or an incomplete drain.
Charge the entire 320 KiB capacity including the formatter to each pre-drain
state sample. Keep the final measurement after the writer joins.

This decision adds no service or product dependency. It does not authorize
real-time priority, change the sampling limits or clear historical failures.
An OS scheduling pause or kernel call can still violate the limit.
