# Server qualification workload

Admitted for implementation, October 18, 2026. This replaces the ambiguous October 16
request mix before any production measurement. The prior direct-SQL experiment
and all M2 numeric gates retain their original inputs/results.

The 2,000 distinct credentialed agents each own a durable task in one of 200
projects. All hold 30-second DB-clock leases and send independently phased
10-second heartbeats: exactly 200 heartbeats/s. Remaining traffic totals 300/s:
50 8-KiB checkpoints, 25 project discoveries, 50 task/source inspections,
25 eight-entry history reads, 50 exact receipt replays, 50 binary 8-KiB blob
uploads, 25 native revision publications and 25 validation/delivery status reads.
A publication references two uploaded changed files; these are separate HTTP
requests, not hidden inside a logical-request throughput figure. Setup creates
one replayable checkpoint receipt per agent, excluded from measured throughput.

There are 500 scheduled agent HTTP requests/s, averaged across all agents; four
seconds is the aggregate interval, not a uniform think time. Half of payload
writes target ten hot projects, whose agents consequently issue more requests.
Heartbeats always target the owning project and are never shifted to fake load.
Open arrivals and lease deadlines are independently scheduled; one outstanding
request per agent includes an explicit bounded queue. Include scheduling lag,
retries, pool admission and durable response in latency. Never drop late arrivals.
Every agent/project must execute throughout the sustained window. Report all
500/s route counts, immutable publications, checkpoints, replays and denials.

Inspect/discovery responses are bounded to 2 KiB, heartbeat to 1 KiB, history to
16 KiB, and remaining command responses to 2 KiB in the fixture. Content uploads
carry actual 8-KiB bodies. Source begins with 128 files of 8 KiB, 100 causal history
revisions per project, two changed files per revision. Hash actual bytes and
canonical source/tree/revision objects independently. Bounds (1,024 files,
4,096 entries, 1-MiB/file, 32-MiB/tree and 1-MiB manifest) have separate correctness
and +1 tests; they are not throughput claims at maximum size.

Four worker controllers and 16 execution slots run a separate measured lane.
Drive one actual independent Go/HTTP validation, governing promotion and synthetic
observed delivery per second, using 4-MiB artifacts. Provisioned execution capacity
must first demonstrate at least 1.25 completed jobs/s, each at most 10 wall seconds
and 12 CPU seconds; meeting an arrival rate does not prove spare capacity. Workers
may issue at most 64 control requests/s, counted separately, plus actual source and
artifact transfers. Each build downloads the 1-MiB source tree; artifact upload and
download each transfer 4 MiB/s. Record exact HTTP/body/byte rates for these workers,
including heartbeats and all retries. Agent and worker traffic share the admitted
API/DB/resource limits; worker requests cannot be omitted from latency/resources.
Steady governed work rotates through all projects; separately inject hot-project
execution contention. Governing/delivery rates are not inferred from publications.

The trusted execution fixture has exactly 128 files: `go.mod`, `main.go`, eight
`value00.go`–`value07.go` files and 118 `pad000.go`–`pad117.go` files. Pad to 8 KiB
with valid comments. The eight functions return independently seeded integers;
HTTP GET `/value/0`–`/value/7` returns their decimal values. Eight proposals change
one value each. One deliberately wrong value must fail the independent oracle;
a repair must pass before acceptance. Persist all exact IDs, expected eight-value
vectors and negative/repair lineage. This is a separate server fixture/profile;
it does not widen the M2 execution allowlist or admit arbitrary source execution.

Fairness is expressed in dispatch opportunities, not a promise to start 200 builds
in ten seconds on a one-build/s service. For equally weighted eligible projects,
none may be skipped for more than 200 successful dispatches; a quiet project gets
its turn before a hot project monopolizes successive rounds. With a free matching
slot and no preceding eligible backlog, dispatch within one second. Queue admission
is bounded to 100/project and 400 globally; reject excess work explicitly without
success receipts. Accepted job queue wait/drain is at most 400 seconds under the
qualified >=1.25/s service capacity. Paused capacity, missing capability and expired
claims are explicit blocked/recovery states, not falsely counted as eligible service.

The 1,000 agent-request/s bursts increase non-heartbeat traffic while preserving the
200/s lease traffic (800/s other routes in their relative proportions), for 30
seconds every five minutes. Clear API backlog within 60 seconds; executor backlog
uses its separate 400-second bound. Classify overload, cancellation, causal conflicts
and retry debt. Fault-phase 16-way same-base contention is reported separately from
successful useful work. Preserve every failure and do not reduce rates to fit the
current 2-GiB lab VM. The production topology and off-host recovery budget in
`budgets.json` remain unprovisioned/unqualified until B02 actually measures them.
