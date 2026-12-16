# Local governed load

This is a bounded [B02 workload](../milestones/B-production-server/workload.md)
for BS-T03 and CV-T17. [Results](production-server.md#concurrent-execution-and-governed-delivery)
include the separate capacity and contention phases. No production route
or command was added.

## Run the workload

Use an owned, disposable Linux ARM64 Podman machine named
`codevium-b02-load` (or append a numeric suffix and pass `--load-machine`).
Start it with 16 CPUs, 32 GiB RAM and an 80 GiB disk. Keep the pinned
[PostgreSQL image](../research/server-admission/evidence/attempt-20261018-082330/image-pin.json)
in its local store. The harness checks the digest and refuses to pull a
replacement. Supply the matching Linux ARM64 Go archive from
[the pin list](../../tools/go-artifacts.json). The measured setup used
`codevium-b02-load-104` on a Mac, with no shared project mount. Only an
empty directory was shared. Allow at least 28 GiB free in the guest for
the 24 GiB data bound and 4 GiB reserve.

```sh
python3 tools/server-contracts.py --http-window governed-preflight --go-archive "$GO_ARCHIVE"
python3 tools/server-contracts.py --http-window governed-sustained --go-archive "$GO_ARCHIVE"
```

Run the 90-second preflight first. Keep all source inputs unchanged through
cleanup. The 1,800-second run uses the original [leased schedule](leased-agents.md)
with all six bursts. Each run starts a new database and deletes its own
container, volume and private directory. Preserve failures alongside passes.

## Scheduled worker tests, December 15

The current harness uses the production enqueue transaction and
[worker scheduler](../../internal/server/worker_turn.go). The first
[30-minute campaign](#original-workload) used preassigned jobs.
Its results remain separate. For scheduled tests use the commands above with
`--load-machine codevium-b02-load-105` and the same machine sizing.

The test controller submits each composed revision through a private mTLS
handler. It stores the proposed tree once, then calls `worker:enqueue` in
the same transaction. Each trusted controller uses a runner identity and a
short-lived, worker-only database login passed over a private pipe. Neither
credential reaches the compiler or service. After the scheduler selects a
task, the handler checks its lease, epoch, version, project and exact revision
before reading the bytes. The controller compares them with the expected
composition. Only an explicit no-turn result permits another selection,
up to three attempts. The launch delay includes submission and selection.

In the [first attempt](server-read-api/evidence/255446d3fbf54c3fb86f151a0bd0474b/contracts.stdout),
one hot-project start took 1.150 s against the 1 s limit. Removing duplicate
tree processing brought that phase under budget. During the
[next burst](server-read-api/evidence/7064df0d5ca2490eb99892c0a7e09d6a/contracts.stdout)
job 34 waited 1.169 s, including 1.063 s in submission. The
[worker source reader](../../internal/server/worker_dispatch.go) now shares
the publication path's two project-scoped queries for sizes and bodies.
It charges duplicate file references against the caller's limit before
fetching bodies, rechecks lengths and hashes, and retains the worker's
module and tree checks.

The [passing preflight](server-read-api/evidence/be221e8fa3314b80990869c0b0cce3c6/contracts.stdout)
verified 60,000 agent requests and 90 governed deliveries in 90 seconds.
The 540 worker HTTP calls peaked at six/s. Their p95 was 113.41 ms and
p99 was 147.30 ms. Maximum arrival-to-build delay was 245.88 ms in the
window and 351.07 ms during hot contention. The longest job took 894.56 ms.
The separate 32-job capacity phase delivered 2.507/s. Including capacity,
contention, the intentional failure and repair, the database held 129
enqueue/claim pairs and 128 accepted and observed results. Every claim
took one attempt. All 400 slots returned, and all 200 projects retained
their ten active agent leases. A replacement API retrieved a checkpoint
receipt. [Publication and restart](server-read-api/evidence/0773e7a2dc234bbb974414fd2ca1253d/contracts.stdout)
passed on the same source. The four attempts used 312.52 measured seconds.

The [scheduled 30-minute run](server-read-api/evidence/b1e0ddf055db4d1aa66b84bbeca52d7a/contracts.stdout)
on signed commit `83d3f404` passed the same schedule as the original run.
[Window and queue results](production-server.md#scheduled-enqueue-and-claim)
include the separate capacity and contention phases. The product check then
flagged two test-only style errors. The only changes to execution inputs
renamed `staleLoad` to `errStaleLoad` and used `http.StatusForbidden` for
403. A [new preflight](server-read-api/evidence/678195556d094315b761e3d1604cd43e/contracts.stdout)
and [publication and restart test](server-read-api/evidence/8ed600765b1a43feb6ba2d6d3393525e/contracts.stdout)
passed on those final inputs. The 30-minute measurement remains tied to
the preceding test source. All seven attempts consumed 2,298.48 of the
2,400 measured seconds, leaving 101.52 seconds.

The hot and quiet tasks shared a choice of offers. Completion alone cannot
establish selection order or sustained fairness. The claim runs through the
worker role. Fixture staging, execution, completion and synthetic observation
still use the trusted lab harness. Production worker custody, queue draining
under saturation and recovery under load remain open.

## Original workload

* Four [controller processes](../../internal/server/governed_controller_test.go)
  receive distinct mTLS identities over private pipes. The verifier keeps its
  own key. Both use the same two test API processes, admission, PostgreSQL
  pools and storage as the eight independent agent processes. In this original run,
  controllers received no database credentials. The production content endpoints carry the
  artifact transfers.
* The [test-only handler](../../internal/server/governed_lane_api_test.go)
  created a leased build directly and served a canonical 128-file fixture
  as 1 MiB of concatenated bodies. Eight same-base changes each replace one
  value. The controller checks every byte against the trusted fixture before
  materialization. It builds with the pinned Go 1.27.5 compiler, offline,
  with a shared guest build cache warmed on a different fixture. Never use
  this trusted process harness to execute an untrusted repository.
* The 4 MiB artifact includes a length prefix, gzip-compressed executable
  and zero padding. Each job uploads and downloads it. The verifier checks
  the blob and executable digests, starts a loopback service and checks eight
  endpoints against the campaign seed. The API checks signed evidence and
  seals the accepted revision and one synthetic operation in one transaction.
  The verifier starts a fresh instance of that binary and repeats all eight
  checks before acknowledging observation.
* The negative changes value 3. Its failed evidence blocks the objective.
  The repair uses the same baseline and expected vector. Sixteen concurrent
  submissions of its proof produced one acceptance and 15 stale responses.
  Four concurrent hot builds ran alongside a quiet tenant. A separate
  [16-owner phase](../../internal/server/governed_contention_test.go) made 32
  content uploads and 16 real publications to one project. All 120 pairings
  of the persisted changes conflicted on overlapping writes. These phases
  are excluded from the one-per-second useful work count.
* A [regression check](../../tools/tests/test_governed_load.py) recomputes
  expected vectors and checks recorded identities, transfer sizes, failure
  lineage, timing, receipts and contention counts. Database rows existed
  inside the owned lab. The archive retains IDs and execution observations,
  not private keys or executable artifacts.

## Attempts and limits

The first candidate campaign used 2,116.87 measured seconds. The initial
[Go temporary directory](server-read-api/evidence/15dc8c9fcb8c4f1f93a9523aa9f9d644/contracts.stdout)
mistake hid the module. PostgreSQL then [rejected an unsealed delivery batch](server-read-api/evidence/743a40d650f946c8a4dea6839226a440/contracts.stdout).
The fix puts the synthetic operation in the accepted batch. The product
pilot still requests zero operations. A subsequent [input change](server-read-api/evidence/8c1f4461745a4a94a83f9ed27972ee95/result.json)
invalidated a passing test. One further compile failed before lab setup
because the minimum RSS check required a slice. After fixing that check,
[frozen preflight](server-read-api/evidence/80c7bbbbbb084b59a8b99e45668c5ffb/result.json)
passed. The [first sustained attempt](server-read-api/evidence/4714d75e4b634b7cb2d6ed5e81d01ddf/contracts.stdout)
completed all 1,800 worker jobs but hit a five-second statement timeout
during the final agent census. It had no final traffic report or verified
restart. The failed statement was not individually identified.

The revised candidate prints traffic before the census and groups receipts
by owner. Only the observer's post-window, read-only transaction has a
60-second statement limit and 75-second total deadline. Live API deadlines
and all throughput and latency thresholds stay fixed. This campaign used
1,986.19 measured seconds across [preflight](server-read-api/evidence/3b0de3a2c10242bb9b211ca684635f62/result.json),
[sustained](server-read-api/evidence/880e911ca3e54f1bb7d095e37d016d86/result.json)
and the [publication and recovery regression](server-read-api/evidence/da00c246a30d454b9b156f92585f09b7/result.json).
Each candidate was within its 2,400-second limit.

The guest shared 16 virtual CPUs across all roles. PostgreSQL was capped
at four CPUs and 7,680 MiB. The controllers had 16 available slots, with
five simultaneous jobs in the hot phase. This does not demonstrate 16
simultaneous executions, aggregate execution memory, scheduler fairness,
queue draining, recovery under load, or independent hardware capacity.
The synthetic target is a local process. No provider was deployed.
