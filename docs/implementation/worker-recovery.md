# First Go worker · N02

[Issue #60](https://github.com/gonz0w/codevium/issues/60) follows
[B03](https://github.com/gonz0w/codevium/pull/83). This map records the source at
`b0abdf5` before qualification. The [admission](../milestones/N01-go-worker/admission.json)
covers source only. The production command route still refuses worker enqueue.
No facility, worker login, issuer, host policy or execution profile is installed
by this work.

## Which operation can resume?

| Boundary | Durable evidence and recovery rule |
| --- | --- |
| Request and claim · NW-01/03 | [Enqueue](../../internal/server/worker_enqueue.go) binds the controller's objective version, published revision and narrowed root checkpoint in the same transaction as ready capacity, quota and receipt. [Dispatch](../../internal/server/worker_dispatch.go) needs the original named runner claim and saved Job ID. Receiving the original claim again cannot authorize another dispatch. |
| Allocation and launch · NW-02/04 | [Allocation](../../internal/server/worker_allocation.go) fences the physical facility, job, task epoch and profile. A committed start transition gives one consumable permit. [The supervisor](../../internal/server/worker_supervisor.go) checks fresh authority and the original deadline at effects. A starting record, timeout or expired lease cannot prove the guest is gone. |
| Build and custody · NW-01/02 | [Run](../../internal/worker/run.go) retires the build guest before artifact custody and a separate test guest. [Storage](../../internal/server/worker_artifact.go) binds the original request, job digest, profile, blob ID, raw SHA-256 and charged bytes. A lost acknowledgment holds the original allocation and prevents a second store or test. |
| Test and completion · NW-02/03/04 | The independent HTTP oracle observes the service. Both retirement proofs and stored artifact custody precede completion. The result receipt under Job ID, completed task, active decrement and slot release commit together. A lost Finish acknowledgment permits no second Finish or Hold. A test observation carries no acceptance authority. |
| Restart · NW-04 | [Inspection](../../internal/server/worker_reconcile.go) rechecks current scope and original allocation history without mutating capacity. [CLI retrieval](../../cmd/codevium-client/worker.go) resolves the original result and its artifact request, then joins the two verified reads before writing bytes. A missing receipt is unresolved. Preserve identities, retained data and capacity debt until the original outcome is established. |

The [native entry](../../internal/server/worker_native.go) exists in source.
Before activation, run the [exact FreeBSD/amd64 acceptance](../milestones/N01-go-worker/TDD.md)
with one admitted bhyve allocation. Verify custody across real PostgreSQL/RLS
and mTLS interruption, independent guest retirement and authorized byte retrieval.
The Linux pilot provides separate evidence for the local path.

## Capacity decision · December 13, 2026

Keep the [B02 budget](../milestones/B-production-server/budgets.json) unchanged.
The [recorded FreeBSD service](../milestones/N01-go-worker/EDD.md#bounds-recovery-and-capacity)
exceeds its artifact size by **1,585,322 bytes**. At one upload and one
download per second the service needs 3,170,644 more bytes/s. Raising only
the artifact cap to 8 MiB would leave both transfer and project storage
underfunded. The 16 MiB worker protocol ceiling protects a single frame.
It grants no capacity.

The [offline calculator](../../tools/worker-capacity.py) reads the pinned
budget and either a byte count or the size of a regular file. It never opens
or runs the artifact. Run from the repository root.

```sh
python3 tools/worker-capacity.py --artifact-bytes 4194304
python3 tools/worker-capacity.py --artifact-bytes 5779626
python3 tools/worker-capacity.py --artifact-bytes 8388608
python3 tools/worker-capacity.py --artifact ./service
```

Exit 0 means the modeled bytes fit. Exit 1 lists exceeded assumptions in
`exceeded`. Exit 2 rejects invalid inputs or a changed budget. The first three
commands returned 0, 1 and 1 respectively. File measurement is a point-in-time
size check and cannot certify identity, provenance or runtime behavior.

| Artifact bytes | Upload + download B/s | Full reservations per API | Hot project with 9 artifacts (bytes) | Hot project with 90 artifacts (bytes) | 90-artifact quota remaining (bytes) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 4,194,304 | 8,388,608 | 8 | 126,435,328 | 466,173,952 | 70,696,960 |
| 5,779,626 | 11,559,252 | 5 | 140,703,226 | 608,852,932 | −71,982,020 |
| 8,388,608 | 16,777,216 | 4 | 164,184,064 | 843,661,312 | −306,790,400 |

### Accounting assumptions

- Follow the [workload](../milestones/B-production-server/workload.md) for
  1,800 seconds. Start with a full 128-file revision and two changed files
  for each of 99 successors. Assume unique retained 8 KiB blobs. Count each
  later payload once, including 50 uploads and 50 checkpoints per second.
  Publications reuse uploaded blobs.
- Replace six 30-second intervals at 500 requests/s with 1,000 requests/s.
  Keep 200 heartbeats/s. Uploads and checkpoints each take one sixth of the
  extra requests. This adds 15,000 of each, or 245,760,000 bytes in total.
  Evenly splitting half the writes across ten hot projects gives each
  10,500 new payloads and 326 initial blobs.
- Round-robin execution delivers nine artifacts to each of 200 projects.
  Separately model the [BS-T09 stress example](../milestones/B-production-server/TDD.md)
  by assigning half the 1,800 artifacts to those ten projects. This yields
  90 artifacts per hot project instead of nine. Its 512 MiB quota leaves
  at most 4,979,825 bytes per artifact before other costs. Neither scenario
  increases the number of builds during bursts.
- Each API has 256 MiB available for content reservations at eight times
  payload length. The table assumes no competing transfers. The 1 MiB source
  download per build is separate from the artifact rate. For the recorded
  service, aggregate retained payload is 12,657,765,200 bytes including bursts.
  This excludes metadata, retries, indexes, WAL, replicas, backups, VM disks,
  temporary files and unresolved jobs. The 64 GiB storage limit and throughput
  require actual measurement with all overhead.

[Regression tests](../../tools/tests/test_worker_capacity.py) cover both
distributions, bursts, quota edges, transfer and protocol limits, file types
and budget drift. No native attempt was made. The historical size predates
the Go 1.27.5 update. The next admission needs a measured exact service build,
a bound for its retained data and transfers, and measured peak resource and
cleanup headroom. Keep the 4 MiB B02 comparison independent of that decision.
