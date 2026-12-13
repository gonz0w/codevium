# First Go worker · N02

[Issue #60](https://github.com/gonz0w/codevium/issues/60) follows
[B03](https://github.com/gonz0w/codevium/pull/83). The worker path is under qualification. The [admission](../milestones/N01-go-worker/admission.json)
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
| Restart · NW-04 | [Inspection](../../internal/server/worker_reconcile.go) rechecks current scope, allocation history, original receipts and stored bytes without mutating capacity. [CLI retrieval](../../cmd/codevium-client/worker.go) resolves the original result and its artifact request, then joins the two verified reads before writing bytes. A missing receipt is unresolved. Preserve identities, retained data and capacity debt until the original outcome is established. |

The [native entry](../../internal/server/worker_native.go) exists in source.
Before activation, run the [exact FreeBSD/amd64 acceptance](../milestones/N01-go-worker/TDD.md)
with one admitted bhyve allocation. Verify custody across real PostgreSQL/RLS
and mTLS interruption, independent guest retirement and authorized byte retrieval.
The Linux pilot provides separate evidence for the local path.

## PostgreSQL custody and restart · NW-01, NW-03 and NW-04

A completed allocation alone is insufficient to resolve a lost reply.
[Recovery](../../internal/server/worker_reconcile.go) checks the result request
digest against the original facility and job, then matches the exact result and
artifact key. For every state with recorded custody it verifies the actor-scoped
artifact receipt, job digest, profile, blob identity, length and raw SHA-256.
It reserves space for the profile bound before taking database locks, reads the
blob within that limit and checks authority again after the read. Absent,
oversized, mismatched or inaccessible evidence leaves the outcome unresolved.
A read cannot restart a guest, resubmit a command or release a slot.

### Reproduce the component contract

On the existing owned local Linux ARM64 Podman lab with the pinned PostgreSQL
18.6 image already present and at least 4 GiB free, pass one of the measured
[service builds](first-go-service-go1275.json) as **data**. Use the pinned
repository Go tools and module cache. The driver checks the artifact digest
before setup, retains the isolated lab after stopping it and prints the private
evidence directory. Run separately from other qualification workloads.

```sh
python3 tools/server-contracts.py --worker-artifact /path/to/measured/artifact
```

The [integration case](../../internal/server/worker_integration_test.go)
installs a fresh schema and test identities. It seeds the immutable example
revision and a fixture facility, then exercises controller enqueue, runner
claim, rejection of replay, prepared dispatch and the real SQL worker boundary.
On an unsupported host the FreeBSD constructor must refuse the prepared job.
The remainder uses intercepted guest and oracle calls. No downloaded or supplied
artifact runs in this test.

After PostgreSQL confirms the final COMMIT, a TLS bridge drops the reply.
The caller must return UNKNOWN and retain the original work. The test replaces
one API process and the worker connection pool. It checks the surviving and
replacement APIs over mTLS, compares every byte, rejects a stale epoch, wrong
digest and unrelated actor, and checks unchanged quota after recovery.
Exactly one completed job, six ordered transitions, two custody/result
receipts, one artifact blob and zero active or ready tasks are required.
[Regression cases](../../internal/server/worker_reconcile_test.go) additionally
exercise missing evidence, changed keys and content, incorrect facility binding
and authority expiry during inspection.

### Observed December 13, 2026

The 5,800,106-byte fixture passed on a disposable Darwin ARM64 PostgreSQL 18.6
cluster. A separate cold restart of that cluster on a private socket in read-only
mode confirmed the persisted receipts, content hash, exact bytes, transition
order, empty queue and released SQL facility. That independent database check
is separate from the command above. The Linux ARM64 command passed in 7.23 s
with 70,910,726 bytes of database files, a 205,512,704-byte database memory
peak and 116,576,256 bytes summed across three API high-water marks. The
workload cgroup retired and the container and VM stopped. See [#60](https://github.com/gonz0w/codevium/issues/60)
for input digests, attempt history and outstanding gates.

These results cover the database and retrieval paths only. NW-02 and NW-05
still need the exact admitted FreeBSD/amd64 host, independent boot and
retirement evidence for sequential build and test guests, the real external
HTTP oracle, supervisor journal reconciliation across interruption and measured
resource bounds. The fixture has no issuer, signing or activation authority.

## B02 comparison · historical service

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
and budget drift. The historical measurement predates Go 1.27.5.

## First-service capacity · December 13, 2026

For [N02](https://github.com/gonz0w/codevium/issues/60), the authorized project
agent adopts the [first-service profile](../milestones/N01-go-worker/first-service-capacity.json)
for **offline planning only** under the [N01 bounds](../milestones/N01-go-worker/EDD.md#bounds-recovery-and-capacity)
and [ADR 0016](../adr/0016-production-server-priority.md). It inherits the exact
B02 workload above except for artifact size, transfer and project allocation.
Use it for a fresh, fixed project set. The original B02/CV-T17 comparison,
the [source admission](../milestones/N01-go-worker/admission.json), installed
quotas, protocol ceilings and execution authority stay unchanged.

### Evidence and reproduction

Two clean builds of [the complete example](../../examples/first-go-service)
at [909f45f](https://github.com/gonz0w/codevium/commit/909f45f35e6a2fa012617109053bd50e4c2d7a7d)
produced identical **5,800,106-byte** ELF files. Both SHA-256 digests were
`4ed94a9abe4a435b149beb4147b3b80188b788f699713918dc8526f2225e63d5`.
The [build record](first-go-service-go1275.json) binds all six files, the
worker build plan, compiler, environment, arguments and module metadata.
The example's minimum Go version stays at 1.27.2.

To reproduce the two compile-only trials, verify the Darwin/arm64 Go 1.27.5
archive against [the pin](../../tools/go-artifacts.json). For each trial export
only the recorded example tree from Git to a fresh source directory, with
empty sibling home, temporary, module and build cache directories. Use an
empty environment plus the recorded variables, PATH pointing to the compiler
bin directory, and HOME, TMPDIR, GOMODCACHE and GOCACHE pointing to those
four directories respectively. From the source directory allow 120 seconds
for `go build -trimpath -buildvcs=false -ldflags="-s -w" -o ../artifact .`.
Inspect with `go version -m artifact` in the parent, then compare lengths,
SHA-256 and bytes across both outputs. Neither artifact was executed.
The 4.218 s and 3.992 s cross-build times cannot establish guest performance.

Run the offline checks from the repository root. Expected exits are 1, 0, 0
and 1 in order. The default retains the three B02 failures for this service.

```sh
python3 tools/worker-capacity.py --artifact-bytes 5800106
python3 tools/worker-capacity.py --profile n02 --recorded
python3 tools/worker-capacity.py --profile n02 --artifact-bytes 6291456
python3 tools/worker-capacity.py --profile n02 --artifact-bytes 6291457
```

### Admission criteria and cost

Choose **6 MiB**, the smallest whole MiB that fits both builds, with 491,350
bytes to spare. The measured binary exceeds B02 by 1,605,802 bytes and
requires 11,600,212 artifact bytes/s. Its 90-artifact project retains
610,696,132 bytes, exceeding 512 MiB by 73,825,220 bytes before overhead.
At 8 MiB the 90-artifact payload alone would exceed even the new hot quota.

| Limit in the 1,800-second window | Basis at 6 MiB |
| --- | --- |
| 12 MiB/s for artifacts | One upload and one download each second. Including source requires 13 MiB/s. Spare build capacity and retries require separate trials. |
| 256 MiB reserved per API | Five 48 MiB artifact reservations and one 8 MiB source reservation use 248 MiB. Competing transfers share the existing admission limit. |
| 768 MiB per hot project | 90 artifacts and 10,826 blobs use 654,917,632 bytes. After a 128 MiB reserve, 16,171,008 bytes remain. |
| 128 MiB per other project | At most nine artifacts, 326 initial blobs and 553 new writes (105,000 divided among 190, rounded up). After a 32 MiB reserve, 36,839,424 bytes remain. |
| 32 GiB content | Ten hot and 190 other quotas total 31.25 GiB including reserves. The 768 MiB remainder stays unassigned. |
| 64 GiB persistent storage | 32 GiB content, 12 GiB PostgreSQL overhead including indexes and TOAST, 8 GiB WAL and temporary files, 8 GiB worker disks, inputs, tools and spool, 4 GiB protected recovery space. |

The project reserves budget for manifests, receipts and unresolved work.
They cover at least one extra full artifact each. Disk partitions are planning
allowances. Measure actual peak use including failed attempts, retained
snapshots and cleanup before admitting a host. Count any local backup or
replica against those same bounds. Never reclaim unknown work on timeout.
Stop admission on exhaustion, a changed distribution, accumulated prior
history beyond the fixture, or insufficient standing [project authority](../../internal/server/admin_project.go).
A 512 MiB grant cannot fund a hot project. No existing project is resized.

The [capacity tests](../../tools/tests/test_worker_capacity.py) require both
recorded builds to agree, the full ceiling to fit, one extra byte to fail,
and independent checks for quota, reserve, allocation and disk overrun.
Review and remeasure on compiler, source or build-plan drift. Recalculate
on workload, retention or profile changes. A size-only file check cannot
identify a build. [NW-01 and native acceptance](../milestones/N01-go-worker/TDD.md)
still require an exact FreeBSD/amd64 guest, independent artifact readback,
HTTP observation, retirement and restart evidence. The one-allocation trial
cannot qualify the separate sustained B02 capacity target.
