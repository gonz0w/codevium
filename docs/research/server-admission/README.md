# Production schema and security-recovery admission evidence

October 18, 2026, B01 #50. This targeted continuation resolves remaining admission
mechanisms under the original experiment's remaining budget. It follows the
[PostgreSQL transaction/load/failure experiment](../production-server/README.md).

- [Pre-execution scope and limits](scope.md)
- [Findings and limitations](findings.md)
- [Exact attempts, outcomes and cumulative time](results.json)
- [Adopted decision](../../adr/0017-production-server-contracts.md)
- [Implementation admission](../../milestones/B-production-server/admission.md)

All four schema variants and their exact executed Go/module/DDL/orchestration
sources are retained with `.txt` suffixes under `evidence/attempt-*`, including
stdout/stderr, backup TOC, input/probe hashes, cgroup samples and resource results.
There are no private credential/key files, dumps or live provider state. Source
hashes bind the bytes, not a claim that these disposable fixtures were product APIs.
The final amended full schema has 15 passing named mechanism assertions.

To reproduce, copy one attempt's scripts/module/DDL into ignored
`.tools/spikes/B01-server-admission/`, remove `.txt` suffixes, place the declared
scope and image pin beside `bootstrap.py`, and compile using the repository-pinned
Go environment with `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOFLAGS=-mod=readonly`.
The resulting `probe` must actually execute inside the existing Linux ARM64 VM.
`bootstrap.py up` owns a new UUID-labelled lab; `run.py` transfers only the probe,
DDL and ignored private transport file, runs the phases, and retains all outputs.
Always execute `bootstrap.py down`, even after failure, and verify only the owned
container/volume/private directory is absent. Reproduction is a new measured run
requiring its own available budget; do not reset the original cumulative counter.

The witness is a small research implementation using Ed25519, fsync, atomic rename
and a never-unlinked flock file in a private local directory. It proves local
ordering/replay/failure primitives and fresh-anchor denial. It does not implement
an HTTP security controller, complete public registry, production installer,
shared-filesystem or independently protected off-host recovery. The full typed
registry and actual API/worker qualification remain B02 work.

[The pre-execution implementation amendment](amendment-scope.md) records current
charter discovery and receipt action metadata. The fourth attempt uses initial
admission commit `c1da5d3` as its working base; earlier attempts use `e5a91f4`.
The previous signed admission and evidence remain in Git history.
