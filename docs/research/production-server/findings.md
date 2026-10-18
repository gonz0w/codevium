# B01 findings

Date: October 16, 2026. Actor: Codevium project agent executing the owner's
continued work authorization and ADR 0016. Source base:
`895f3538698e536122f7ea3cf9aef232e0cba21c`; exact experiment source variants,
compiler/module/image inputs, outputs and failures are retained in
[results](results.json). The concurrent owner-directed production roadmap was
read before the experiment; unrelated work was preserved. Earlier K05 BLOB-reader
research remains parked privately and was not adopted into the runtime.

## Observed results

Actual PostgreSQL 18.6 ran as Linux ARM64 in the existing 9-vCPU/2-GiB VM, limited
to two CPUs, 768 MiB and 64 connections. Go 1.27.2 clients executed natively in
the VM, using pgx v5.11.0. The image digest and cgroup limits are recorded. Fsync,
full-page writes and synchronous commit were enabled. New image size was
300,910,657 bytes (117,877,840 compressed layer bytes); observed owned data peaked
at 192,394,556 bytes. Existing machine resources were shared, not a dedicated
performance host. Sampling is not an assertion that every transient peak was seen.

Two separate processes, each with a 16-connection pool, executed all 2,000 logical
scripted clients across all 200 projects. The passing 30-second workload completed
15,000 requests: 8,908 reads, 3,823 checkpoint mutations, 1,508 replay responses
and 761 source-head mutations. It retried 19 causal conflicts. Completed rate was
500.010/s, p95 3.688 ms, p99 7.249 ms, with zero errors/client overlaps. Actual
receipts and task versions were independently counted; all stored content was
freshly hashed. The 2,000 replay seed commands are setup and excluded from measured
throughput. These clients used direct SQL, small synthetic source/history and no
actual API identity, compiler, verifier or provider. Governing/delivery counts are
both zero. These numbers cannot qualify 2,000 actual coding agents.

A held task in one project did not block a different project's command (3.152 ms).
Sixteen simultaneous copies of a request produced one mutation and 15 replays;
a changed body rejected. Sixteen same-base source contenders produced one winner
and 15 stale rejections. The runtime role could not see unscoped/other-project rows,
insert into another project or edit authority columns. Transaction-local project
scope cleared on pool reuse. Shared authorization locks ordered revocation against
an already executing command and denied work after revocation.

The lab proxy consumed PostgreSQL's successful COMMIT CommandComplete before
closing the client connection. The client reported an error, then the same request
key returned the one committed result. Separate backend termination before COMMIT
and client SIGKILL rolled back mutation/receipt and allowed a replacement retry.
Injected SQL failure after content insertion rolled back content/head/receipt.
Database SIGKILL/restart and dump/restore into an empty database preserved complete
row fingerprints and fresh byte hashes. This is process and same-cluster restore
evidence; off-host security/fence-aware server recovery remains unqualified.

The bounded addendum published/read/hashed an incompressible 32-MiB object and
rejected 32-MiB+1 with no success receipt. Its client peak observed RSS was
153,993,216 bytes. Two independent claim processes uniquely claimed nine unlocked
jobs while a tenth row was held. DB-clock lease expiry denied completion, replacement
incremented epoch, and only the current replacement completed. This proves the
claim primitive, not a fair scheduler, actual worker execution or external fencing.

## Failures retained and design consequences

The first setup's selected-manifest lookup failed because the VM's Podman manifest
command expected an index. Resolving the official registry manifest by pinned digest
fixed setup; no existing service was restarted/pruned/reconfigured. The first full
trial passed its load but failed a fault-fixture assertion that incorrectly expected
an empty source history after the load. Baseline-aware assertions fixed that test;
the complete corrected trial passed. Initial Staticcheck naming and blocked/offline
dependency lookups are recorded, not represented as passed checks.

The maximum-content publication and claim tests passed, but the generic snapshot
query JSON-expanded and sorted full blobs. The backend was killed with signal 9;
the cgroup recorded one OOM kill and PostgreSQL recovered. We did not raise the
memory limit or discard the failure. Ordered binary content reads with fresh Go
hashing replaced that export query. The resumed maximum-content/claim dump/restore
then passed with identical snapshots and fresh hashes. This establishes a concrete
memory hazard; it does not prove which broader VM contention contributed to the kill.

All 6 measured attempts, including failures and patched-dependency reruns,
totaled about 125.73 seconds of the
300-second budget. All three owned container/volume/directory sets were removed; the
pinned image cache remains and its footprint is included above. Cleanup preserves
all unrelated VM resources.

The final graph explicitly pins x/text v0.41.0 (with x/sync v0.22.0), correcting
the reachable advisories in the initial default graph. Structured source/binary
reports both have zero findings; the complete affected runtime matrix was repeated.
JSON-mode exit zero alone is explicitly rejected by the new regression guard.

## Decision input and limits

Use short project-scoped PostgreSQL transactions and unique durable receipts. A
connection failure at COMMIT is ambiguous until replay resolves it. Use shared
security locks, conditional causal updates, project-local keys/FKs and a non-owner
runtime role with forced RLS. Application credentials remain trusted; an agent
must never receive them. PostgreSQL documents READ COMMITTED snapshots and
conditional-update rechecks in [transaction isolation](https://www.postgresql.org/docs/18/transaction-iso.html).
Its [row locks](https://www.postgresql.org/docs/18/explicit-locking.html) explain
why KEY SHARE is insufficient for non-key revocation updates. Actual fixture
execution tests this distinction, rather than assuming isolation removes races.

Colocated bounded binary content avoids another service and the non-atomic
metadata/blob publication problem. Keep it initially, enforce aggregate transfer
byte budgets and quotas, avoid full binary JSON expansion/sorting, and introduce
an external content service only against measured operating cost or capacity need.
Keep actual content hashes and atomic reference/receipt tests. No reachability
collector is admitted by the experiment; initial retention keeps referenced history.

Use durable owner/epoch/database-time leases and SKIP LOCKED for claim selection.
PostgreSQL explicitly limits [SKIP LOCKED](https://www.postgresql.org/docs/18/sql-select.html)
to uses such as queue contention, not a generally consistent read view. Fairness,
backpressure, provider fencing and full runtime security are additional application
contracts, specified in the production packet and still requiring actual tests.
Do not infer HA, TLS, BSD/provider support, off-host disaster recovery or production
SLOs from this lab. Stop database comparison research; continue the admitted server
work in the same integration outcome as the design decisions become complete.
