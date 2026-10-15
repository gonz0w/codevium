# Bounded validation source transfer

Status: Accepted for bounded M2 implementation, October 15, 2026.
Actor: authorized project agent under the continuing owner instruction. Issue K05.

## Evidence and alternatives

The [bounded native comparison](../research/qualification/wal-source-probe.json)
used merged candidate `f0a553c` and a private copy changing only the unconditional
post-COMMIT WAL truncate checkpoint. Both variants passed the unchanged 1,000
command/crash/replay workload, 18 proposal rounds and one actual Go/HTTP delivery
lifecycle with owned cleanup. All trials completed in 85 seconds of the declared
300-second timebox. Concurrent main-branch CI makes their timings exploratory.
Reuse reduced observed command p95 from 36.824 to 34.883 ms, increased lifecycle
peak managed bytes from 106,052,058 to 112,789,322, and did not improve governing
promotion rate (0.07503 versus 0.07347 per second). Retain the current checkpoint
policy; this single comparison does not justify a durability/storage change.

SQLite documents that FULL synchronizes WAL on each commit and passive automatic
checkpoints differ from blocking/truncating checkpoints. Those mechanism facts
do not qualify Codevium power-loss behavior or throughput. Primary references,
accessed October 15, 2026: [WAL](https://www.sqlite.org/wal.html) and
[checkpoint pragmas](https://www.sqlite.org/pragma.html#pragma_wal_checkpoint).

The confirmed source-transfer mismatch is independent of those timings. Fifty
distinct 65,536-byte blobs produce 4,369,601 bytes of JSON even with short IDs,
before validation metadata. The API response cap is 1,048,576 bytes. Raising it
would retain large repeated responses, including every freshness poll. Reusing
the existing authenticated 32,768-byte blob inspection avoids a second transfer
protocol and keeps current per-command authorization.

## Decision and admission

Validation inspection returns immutable tree/composition and governing metadata;
it omits inline source bytes. Internal storage verification continues to validate
the complete tree and bytes. The trusted verifier downloads only referenced blob
IDs through existing `inspect kind=blob`, deduplicates repeated references, and
checks response ID, offset, stable total, exact bounded chunk length, full-byte
digest, file limit and full tree validity before materialization or execution.
Reject malformed/oversize trees before allocating an unbounded download. Empty
files remain valid. Transfer errors fail before execution. Reinspect current job
after transfer and retain build-time cancellation and current proof/promotion
checks; a stale transfer grants no authority.

This is an admitted refinement to CV-002/CV-006/CV-011/CV-016 and CV-T01/CV-T08/
CV-T14/CV-T16, with PRD/EDD/TDD and coverage catalog updated together. No schema,
endpoint, response cap, dependency, source-size budget, build allowlist, oracle,
evidence binding, storage policy or numeric gate changes. Internal in-process
fixtures may still access verified bytes; the public response omits them.

## Required evidence and limits

Test fifty distinct maximum-size files plus empty and duplicate references;
reject wrong identities, changed totals, offsets, truncation, oversized chunks,
oversized files, invalid trees, cancellation and authorization errors. Exercise
actual authenticated metadata projection and independently reconstruct published
source; prove unpublished uploads remain private and revoked credentials fail.
The normal and interrupted Go/HTTP lifecycle matrices must pass using fetched
bytes. Extend the exact passed-test catalog and retain all failed attempts.

This removes a transport obstacle to a future governed workload. It does not
admit arbitrary generated code or establish eight-builder governed throughput,
10 accepted changes/second, real provider support or completed M2 qualification.
