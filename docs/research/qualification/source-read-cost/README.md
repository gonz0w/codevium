# K05 bounded source-read cost, October 16, 2026

Scope was declared before execution in [K05](https://github.com/gonz0w/codevium/issues/19#issuecomment-6215937453).
Starting signed source: `807e6586a2890f01f2b186eb772c1a0bf16f61ab`.
Question: can the store read the complete fifty-file tree with less redundant
database work while preserving exact integrity checks on every read?

The [executed private probe](probe.py.txt) copies the existing Go module, command
and internal packages into `.tools/spikes/K05-validation-cost/{baseline,batched}`.
Its only runtime prototype replaces fifty individual length queries and fifty
individual blob reads with one bounded parameterized query. The existing complete
`Tree.Validate` still hashes every referenced file and checks paths, modes, links
and limits. Canonical manifest identity and the independent entry-table mirror
remain checked. No cross-request cache or authentication change is involved.

The [contract results](contracts.json) bind exact source, script, executable input
and output digests. Both variants passed the independently specified
[read contracts](read_contract_test.go.txt): fifty complete 65,536-byte files;
post-read corruption of bytes, missing/oversized blobs, changed/missing/extra
entries and changed manifest; empty trees/files, duplicate references, directory,
executable mode and symlink content. Complete outputs are retained for
[baseline](baseline-contracts.txt) and [prototype](batched-contracts.txt).

The query-count wrapper delegates every call to the real SQLite driver. One
complete maximum-size read returned the same 3,276,800 bytes with **102 database
query calls at baseline and 3 in the prototype**. These are deterministic call
counts, not elapsed-time or throughput claims. Main CI 38903382224 was active
during these contract tests; their printed test durations are deliberately not
performance evidence. No executed trial failed and no provider or sibling
project was modified.

To reproduce at the starting source, copy the two `.txt` instrumentation files
to the private spike directory, naming the Python archive `probe.py`; invoke
`python3 .tools/spikes/K05-validation-cost/probe.py --prepare`, then `--contracts`.
Preparation refuses an existing experiment. The pinned environment comes from
`tools/product-check.py::environment()`. Timed CPU/allocation profiles use `--run`
only after the host's CI native run finishes; the process watchdog is 300 seconds.
They remain exploratory and cannot replace the final candidate's complete native
normal/interrupted matrices or independent CI.

[ADR 0014](../../../adr/0014-bounded-batched-source-reads.md) admits the reduced
database work on this mechanism and correctness evidence. Its acceptance still
requires source-bound regression, security and full lifecycle verification.
No evidence here qualifies ten governing promotions per second or resolves the
retained historical observer-cadence failure.

## Exploratory profiles

Main CI completed successfully at 13:01:26 UTC. The private timed probe then ran
at 13:03:27–13:03:53 UTC, under verified owned sleep assertions, finishing in
26.180 seconds of its 300-second watchdog. Both variants and their additional
contract runs passed; the working input inventory stayed unchanged during the
probe. [The profile record](profiles.json) retains binary, source, script and raw
profile/output digests. Raw binary profiles remain private; the sanitized text
profiles and complete benchmark outputs are retained alongside it.
The record's input map describes the host working checkout; the compiled private
copies derive from the signed starting source and are separately bound by their
per-trial source/binary digests and the exact instrumentation archives.

Three two-second warm-read benchmark repetitions, baseline then prototype,
returned all 3,276,800 bytes each time. [The observations](summary.json) show
baseline 3.459–3.891 ms/read, median 3.884 ms, versus prototype 2.084–2.193 ms,
median 2.142 ms. Median allocation counts were 3,243 versus 1,625 per read;
allocated bytes were 6,773,350 versus 6,717,337. Complete source bytes still
dominate allocation volume. These are exploratory per-operation observations
under profiling, with fixed ordering and warm SQLite/OS caches, not a statistical
application speedup or production SLO.

The tree CPU profiles expose cgo/database and hashing costs; the three-repeat
store-lifecycle profile also passed. That lifecycle uses private transaction
proofs to isolate source/work/promotion mechanics. It does not run the actual
compiler or independent HTTP oracle and cannot count as governing acceptance.
No optional full native lifecycle was needed inside this spike; final candidate
qualification must execute those real builds and every required failure case.

## Final storage-type refinement

[The typed follow-up](typed/README.md) repeats the comparison with SQL storage-type
guards and additional post-read corruption regressions. Its measurements, rather
than the first prototype alone, cover the final query shape. The preliminary
`ce28c37` product recording was [intentionally interrupted](interrupted-attempt.json)
during rotation after four passing interruption schedules to add that guard.
Its private progress, failed-run metadata and log remain retained; it is never
substituted for a completed final-candidate matrix. Initial foundation tests also
correctly rejected the old qualification specimen's missing new test IDs; the
sandboxed admission TLS probe could not bind a loopback socket and passed when
rerun with native loopback access. Final verification must use refreshed evidence.
