# K05 WAL/source-transfer comparison, October 15, 2026

Question: does removing per-command WAL truncation materially improve the fixed
native workload, and can the validation response carry the admitted source bound?
Scope posted before execution in [K05](https://github.com/gonz0w/codevium/issues/19#issuecomment-6203895984).
The [sanitized results](wal-source-probe.json) retain both trials and the exact
binary, private-script and raw-report digests. The exact executed
[instrumentation archive](wal-source-probe.py.txt) matches the script digest;
its checkout path is specific to this native experiment. Raw synthetic outputs and source
copy remain ignored in `.tools/spikes/K05-wal-source/`; no credentials are tracked.

Method: at merged candidate `f0a553c`, load `tools/product-check.py` using Python
`runpy.run_path` and obtain its pinned `environment()`. Copy `go.mod`, `go.sum`,
`cmd/` and `internal/` to a disposable directory within this checkout. In that
copy only, replace the single `_, _ = s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")`
with a comment. Build its `./cmd/codevium` using pinned Go, `-trimpath` and
`-buildvcs=false`. Keep the unchanged current `.tools/codevium` as baseline.
Inside `qualification_power()`, call `prepare_native_observer(env)`, then
`exercise_workload(binary, env)` and `exercise_validation(binary, env,
delivery=True, qualification=qualification_schedule(17, 0))` for baseline followed
by prototype. Save complete return values, errors and elapsed monotonic time
after each trial, including unsuccessful attempts. This run had no failed trial,
completed in 85 seconds, and removed all owned fixture processes/resources/cache.
Concurrent main CI run 38819263014 means these timings cannot establish an
isolated performance effect. No product changes were made during the experiment.

For the envelope counterfactual, create fifty distinct byte strings of 65,536
bytes each, base64 encode them, and serialize `{'blobs': mapping}` as compact JSON
with keys `str(0)` through `str(49)`. Its 4,369,601 bytes exceed the 1,048,576-byte
wire cap before metadata or full digest keys. This is arithmetic/serialization
evidence, not execution of a fifty-file governed tree. Follow-up Go regressions
use actual canonical metadata serialization and full digest keys, plus bounded
transfer of all fifty files, while actual execution stays allowlisted.

[ADR 0011](../../adr/0011-bounded-validation-source-transfer.md) rejects a WAL
policy change on this evidence and adopts authenticated bounded source fetch.
One native lifecycle per variant is exploratory only; exact candidate qualification
must execute the complete required normal and interruption schedules separately.
