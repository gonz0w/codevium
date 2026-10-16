# Eight-builder executable shape, October 15, 2026

The [predeclared K05 scope](https://github.com/gonz0w/codevium/issues/19#issuecomment-6204849484)
asked whether fifty 64-KiB files and eight meaningful independent edits could
retain the existing cache-fault/repair behavior under actual Go execution.
The [complete sanitized result](wide-fixture-probe.json) records source/member/
composition IDs, dimensions, source bytes, binary digests, wait receipts, failures,
private executable input hashes and timebox result. There was one successful
execution, no governing acceptance and no performance qualification. Concurrent
main CI 38826878781 is an explicit timing confounder.

Reproduce using a disposable copy of merged `f549114`, its pinned tool environment
from `tools/product-check.py:environment`, and the exact
[prototype patch](wide-fixture-probe.patch.txt), whose SHA-256 is in the result.
Apply with `patch -p1 -i /absolute/path/to/wide-fixture-probe.patch.txt`
inside the copy. The archive uses zero context to preserve exact Go tabs while
passing repository whitespace checks. Create `.tools/go` there as a symlink to
the original checkout's pinned `.tools/go`, and set `CODEVIUM_WIDE_RESULT` to a
private output path outside the source copy. With the pinned environment, run:

```sh
go test -count=1 -timeout=240s -run '^TestWorkloadShapeSpike$' -v ./internal/store
```

The outer execution used `caffeinate -is`, a 280-second subprocess watchdog and
the declared 300-second overall budget. Compilation plus the test took 14.111
seconds; the measured source/build/oracle body took 10.695 seconds. The first
actual build waited 8.823 seconds and the repaired build 0.444 seconds, rounded
upward. These are exploratory measurements on this host, not a workload SLO.

The private store fixture used native initialization, immutable publication,
concurrent builders, composition and complete tree/blob validation. Its component
runner required fixed manifest/tool/allowlist identity before actual Go execution,
checked HTTP independently, and killed/waited/checked owned groups. Go test cleanup
removed its private authority, build roots and cache. This did not exercise the
public authenticated job/receipt/promotion boundary; that is required by the
[adopted profile decision](../../adr/0012-eight-builder-governed-fixture.md).

The [integration specimens](wide-integration-probe.json) retain both exploratory
attempts after admission. Attempt 1 failed the final controller-wait accounting
check when proposal clients were newly registered as control roots. The corrected
harness waits those exact clients and verifies registered/waited PID multisets;
attempt 2 passed the complete public Go/HTTP/delivery lifecycle and unchanged
resource gates. Its source transfer contained fifty distinct blobs, 100 chunks
and 3,276,800 independently hashed bytes. These are sanitized audit-regression
specimens, explicitly unqualified, not substitutes for the signed candidate's
complete thirty/six-schedule matrices. Raw reports, failed private root and native
samples remain ignored and private in `.tools/`.

The same record also retains a focused four-session exhaustion run of the larger
profile. It passed in 6.707 seconds with a conservative interrupted compiler CPU
bound of 106.669 seconds against the unchanged 180-second gate. This is a focused
exploratory guard, not the full candidate-bound six-schedule qualification.
