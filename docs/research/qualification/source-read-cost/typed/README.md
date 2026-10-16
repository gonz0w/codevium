# Storage-type guard follow-up

The first prototype's SQL byte limit depended on actual BLOB storage. SQLite
column affinity does not establish that type. [ADR 0014](../../../../adr/0014-bounded-batched-source-reads.md)
therefore requires `typeof(bytes)='blob'` before SQL returns any source bytes.
Non-BLOB values yield a rejected length sentinel and no byte payload. The public
API always stores raw source as BLOBs; this strengthens corrupt-storage rejection
without changing valid source identities or stored schema.

The [exact follow-up probe](probe.py.txt) prepares both private modules using
`git archive 807e6586a2890f01f2b186eb772c1a0bf16f61ab`, applies the bounded typed
prototype, and uses the same query counter/CPU/allocation method as the parent
experiment. The baseline keeps the [original contracts](baseline_read_contract_test.go.txt).
The prototype adds [text/integer/real and oversized multibyte-text regressions](read_contract_test.go.txt)
after successful source reads. No baseline pass is claimed for that added guard.
Both [contract trials](contracts.json), store mechanism lifecycle profiles and
all prototype guard cases passed. The complete fifty-file read still used
102 versus 3 database calls.

[Profile artifacts and hashes](profiles.json) and [observations](summary.json)
bind the exact executed sources, instrumentation and binaries. The probe took
25.080 seconds; both profiling stages total 51.260 seconds, within the 300-second
spike timebox. Inputs stayed unchanged during each stage and neither stage
overlapped main CI. Final typed-prototype warm read medians were 2.141 ms versus
3.770 ms at baseline, with 1,626 versus 3,243 allocations and 6,718,268 versus
6,773,091 allocated bytes. Source bytes still dominate allocation volume.
These fixed-order, three-repetition profiled microbenchmarks do not establish
end-to-end performance or a statistical SLO. Private lifecycle proofs are not
actual compiler/HTTP acceptance.

To reproduce, copy this directory's three instrumentation `.txt` files to
`.tools/spikes/K05-validation-cost-typed/`, naming the Python file `probe.py`.
Run `--prepare`, `--contracts`, then `--run` with the same Python invocation as
the parent experiment. Preparation refuses an existing experiment and uses the
signed baseline explicitly. Host checkout inputs and private module sources are
bound separately. Final signed-source qualification is recorded outside this
exploratory probe.
