# M2 design admission experiments

Status: R13 native criteria satisfied; M2 design admitted in the current candidate. Starting revision: `2ce0de0`. Date: October 14, 2026.
One design/admission PR; no product implementation before the complete packet is admitted.

Resolve the outstanding choices with a bounded native macOS ARM64 spike:

- Compare a cgo SQLite driver with pure-Go/service-backed alternatives. Pin the
  selected driver and transitive modules, inspect licenses and release/security
  sources, identify bundled SQLite, and scan actual Go reachability. No arbitrary
  SQL extension or provider credential is required.
- Exercise database/sql transactions, competing writers, process-loss/reopen,
  backup/restore activation and driver cancellation on the actual host/compiler.
  This admits only the declared local proof profile, not BSD or power-loss support.
- Exercise standard-library TLS 1.3 mutual certificate authentication, registry
  revocation after connection reuse, unknown identity and expiration. Use ephemeral
  loopback TLS and synthetic keys only; no external service or real certificate.
- Fix the authoritative schema, scheduler, independent oracle, wire bounds,
  restore fencing and numerical acceptance gates in a complete M2 PRD/EDD/TDD.
  Admission is by the authorized project agent from evidence, without inventing
  a routine human approval step.

Budget: local temporary databases/listeners only; watchdog <= 120 seconds per
command, fixed trusted fixtures, no paid models/provider effects/sibling changes.
Dependency downloads and advisory queries are explicit preparation; execution
uses pinned caches with the module proxy disabled. Preserve exact source/tool,
compiler/OS, module and advisory evidence before claiming admission.

## Results and implementation handoff

[Findings and dependency review](findings.md) record the selected driver, licenses,
current versions, alternatives, observed native behavior and qualification limits.
[Security review](security-review.json) binds dated source/binary Go advisory scans;
[current CI replay](results.json) binds the native tests, compiler/SDK, dependency and schema.
The [M2 packet](../../milestones/M2-local-kernel/README.md) fixes the required
PRD/EDD/TDD/schema/budget contracts. K01 is the first runtime capability after
admission. These probes are test-only code, not an integrated factory.

```sh
make research-tools
python3 tools/research-check.py --batch admission
# Explicit networked advisory refresh when reviewed inputs change:
python3 tools/scan-admission.py
```

The common `--explore`/commit-inputs/`--record` workflow applies. Ordinary execution
uses cached verified dependencies with GOPROXY/GOSUMDB off; only ephemeral loopback
TLS is used. The native lane checks the declared profile and required tests without
skips. Its security snapshot must match the current tested source/schema inputs.

The [original R13 admission result](history/results-f9327aa.json) is retained with
its original SHA-256 and `f9327aa` source identity. The October 18 replay records
`083ec83` after the shared bootstrap gained complete root-runtime cache preparation.
Only `tools/bootstrap-admission.py` differs in the fixture input map; all native
fixture code, schema, toolchain/profile and 12-test/9-subtest results are unchanged.
The initial M2 machine admission remains a historical record of its named source.
