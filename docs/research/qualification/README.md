# Qualification, budgets, suite and console research

Status: Research completed in [PR 26](https://github.com/gonz0w/codevium/pull/26). Issues: R09, R10, R11, R12. Starting revision: `22f7b6e`.
One consolidated branch/PR. Product implementation still requires R13 admission.

## Plan and limits

- Compare native runner boundaries against primary OS documentation. Inventory
  this macOS host read-only; do not start a VM/container or contact lab services.
  Test placement authorization with synthetic capability offers, not escape claims.
- Measure the existing Go composition model with 1/2/8/32 simultaneous proposal
  builders, 1 KiB/64 KiB/1 MiB source files, independent/shared-file placement and
  three repetitions. All proposals read one starting view; ordered acceptance
  and explicit repair preserve every disjoint edit. Record queue-inclusive latency,
  useful throughput, repairs, allocated bytes, sampled heap and retained content.
- Set exploratory guardrails before execution: each case p95 <= 8 seconds,
  throughput >= 4 accepted edits/second, allocation <= 2 GiB and sampled heap
  <= 512 MiB; retained proposed/repair content <= 128 MiB. These are fixture
  guardrails, not admitted product SLOs. Record failures rather than hide them.
- Exercise provider-neutral dependency readiness, unsupported capabilities,
  downstream failure after upstream success, replacement/retry, current authority
  and reverse-order cleanup with two synthetic adapters. No real provider effects.
- Pin committed suite sources and relevant file digests. Locate DNS and compare
  conventions; ignore uncommitted sibling edits when establishing reference facts.
  Record actual/absent API boundaries and prerequisites for later lab delivery.
- Describe optional BSD Classic views and API facts, stable updates, focus and
  freshness without adding a product server or mandatory UI step.

Experiments extend the existing state/composition Go module to measure its actual
composition function rather than a copied model. The common pinned runner stores
input hashes and execution evidence in
[the state/composition result record](../state-composition/results.json).
Use `python3 tools/research-check.py --batch state-composition --explore` during
changes, commit tested inputs, then use `--record`. No paid models, runtime
packages, new services, provider calls or sibling mutations are authorized here.
A local run has a 120-second process watchdog and the Go suite's 60-second timeout.

## Findings and decisions

- [Runner boundaries and native qualification plan](runner-boundaries.md)
- [Recorded composition observations](measurements.md)
- [Measured workload method, proposed budgets and failure traceability](budgets-and-failures.md)
- [Pinned suite capabilities and deployment blockers](suite-capabilities.md)
- [Optional console wireframe and API facts](console.md)
- [ADR 0006](../../adr/0006-bounded-proof-qualification.md)

R09 selects the minimum trusted-fixture boundary and M3 test scope; it does not
qualify isolation. R10 records actual composition measurements, defines numerical
M2 targets and covers CV-T01–CV-T12/CV-T14–CV-T16 with explicit integration gates.
R11 identifies real versus absent suite operations and future integration budgets.
R12 maps optional API facts and accessible update behavior; real UI tests remain
the console slice. R13 subsequently admits the [M2 implementation packet](../../milestones/M2-local-kernel/README.md);
product qualification remains K01–K05.
