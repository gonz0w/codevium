# Engineering standards

Codevium follows the FWS foundation: explicit boundaries, small dependencies,
reproducible tools, behavior-focused tests, and evidence for the actual revision.

## Go and runtime code

Pin one supported Go version per admitted implementation slice. The inherited
starting pin is `.go-version`; K01 uses Go 1.27.2 in the root product module.
The isolated research modules contain test-only fixtures; earlier embedded database
experiments use Python's standard-library binding with an explicit SQLite runtime
identity. The R13 [native admission](../research/admission/README.md) separately
selects a checksum-pinned Go SQLite binding for the local proof, with actual
Clang/SDK/driver/TLS evidence. The [product lane](../implementation/source-store.md)
uses that driver and independently records actual runtime checks. Require
gofmt, vet, ordinary tests, focused staticcheck, govulncheck, and reviewed security
analysis. Use race tests where supported and meaningful, and fuzz parsers and
security boundaries. Pin analysis tools before enabling the first Go lane.

Prefer the standard library and BSD base facilities. Avoid speculative packages,
large frameworks, Kubernetes, or Linux compatibility dependencies without an ADR.
An Elixir component requires a measured problem, operational model, interoperability
contract, and qualified platform support.

## Efficiency and growth

Keep the implementation lean and coherent: one control authority and the smallest
runnable deployment until measured constraints justify more services. Evaluate
new dependencies by the requirement they satisfy and their operating cost.
R10 defines numerical budgets for coordination latency, throughput, memory,
storage growth, contention, recovery and shared-file conflict/repair workloads.
Record actual platform, concurrency and input sizes with results; preserve
correctness as workloads grow. A distributed design alone is not scale evidence.

## Interfaces and failure handling

Use typed, versioned configuration and stable machine-readable error categories.
Preserve causal errors internally without leaking secrets. Correlate objective,
change, revision, execution, operation, and resource identifiers across audit and
logs. Long-running processes define readiness, health, shutdown, and metrics.

Document state ownership, concurrency, idempotency, unknown outcomes, and recovery
at every side-effecting boundary. Do not describe a retry as safe without a
provider-specific reason. Migrations need mixed-version and recovery plans.

## Repository conventions

Use UTF-8, LF, final newlines, SPDX source headers, Conventional Commit titles,
DCO trailers, and signed canonical history. Generated artifacts record pinned
inputs and reproducible generation commands. Secrets and local tools stay out
of tracked files. Keep each change focused and update its governing docs.
