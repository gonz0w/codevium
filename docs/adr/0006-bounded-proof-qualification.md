# Bounded proof qualification and measured editing scope

Status: Accepted as M2 design input, October 14, 2026.
Actor: Codevium research agent under the owner's instruction to continue.
Issues: R09, R10, R11, R12. M2 runtime admission remains R13.
Evidence: [qualification research](../research/qualification/README.md),
[pinned suite inputs](../research/qualification/suite-sources.json), and
[input-bound experiment results](../research/state-composition/results.json).

## Decision

Keep the first proof provider-neutral and restricted to deterministic agents,
fixed trusted fixture executables and synthetic effects. A working directory,
ordinary subprocess or maintainer runner is not arbitrary-code containment.
Require a separately qualified facility before arbitrary candidate execution.
Local/cloud agent placement never supplies facility or provider authority.

Retain ADR 0003's immutable snapshot/change design for the bounded three-agent
proof. Measurement of 32 disjoint shared-file proposals produces 31 explicit
repairs, versus zero for independent files. Safe repair is necessary but incurs
serial work. Do not promote whole-file editing to a general scale claim. Compare
finer-grained changes/patch dependencies against the same independent oracle
when measured workloads justify revisiting the representation.

Use [the failure matrix and numerical targets](../research/qualification/budgets-and-failures.md)
as explicit R13 inputs. Those targets are not admitted or measured integrated
product SLOs. Research CI retains the complete measured composition matrix even
when exploratory timing guardrails fail; product gates must enforce separately
admitted latency, RSS/storage, recovery and correctness budgets.

Require capability/authority preflight across adapter dependencies, reobserve
readiness, preserve upstream success and downstream failure, and reconcile stable
owned request identities before retry. Cleanup failures retain dependencies and
named debt rather than pretend a distributed rollback occurred. Synthetic
adapter substitution establishes a core contract, not provider support.

FWS is the first intended real lab target, but the inspected implemented APIs
are IAM/STS. Service provisioning waits for admitted real lifecycle operations;
NAS/WAF/DNS/EdgeWall are optional, not core dependencies. Keep the console optional,
API-only and aligned with FWS/DNS Go/HTML/HTMX/CSS BSD Classic conventions.

## Consequences and remaining admission

This narrows execution privilege while preserving an autonomous source/infra/CI
lifecycle. It postpones arbitrary code execution and real service delivery rather
than borrowing unqualified host or provider guarantees. M3 qualifies native
isolation; M4 qualifies actual provider operations and cross-adapter failure.

R13 must select/review the Go SQLite binding, commit/restore integration, actual
transport/credential lifecycle, independent oracle artifacts, scheduler and data
schemas, declared platform scope, enforceable budget measurements and complete
PRD/EDD/TDD. No production dependency, schema or endpoint is introduced here.

Revisit when workload/repair cost exceeds admitted limits, native facility
qualification changes the supported execution scope, or actual provider APIs
satisfy an admitted service lifecycle. Do not relax fencing or independent
acceptance to make a benchmark or demonstration pass.

## Follow-up

[ADR 0007](0007-local-kernel-admission.md) resolves the remaining local admission
items in a complete M2 packet. Native mechanism tests do not qualify broader
execution, providers, platforms or an implemented factory.
