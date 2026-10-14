# Research milestone

Status: Research complete and M2 admitted in the current candidate. Scope: R01–R13 in [the backlog](../../backlog/README.md).

The milestone selects an implementable contract for the local autonomous proof.
Research can proceed from its issue contract and proposed timebox. The milestone
does not authorize paid infrastructure or mutation of sibling systems by itself.

## Completed research in the current candidate

[The kernel contract batch](../../research/kernel-contracts/README.md) satisfies
R01, R02, R05 and R06 research criteria with executable fixtures and ADR 0003,
merged in PR 23. The [state/composition batch](../../research/state-composition/README.md)
satisfies R03, R04, R07 and R08 in merged PR 25 through real embedded
transactions, composition/agent/evidence fixtures and ADR 0005.
The [qualification batch](../../research/qualification/README.md) satisfies
R09–R12 in merged PR 26 with placement/dependency fixtures, measured
composition workloads, suite capability inventory and optional console mapping
under ADR 0006. R13's [native admission](../../research/admission/README.md)
adds driver/TLS/security evidence and the [admitted M2 packet](../M2-local-kernel/README.md)
under ADR 0007. R13 closes when this admission PR merges; implementation gates
K01–K05 remain open and unpassed.

## Outputs

- Source representation and immutable revision identity.
- Storage authority, recovery, garbage collection, and synchronization boundaries.
- Candidate composition, contract ownership, and evidence validity rules.
- Durable execution, leases/epochs, external operation semantics, and cancellation.
- Native infrastructure lifecycle and typed adapter capability contract.
- Agent interface for local/cloud clients, delegation/identity rules, and independent acceptance oracle.
- Runner isolation and placement boundaries; actual FWS and optional lab capability inventory.
- Provider-neutral delivery dependencies and partial-failure qualification scope.
- Reproducible agent workloads, latency/throughput/resource/conflict/recovery budgets, and optional console map.
- CV-013–CV-016 and CV-T14–CV-T16 traceability under ADR 0004.

## Exit

R13 synthesizes findings into M2 PRD/EDD/TDD documents and accepted ADRs. Every
required unresolved decision must be resolved or removed from M2 scope with an
explicit reason. Record the admitting actor, evidence revision, test traceability,
and remaining limitations. No human review step is required by this milestone.
