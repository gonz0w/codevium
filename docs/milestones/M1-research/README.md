# Research milestone

Status: Researching. Scope: R01–R13 in [the backlog](../../backlog/README.md).

The milestone selects an implementable contract for the local autonomous proof.
Research can proceed from its issue contract and proposed timebox. The milestone
does not authorize paid infrastructure or mutation of sibling systems by itself.

## Completed research in the current candidate

[The kernel contract batch](../../research/kernel-contracts/README.md) satisfies
R01, R02, R05 and R06 research criteria with executable fixtures and ADR 0003.
Their GitHub issues remain open until the bundled PR merges. Remaining work can
use these candidate contracts without treating the full M2 design as admitted.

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
