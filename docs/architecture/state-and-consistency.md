# State and consistency research contract

Status: original research requirements for R02/R03/R04/R05. The
[admitted M2 EDD](../milestones/M2-local-kernel/EDD.md) now selects the bounded
storage/algorithm contracts; these invariants remain governing inputs.

## State classes

| State | Required behavior |
|---|---|
| Source content and revisions | Immutable identity, integrity checks, materialization, reachable history. |
| Objectives and candidate views | Versioned transitions, causal dependencies, explicit accepted composition. |
| Work ownership | Leases, execution epochs, fencing, bounded orphan recovery. |
| Evidence | Exact input bindings, issuer/trust identity, policy version, expiration or invalidation rules. |
| Resource bindings | Stable logical/provider identity, operation intent and observed result, ownership. |
| Provider observations | Timestamp/freshness, uncertainty, eventual consistency and observation failures. |
| Secrets and agent context | Scoped storage, redaction, retention/deletion policy; no raw secrets in source history. |

## Invariants

1. Every accepted candidate identifies immutable inputs and a known base view.
2. Relevant changes since that view invalidate assumptions or require renewed validation.
3. Acceptance of local authoritative state is atomic at the selected storage boundary.
4. External mutations have separately recorded intents, attempts, and receipts.
5. A newer execution epoch prevents an older owner from committing new effects.
6. A timeout does not establish whether an external mutation happened.
7. Evidence reuse requires compatible source, composition, tools, environment,
   trust, and policy; missing dependency knowledge widens validation.
8. Recovery and garbage collection preserve reachable accepted state and active
   operation recovery records. Retention does not imply retaining secrets forever.

## Failure experiments

Inject process death before and after each persistence boundary; delayed receipts;
lease expiration during a provider call; duplicate and out-of-order delivery;
dependency changes during validation; and restore with incomplete content storage.
Specify the linearization point and externally observable result for each case.

Research must address the gap between checking an execution epoch locally and
an external system accepting a mutation. If a provider cannot enforce fencing,
document the narrower guarantees and the serialization/reconciliation strategy.
Do not promise universal exactly-once external effects or automatic semantic merge.
