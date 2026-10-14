# Native infrastructure lifecycle

Status: requirements and experiment scope for R06 and R11, not an implemented API.

Codevium owns desired resource state and the bindings needed to manage it.
Provisioning, validation environments, rollout, and maintenance use the same
resource lifecycle. Terraform or OpenTofu wrappers may be migration adapters,
but the core proof must exercise a native planner and provider contract.

## Resource capability contract

Investigate schema discovery; validation; observation; creation; update;
replacement; deletion; adoption/import; readiness; and error classification.
Capabilities declare operation identities, idempotency support, fencing support,
eventual consistency, credential needs, destructive effects, and recovery options.
Unsupported operations must be machine-readable.

## Plan lifecycle

A plan binds desired revisions, provider capabilities, observed-state versions or
freshness, authority, budget reservations, and dependency order. Unknown values
and secrets need explicit representation. An executor rejects materially stale
plans and re-observes before effects when the provider semantics require it.

Record operation intent before attempting a mutation. Persist provider receipts
and resource bindings. If the process loses the response, reconcile using a
provider operation identity, discoverable ownership tag, or another admitted
strategy before retrying. A provider with no safe disambiguation path can leave
the operation blocked or require a narrower automation scope.

## Required lifecycle cases

- Dependency ordering and cycle diagnostics.
- Stable naming and logical/provider identity across replacement and import.
- Drift classification: reconcile, adopt, report, or block according to policy.
- Shared-resource ownership and deletion protection.
- Partial rollout, failed compensation, and forward recovery.
- Inventory-based cleanup after interrupted runs, with retained failure evidence.
- Schema and provider-version migration, mixed-version execution, and export.
- Credential rotation, revocation, budget exhaustion, and emergency stop.

## Provider progression

M2 uses a deterministic provider simulator with controllable failures. M3 adds
real isolated runner resources where admitted. M4 targets the FWS capability map
from R11. Its current IAM/STS work does not imply that compute, network, storage,
or deployment operations are available. A tested operation matrix controls claims.

Common services should have concise declarations, while the underlying plan
remains inspectable by agents and operators. Declaration syntax is selected only
after comparing typed data, a constrained language, and SDK approaches.
