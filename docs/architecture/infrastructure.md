# Native infrastructure lifecycle

Status: requirements and experiment scope for R06 and R11, not an implemented API.

[K03 implementation evidence](../implementation/infrastructure.md) now covers the
admitted bounded planner and two persistent synthetic adapters. The general
real-provider lifecycle remains a requirement, with no real adapter support yet.

Codevium owns desired resource state and the bindings needed to manage it.
Provisioning, validation environments, rollout, and maintenance use the same
resource lifecycle. Terraform or OpenTofu wrappers may be migration adapters,
but the core proof must exercise a native planner and provider contract.

## Provider independence and delivery dependencies

The native planner is shared across providers. FWS is the initial real lab target;
Azure, AWS and other targets may supply qualified adapters without changing the
core lifecycle or making the lab a prerequisite. No such support is implemented.
Adapters expose provider-specific capabilities rather than promise every backend
can provide the same operations or recovery guarantees.

For example, a service delivery might need cloud compute in FWS, storage from a
NAS, an EdgeWall firewall rule and a WAF policy. These are optional examples of
resources in a dependency-aware plan, not fixed resource kinds or required
integrations. Dependency order, readiness, ownership, update/replacement, teardown
and partial failures must remain visible across adapter boundaries. A failed
firewall or WAF step after a successful cloud mutation requires explicit forward
recovery or authorized compensation; it does not imply atomic rollback.

Sibling repositories and local paths are discovery inputs only. Inventory their
actual APIs before admitting adapters; never infer capabilities or mutate lab
systems merely from their names or the intended deployment diagram.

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
real isolated runner resources where admitted. M4 begins with the FWS lab
capability map from R11 within a provider-neutral delivery design. FWS's current
IAM/STS work does not imply that compute, network, storage or deployment
operations are available. A tested operation matrix controls claims.

Common services should have concise declarations, while the underlying plan
remains inspectable by agents and operators. Declaration syntax is selected only
after comparing typed data, a constrained language, and SDK approaches.

## Operating a delivered application

[Design scope #173](https://github.com/gonz0w/codevium/issues/173) extends
the service graph for future delivery and maintenance. It introduces no
required monitoring product or live provider capability.

Bind stable application, environment and component identities to the
authenticated tenant and project. Keep immutable revision, artifact digest,
deployment, attempt and time-bounded resource bindings distinct. A retry
reconciles its original operation. A rollback is a new deployment. Preserve
an uncertain result until the provider confirms it.

Publish a scoped deployment reference from durable delivery history. Include
the phase, occurrence time and receipt reference when available. Keep the
observed outcome separate from intended state. If delivery of a marker fails,
allow authorized readers to catch up from retained history.

Treat incident notifications as hints. On reconnect and at bounded intervals
even when idle, compare the authorized cursor with the owner's watermark.
Fetch missing revisions by issuer, tenant, incident ID and revision. Link
the affected deployment candidates without assuming causality. For each
eligible transition persist a unique scoped investigation key together with
recoverable pending work or its completed result before or atomically with
advancing the cursor. On restart reconcile that work before dispatch. Recover
an expired cursor with a scoped snapshot and subsequent changes, preserving
any missing interval.

An agent can investigate within its read grant. Before applying a proposal,
check the current policy generation, environment, allowed operation, target
revision, lease, concurrency, spend and rollback limits. Routine changes may
proceed under standing authority. Escalate uncovered actions and refuse
revoked grants. Keep resource controllers responsible for runtime scaling.
Use provider APIs to change authorized limits without taking over delegated
resources. Reconcile unknown effects before retry or compensation.

Periodically compare a bounded candidate against the unchanged application
at comparable traffic. Track cost per successful request, latency, errors
and availability over a declared window. Skip unstable windows and incomplete
samples. Require a minimum gain, a cooldown and an independent behavior
check. Record the rejected alternative or a versioned proposal. Apply the
same delivery controls and verify recovery independently of alert closure.
