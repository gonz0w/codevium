# Agent-first, provider-neutral software factory

Status: Accepted product direction. Date: October 14, 2026.
Authority: project owner's explicit clarification in the project conversation.
Scope: product requirements, architecture constraints and research contracts;
this decision does not admit runtime implementation or qualify integrations.
Clarifies [ADR 0001](0001-product-direction.md) and the public product audience
alongside the private bootstrap repository in [ADR 0002](0002-repository-foundation.md).

## Context

Codevium is intended as a public software factory for people who want agents to
own software outcomes across source, validation, infrastructure, delivery and
operation. The owner's lab will use FWS and may require WAF configuration, NAS
storage and EdgeWall firewall changes in the same delivery. These are examples
of dependent resources across systems, not a fixed product topology or required
services. Azure, AWS and other targets must fit through capability boundaries.

## Decision

Agents are the primary clients. Local and cloud agents depend on the factory for
authoritative work, source, context, evidence and effect execution. Agent sessions
and model vendors do not own that state. The same machine contract must allow
capability-qualified participation from either location; compute placement does
not grant additional authority. The optional console supports inspection and
intervention without becoming a required execution path.

Provide one native lifecycle rather than requiring users to assemble Git,
Terraform, standalone runners and Actions-style pipelines. Existing tools may
be compatibility adapters where justified; they are not mandatory runtime
prerequisites. Execution facilities remain necessary and explicitly isolated.
GitHub and its private local runner remain bootstrap development infrastructure.

Keep the core independent of provider, agent vendor, lab paths and named service
topologies. Delivery may coordinate cloud resources, storage, firewall and WAF
policies through typed adapters in one dependency-aware plan. Each adapter
declares actual operations, trust, ownership and recovery limits. Cross-provider
effects can partially succeed; record outcomes and reconcile within authority
rather than claim a globally atomic deployment.

FWS is the first intended real lab target. WAF, NAS and EdgeWall are optional lab
integration examples. Azure, AWS and other providers are valid extension targets,
with support claimed only after operation-specific qualification. No particular
provider or local checkout is required to use the core factory. This instruction
authorizes documentation alignment, not changes to sibling systems, live
infrastructure, repository visibility or unqualified provider implementations.

Lean, elegant, fast and scalable are engineering requirements. Prefer the
smallest coherent Go implementation and standard-library facilities; make added
services and dependencies justify their operating cost. Define and measure
agent coordination latency, throughput, storage growth, resource cost, recovery
and contention against declared workloads. Start with one control authority;
scale follows measured bottlenecks and qualified evidence, not speculative
distributed components or weakened correctness.

## Consequences

CV-009 covers qualified provider delivery; CV-013 through CV-016 make agent
placement, provider independence, integrated delivery and efficiency explicit.
R07/R09 qualify participation and execution boundaries; R10 defines numerical
budgets; R11 inventories lab capabilities and provider-specific assumptions.
R13 must trace the updated direction into M2 requirements, design and tests,
with later real-provider and multi-host qualification kept explicit.

The source and whole-path edit choices in ADR 0003 remain bounded design inputs.
R04/R10 must expose shared-file conflict and repair costs under concurrent agent
workloads; a conservative first proof must not silently become the final source
experience. This decision selects no new patch algebra, wire API or dependency.

## Revisit triggers

Measured agent workloads reveal excessive conflicts, latency or operating cost;
a core assumption prevents an independently implemented provider or agent client;
or qualified recovery requirements need a different deployment boundary.
