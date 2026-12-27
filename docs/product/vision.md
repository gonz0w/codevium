# Agent-first software factory

Codevium is a software factory intended for public use, with agents as its
primary clients. Local and cloud agents use the factory as their durable source
of work, state, evidence and execution authority. Codevium owns the lifecycle of
an outcome: understand the required capability, coordinate agents, evolve code
and infrastructure, validate a candidate system, deliver it, observe its behavior, and repair it within delegated authority.
Routine progress must not depend on a person managing branches, reviewing every
change, or connecting separate provisioning and delivery pipelines. The product
should provide this lifecycle without requiring users to assemble Git, Terraform,
standalone runners and Actions-style workflows. Compatibility integrations are
optional boundaries, and the inspection console is an optional client.

See [Forge and Codevium](forge-console.md) for client responsibilities,
the optional inspection console and cross-client acceptance gates.

## Product requirements

| ID | Requirement |
|---|---|
| CV-001 | Represent objectives and machine-checkable acceptance criteria independently of an agent session. |
| CV-002 | Preserve immutable source revisions, change identity, causal dependencies, and recoverable history. |
| CV-003 | Coordinate concurrent isolated work, detect stale assumptions, and validate candidate compositions. |
| CV-004 | Resume durable execution after worker replacement and reject stale worker effects. |
| CV-005 | Natively plan and reconcile infrastructure, including ownership, discovery, import, drift, replacement, and retirement. |
| CV-006 | Bind evidence to exact source, composition, tools, environment, policy, and artifacts. |
| CV-007 | Promote and repair automatically when standing authority and required evidence permit it. |
| CV-008 | Discover adapter and runner capabilities through a stable machine interface. |
| CV-009 | Deploy through qualified provider adapters with explicit operation coverage; FWS is the first intended real lab target. |
| CV-010 | Provide an optional Go and HTMX console using the suite's visual conventions. |
| CV-011 | Enforce bounded resource use, identity, revocation, and isolation outside model reasoning. |
| CV-012 | Recover source and execution history from backup and document confidentiality and retention boundaries. |
| CV-013 | Let local and cloud agents discover, checkpoint and resume work through the same authenticated machine contract, independent of model vendor and UI. |
| CV-014 | Keep core source, execution and planning independent of a named provider or lab topology; expose unsupported adapter operations explicitly. |
| CV-015 | Coordinate code, build, validation, resource dependencies, rollout and repair in one native lifecycle without mandatory external source, IaC or CI orchestration tools. |
| CV-016 | Define and meet measured latency, throughput, resource-cost, conflict/repair and recovery budgets for declared agent workloads before claiming performance or scale. |
| CV-017 | Provide project namespaces, scoped membership/work, versioned documents/decisions and authorized machine discovery/history with explicit isolation boundaries. |
| CV-018 | Own native build/action execution definitions, artifacts/provenance, releases and scoped execution secrets with qualified access, lifetime and retention boundaries. |
| CV-019 | Support adoption from existing projects and integrity-checked portable native history with explicit migration losses and no mandatory Git runtime after cutover. |
| CV-020 | Deliver the first supported service class from concise native declarations mapped to qualified typed resource plans and ongoing lifecycle operations. |
| CV-021 | Recover and maintain source, work, artifacts and resource state independently of managed deployments, including upgrades, quotas and safe retention. |
| CV-022 | Develop, validate, release and recover Codevium itself through the native lifecycle without mandatory external forge, Git, CI or IaC orchestration. |
| CV-023 | Demonstrate replacement benefits through repeated equivalent-outcome comparisons with declared thresholds, complete costs, failures and interventions. |
| CV-024 | From the first production release, support thousands of concurrently active agents across hundreds of repositories with measured workload, project isolation, bounded contention/backpressure, independently scalable API/execution capacity and qualified operational recovery. |

The [native forge replacement roadmap](forge-replacement.md) scopes the first
supported project class, requirement owners, comparative proof and bootstrap exit
gates. These additions do not expand the admitted bounded M2 runtime contract.

## The system model

Source, contracts, tests, artifacts, resources, environments, deployments, and
policies form a typed graph. An objective links its intent to candidate changes,
evidence, external operations, and observed results. Different kinds of state
have explicit authority and durability boundaries.

Agents work on consistent snapshots and publish candidates. A change keeps its
identity as immutable revisions accumulate. Acceptance evaluates the actual
composition and current authority. An accepted source revision does not imply
that a multi-provider deployment completed atomically.

## Native infrastructure

Infrastructure is part of the system being changed. Codevium owns resource
identity and lifecycle rather than requiring an agent to stitch a source system,
workflow service, infrastructure state backend, and deployment controller together.
Adapters supply typed capabilities; deterministic execution enforces accepted plans.

Service-level declarations can make common deployments concise. The syntax and
resource schema remain research questions. Go is the implementation preference,
not a decision to execute arbitrary Go programs as infrastructure declarations.

## Public product and lab integrations

The core must work independently of the owner's lab. FWS is the first intended
real delivery target; Azure, AWS and other providers are extension targets through
the same capability boundaries, with separate qualification. Lab WAF, NAS and
EdgeWall services illustrate delivery dependencies such as protection policies,
storage and firewall rules. None is a required component or an implemented
integration. Provider operations retain their own authority and recovery limits.

A delivery can depend on resources across these systems and must preserve their
ordering, ownership, partial outcomes and cleanup. A cloud deployment succeeding
while its firewall update fails is a recorded partial deployment requiring
reconciliation, not a successful release or a globally rolled-back transaction.

## Autonomy

An operating charter scopes resources, budgets, allowed effects, promotion rules,
and recovery behavior. Agents may plan, release, replace infrastructure, and
repair within that authority. The executor rechecks authority and relevant
preconditions when committing an effect. Revocation and budget exhaustion must
stop new unauthorized effects while preserving recovery information.

The system can report a blocked objective when requirements conflict or authority
is insufficient. The normal lifecycle contains no mandatory human approval stage.
Humans can set direction, inspect evidence, and intervene as an optional interface.

## Scope boundaries

[ADR 0016](../adr/0016-production-server-priority.md) makes CV-024 a first-release
gate and selects PostgreSQL server metadata. B01/B02 take execution priority over
finishing the local proof. B01 admits exact workload/SLO/resource/recovery budgets;
its initial planning dimensions are 2,000 active agents and 200 repositories.
Those dimensions are not measured support. Earlier M2 limitations below describe
historical proof scope, not an acceptable production endpoint.

The initial proof covers one local control authority and a synthetic provider.
Universal semantic merge, globally atomic infrastructure changes, every cloud,
and a production distributed database are outside that proof. Multi-host scale
and real-provider delivery remain explicit later qualification milestones, with
FWS used for the initial lab qualification.

## Success measures

Measure objective completion, required interventions, recovery after injected
failures, leaked resources, accepted stale effects, evidence reproducibility,
time to a verified result, and resource cost. Also measure coordination latency,
throughput, storage growth, contention and shared-file conflict/repair cost as
agent concurrency rises. R10 establishes numerical budgets and workload definitions
before implementation performance claims. Lean operation and a small dependency
footprint constrain design; scale must be demonstrated without weakening authority,
revision identity, evidence or recovery guarantees.
