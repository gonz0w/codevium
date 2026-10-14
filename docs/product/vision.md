# Autonomous software and infrastructure

Codevium owns the lifecycle of an outcome: understand the required capability,
coordinate agents, evolve code and infrastructure, validate a candidate system,
deliver it, observe its behavior, and repair it within delegated authority.
Routine progress must not depend on a person managing branches, reviewing every
change, or connecting separate provisioning and delivery pipelines.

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
| CV-009 | Deploy through available FWS service APIs with explicit operation coverage. |
| CV-010 | Provide an optional Go and HTMX console using the suite's visual conventions. |
| CV-011 | Enforce bounded resource use, identity, revocation, and isolation outside model reasoning. |
| CV-012 | Recover source and execution history from backup and document confidentiality and retention boundaries. |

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

The initial proof covers one local control authority and a synthetic provider.
Universal semantic merge, globally atomic infrastructure changes, every cloud,
and a production distributed database are outside that proof. Multi-host scale
and FWS delivery remain explicit later qualification milestones.

## Success measures

Measure objective completion, required interventions, recovery after injected
failures, leaked resources, accepted stale effects, evidence reproducibility,
time to a verified result, and resource cost. R10 establishes numerical budgets
and workload definitions before implementation performance claims.
