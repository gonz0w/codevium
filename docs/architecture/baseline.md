# Architecture baseline

Current server direction and execution priority:
[ADR 0016](../adr/0016-production-server-priority.md). PostgreSQL metadata,
durable content storage, concurrent project-scoped transactions and scalable
API/execution capacity must satisfy the first production release workload.
The single-authority SQLite descriptions below retain the earlier bounded M2
scope; they do not define the production server. B01 admits its replacement design.

Status: research hypotheses except the product and stack direction adopted in
[ADR 0001](../adr/0001-product-direction.md) and
[ADR 0002](../adr/0002-repository-foundation.md), clarified by
[ADR 0004](../adr/0004-agent-first-software-factory.md), and the bounded kernel design
inputs adopted in [ADR 0003](../adr/0003-local-kernel-contracts.md) and
[ADR 0005](../adr/0005-state-composition-protocol-evidence.md).

## Logical components

```mermaid
flowchart TD
    A[Local/cloud agent clients and optional HTMX console] --> B[Control API]
    B --> C[Objectives and authority]
    B --> D[Native source and change store]
    C --> E[Composition and evidence engine]
    D --> E
    E --> F[Durable execution scheduler]
    F --> G[Isolated runners]
    F --> H[Infrastructure planner and reconcilers]
    H --> I[Typed provider adapters]
    I --> J[Qualified cloud, storage, firewall and WAF targets]
    G --> K[Artifacts and observations]
    J --> K
    K --> E
```

These are ownership boundaries, not a commitment to separate microservices.
Research starts with one control authority and the smallest runnable deployment.

## Required boundaries

- Agents propose work through a machine interface. Agent sessions do not own
  authoritative source, execution, or infrastructure state.
- The control boundary enforces identity, authorization, revision preconditions,
  and budget reservations. Credentials are scoped to execution needs.
- Source content and evidence inputs are immutable and addressable. Mutable
  indexes, accepted views, work ownership, and resource bindings have a documented
  concurrency model.
- The planner resolves typed desired state into explicit effects. Execution
  validates the plan's current authority and preconditions.
- The console uses the same API boundary as agents, with server-side authorization.
- Provider delivery uses documented APIs; administrative integration is separately
  scoped and cannot bypass the target system's state ownership.
- Local and cloud agents use the same authenticated protocol. Agent hosting and
  execution placement are separate capability and trust decisions; neither makes
  an agent session authoritative or grants effects outside its charter.
- The core has no required FWS, WAF, NAS, EdgeWall, Azure or AWS topology. Adapters
  expose their actual operations and recovery limits; no provider is qualified yet.
- Source, native execution and delivery form one lifecycle. Git, external IaC and
  hosted CI orchestration may interoperate without becoming core prerequisites.

## Decisions to research

The [first research batch](../research/kernel-contracts/README.md) selects blob
manifests with explicit change revisions, an explicit persisted operation state
machine, scoped effect-time authority, and typed native infrastructure plans as
M2 design inputs. It does not admit M2 implementation.

The [state/composition batch](../research/state-composition/README.md) selects
SQLite with colocated content for the bounded proof, conservative independent
composition validation, command/checkpoint semantics mapped to HTTP/CLI, and
input-bound validation attestations. SQLite's Go binding/native support and
production transport identity remain explicit M2 admission items. The fixtures
are separate experiments; their integration is not a product runtime.

The [qualification batch](../research/qualification/README.md) provides the
R09–R12 isolation, measured workload/budget, actual suite capability and optional
console inputs. [ADR 0006](../adr/0006-bounded-proof-qualification.md) limits M2
to trusted fixed fixtures and synthetic adapters; shared-file repair costs are
measured rather than treated as a final scalable editing representation.
R13 now admits the [integrated M2 packet](../milestones/M2-local-kernel/README.md)
under [ADR 0007](../adr/0007-local-kernel-admission.md), with native Go driver and
mutual-TLS probes. K01–K05 implement and qualify that bounded design; the native
mechanism evidence is not an integrated product result.
[K01](../implementation/source-store.md) now implements the native source/store
component and local CLI; shared authority, evidence, effects and qualification
remain the later capability gates.

No graph database, message broker, external workflow platform, DSL, or distributed
consensus implementation has been selected. Elixir is an option if an experiment demonstrates
a material supervision or concurrency benefit against the Go baseline.

## Deployment progression

1. Local reproducible kernel proof with synthetic external effects.
2. Isolated BSD runner execution and recovery.
3. Real-provider delivery against explicit operation coverage, beginning with FWS
   in the lab and any independently admitted optional service dependencies.
4. Multiple execution hosts and qualified autonomous maintenance.

The control authority must be recoverable independently of resources it manages.
Bootstrap, credentials, backup, and disaster recovery cannot depend exclusively on
the healthy operation of the same deployment being repaired.

Keep one small control authority until measured coordination, contention or
recovery requirements justify separation. R10 measures agent workload costs;
additional services and distributed mechanisms need evidence and an ADR.

[K02](../implementation/agent-work.md) implements the current local machine
contract, durable ownership/context and security activation. Provider recovery
is implemented for configured synthetic adapters by
[K03](../implementation/infrastructure.md), including independent state,
incarnation/worker fences and orphan blocking. Unconfigured/unreconciled provider
state remains fail-closed; source proposals cannot self-accept or execute. K04
must govern accepted artifacts before normal delivery can start.

## Optional MCP adapter

The [agent work design](https://github.com/gonz0w/codevium/issues/8) keeps
Codevium authoritative across client replacement. A future Model Context
Protocol (MCP) adapter may expose a reviewed subset of authenticated public
operations. Start with reading an assigned revision and looking up a receipt.
A new session must recover the same authorized state without a chat transcript.

Map each tool to a versioned input and output schema and a specific permission.
Recheck project membership, assignment and current authority on each call.
Do not forward client tokens to workers or expose an Admin API through discovery.
Treat previews as proposals. Any later publication requires the same lease,
revision, idempotency and independent acceptance checks as a direct client.
Reconcile an interrupted submission by receipt before any retry. Keep the
direct client usable with MCP disabled. Agent2Agent (A2A) is deferred.
