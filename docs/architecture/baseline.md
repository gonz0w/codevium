# Architecture baseline

Status: research hypotheses except the product and stack direction adopted in
[ADR 0001](../adr/0001-product-direction.md) and
[ADR 0002](../adr/0002-repository-foundation.md), and the bounded kernel design
inputs adopted in [ADR 0003](../adr/0003-local-kernel-contracts.md).

## Logical components

```mermaid
flowchart TD
    A[Agent clients and optional HTMX console] --> B[Control API]
    B --> C[Objectives and authority]
    B --> D[Native source and change store]
    C --> E[Composition and evidence engine]
    D --> E
    E --> F[Durable execution scheduler]
    F --> G[Isolated runners]
    F --> H[Infrastructure planner and reconcilers]
    H --> I[Typed provider adapters]
    I --> J[FWS and other available targets]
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
- FWS delivery uses available public APIs; administrative integration is separately
  scoped and cannot bypass FWS state ownership.

## Decisions to research

The [first research batch](../research/kernel-contracts/README.md) selects blob
manifests with explicit change revisions, an explicit persisted operation state
machine, scoped effect-time authority, and typed native infrastructure plans as
M2 design inputs. It does not admit M2 implementation.

R03 compares embedded and service-backed metadata plus content storage, backup,
garbage collection, and synchronization. R04/R08 define composition, independent
acceptance and evidence validity. R07 establishes a transport-neutral agent
protocol, with HTTP/CLI and optional MCP integration evaluated as clients.

No graph database, message broker, external workflow platform, DSL, or distributed
consensus implementation has been selected. Elixir is an option if an experiment demonstrates
a material supervision or concurrency benefit against the Go baseline.

## Deployment progression

1. Local reproducible kernel proof with synthetic external effects.
2. Isolated BSD runner execution and recovery.
3. FWS delivery against explicitly available operation coverage.
4. Multiple execution hosts and qualified autonomous maintenance.

The control authority must be recoverable independently of resources it manages.
Bootstrap, credentials, backup, and disaster recovery cannot depend exclusively on
the healthy operation of the same deployment being repaired.
