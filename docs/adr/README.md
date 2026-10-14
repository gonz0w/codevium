# Architecture decision records

| Record | State | Subject |
|---|---|---|
| [0001](0001-product-direction.md) | Accepted | Autonomous software and native infrastructure product direction. |
| [0002](0002-repository-foundation.md) | Accepted | Suite-aligned repository, stack direction, and bootstrap CI. |
| [0003](0003-local-kernel-contracts.md) | Accepted for M2 design input | Source, authority, execution and infrastructure contract boundaries. |

Research findings become decisions through an ADR with evidence, consequences,
and a revisit trigger. Storage engines, event buses, declaration syntax, and
distributed consistency remain open. ADR 0003 selects an explicit state-machine
approach for the bounded local proof without adopting an external workflow platform.
