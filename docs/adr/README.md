# Architecture decision records

| Record | State | Subject |
|---|---|---|
| [0001](0001-product-direction.md) | Accepted | Autonomous software and native infrastructure product direction. |
| [0002](0002-repository-foundation.md) | Accepted | Suite-aligned repository, stack direction, and bootstrap CI. |
| [0003](0003-local-kernel-contracts.md) | Accepted for M2 design input | Source, authority, execution and infrastructure contract boundaries. |
| [0004](0004-agent-first-software-factory.md) | Accepted product direction | Public agent-first factory, provider-neutral delivery, local/cloud agents and measured efficiency. |
| [0005](0005-state-composition-protocol-evidence.md) | Accepted for M2 design input | Transactional storage, composition, agent handoff and evidence verification. |
| [0006](0006-bounded-proof-qualification.md) | Accepted for M2 design input | Trusted fixture execution, measured editing limits, provider readiness and optional console. |
| [0007](0007-local-kernel-admission.md) | Accepted for bounded M2 implementation | Native SQLite binding, mutual TLS, restore fencing and M2 packet. |
| [0008](0008-native-sampling-and-terminal-accounting.md) | Accepted for bounded M2 qualification | Actual sampling cadence, terminal visibility, conservative CPU and unchanged numeric gates. |
| [0009](0009-interrupted-build-resource-accounting.md) | Accepted for bounded M2 qualification | Interrupted compiler CPU capacity bounds, proved retirement and native fault-schedule resources. |
| [0010](0010-governed-throughput-and-qualification-audit.md) | Accepted for bounded M2 measurement and audit | Observed governing promotions, executed failure coverage and explicit incomplete-qualification gate. |
| [0011](0011-bounded-validation-source-transfer.md) | Accepted for bounded M2 implementation | Authenticated bounded source transfer with unchanged execution allowlist and budgets. |
| [0012](0012-eight-builder-governed-fixture.md) | Accepted for bounded M2 implementation | Explicit eight-builder/fifty-file fixed profile, independent HTTP acceptance and native client accounting. |
| [0013](0013-current-verification-and-qualification-history.md) | Accepted for bounded M2 verification | Current-attempt CI outcomes and portable unresolved qualification history without numeric changes. |
| [0016](0016-production-server-priority.md) | Accepted direction and execution priority; runtime admission pending B01 | PostgreSQL server metadata and first-release capacity for thousands of active agents across hundreds of repositories; B01/B02 precede further local-proof optimization. |
| [0018](0018-bsd-lab-platform-profiles.md) | Accepted platform scope and source-only design direction | BSD services, host/guest/client profiles and explicit fixture/observer/ownership admission blockers. |
| [0019](0019-source-review-and-explicit-qualification.md) | Accepted design/local source; activation pending | Candidate data review, portable execution and explicit native qualification with unchanged merge/release gates. |
| [0020](0020-reviewed-go-tests.md) | Admitted local N03 design | Single reviewed Go proposal with independent offline regression and signed evidence. |

Research findings become decisions through an ADR with evidence, consequences,
and a revisit trigger. ADR 0005 selects bounded SQLite storage semantics with
Go binding/native admission still required. Event buses, declaration syntax,
distributed consistency and production transport details remain open. ADR 0003
selects an explicit local state machine without an external workflow platform.
