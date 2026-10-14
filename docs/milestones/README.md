# Milestones

Milestones are evidence gates rather than calendar promises. GitHub issues track
work; the repository documents govern acceptance. Later designs are written when
their prerequisites have produced evidence.

| Milestone | Outcome | Exit gate |
|---|---|---|
| M0 Foundation | Reproducible repository, docs, issues, and active CI. | Local checks and exact-revision CI pass; protections supported/applied or limitation recorded. |
| M1 Research | Resolve source, execution, authority, infrastructure and evidence contracts. | R01–R13 evidence and decisions; admitted M2 PRD/EDD/TDD. |
| M2 Local kernel proof | Run the autonomous proving scenario with native source state and a synthetic provider. | CV-T01–CV-T12 and CV-T14–CV-T16 within the admitted scope, with deterministic failures and measured budgets. |
| M3 Native runners | Isolated real execution on qualified BSD targets. | Native security/lifetime/recovery evidence and declared operation coverage. |
| M4 FWS delivery | Qualify provider-neutral delivery, using available FWS APIs for the first real lab target. | Per-adapter operation matrix and end-to-end dependency, partial-failure, drift, recovery and cleanup evidence. |
| M5 Autonomous operation | Coordinate multiple execution hosts and maintain bounded objectives unattended. | Measured concurrency, authority, recovery, backup and long-running maintenance gates. |

M0 tooling is authorized foundation work. M1 is the first active research queue.
The [M2 packet](M2-local-kernel/README.md) records R13 admission in the current
candidate. K01–K05 may implement that bounded contract; qualification remains open.
Small disposable spikes remain allowed under their research issue contracts.

The stable M4 name records the first lab target, not a mandatory product provider.
Its design must permit independently qualified providers such as Azure or AWS
and optional storage/firewall/WAF dependencies without changing core semantics.
R13 must trace CV-T14–CV-T16 into the bounded M2 proof and identify the real-agent,
provider and multi-host coverage deferred to later qualification milestones.
