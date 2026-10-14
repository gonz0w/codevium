# Milestones

Milestones are evidence gates rather than calendar promises. GitHub issues track
work; the repository documents govern acceptance. Later designs are written when
their prerequisites have produced evidence.

| Milestone | Outcome | Exit gate |
|---|---|---|
| M0 Foundation | Reproducible repository, docs, issues, and active CI. | Local checks and exact-revision CI pass; protections supported/applied or limitation recorded. |
| M1 Research | Resolve source, execution, authority, infrastructure and evidence contracts. | R01–R13 evidence and decisions; admitted M2 PRD/EDD/TDD. |
| M2 Local kernel proof | Run the autonomous proving scenario with native source state and a synthetic provider. | CV-T01–CV-T11 within the admitted scope, with deterministic failure injection. |
| M3 Native runners | Isolated real execution on qualified BSD targets. | Native security/lifetime/recovery evidence and declared operation coverage. |
| M4 FWS delivery | Provision and operate a service through available FWS APIs. | Operation matrix, end-to-end delivery/drift/recovery/cleanup evidence. |
| M5 Autonomous operation | Coordinate multiple execution hosts and maintain bounded objectives unattended. | Measured concurrency, authority, recovery, backup and long-running maintenance gates. |

M0 tooling is authorized foundation work. M1 is the first active research queue.
M2 cannot begin as production implementation until R13 records design admission.
Small disposable spikes remain allowed under their research issue contracts.
