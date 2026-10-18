# Milestones

[ADR 0016](../adr/0016-production-server-priority.md) overrides the earlier
execution sequence: B01/B02 production server baseline is the current priority,
with CV-024/CV-T17 required for the first production release. K05 remains honestly
unqualified; its completion is not a dependency of production design/implementation.
The M0–M6 records retain their historical scopes and evidence.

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
| M6 Native forge replacement | Develop and operate the first supported project class, including Codevium, through the complete native lifecycle. | CV-017–CV-023: projects/work/docs, artifacts/releases/secrets, migration, concise services, independent recovery, self-hosting and repeated comparative proof. |

The [replacement roadmap](../product/forge-replacement.md) owns scope and
requirement traceability. G02 extends M3 runners with native artifact/release/secret
handling; I01 extends M4 with service declarations; O02 implements M5 operational
recovery consumed by O01 qualification. G01/G03/S01 complete the M6 product and
bootstrap exit gates. Each later runtime slice needs its own admitted design;
M2's bounded implementation and qualification scope remain unchanged.

M0 tooling is authorized foundation work. M1 is the first active research queue.
The [M2 packet](M2-local-kernel/README.md) records R13 admission in the current
candidate. K01–K05 may implement that bounded contract; qualification remains open.
Small disposable spikes remain allowed under their research issue contracts.

The stable M4 name records the first lab target, not a mandatory product provider.
Its design must permit independently qualified providers such as Azure or AWS
and optional storage/firewall/WAF dependencies without changing core semantics.
R13 must trace CV-T14–CV-T16 into the bounded M2 proof and identify the real-agent,
provider and multi-host coverage deferred to later qualification milestones.

The [production server packet](B-production-server/README.md) admits B01
requirements, design, independent tests and capacity budgets under ADR 0017. Its
[real PostgreSQL mechanism evidence](../research/production-server/README.md)
and [security-recovery probe](../research/server-admission/README.md) support
[design admission](B-production-server/admission.md), separately from unpassed
CV-024/CV-T17 production qualification.
