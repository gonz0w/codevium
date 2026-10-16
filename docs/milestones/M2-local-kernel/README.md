# M2 local autonomous kernel packet

Status: Admitted for bounded implementation, October 14, 2026. Issue R13.
This packet follows the merged R01–R12 research and ADRs 0003–0007.

- [PRD: outcome, supported scope and requirements](PRD.md)
- [EDD: authoritative state, protocol, scheduler, effects and recovery](EDD.md)
- [TDD: independent tests, failure injections and quantitative gates](TDD.md)
- [Format-1 schema](schema.sql)
- [Machine-readable numerical budgets](budgets.json)
- [Admission decision and evidence](admission.md)

The first implementation sequence is K01 source/store, K02 work/identity/protocol,
K03 native plans/synthetic providers, K04 governed build/evidence/promotion, then
K05 integrated qualification. Batch related capabilities rather than splitting
packages or experiments into separate PRs. No runtime is implemented by this packet.
Native driver/TLS evidence is in the [admission research](../../research/admission/README.md).
Qualification refinements [ADR 0008](../../adr/0008-native-sampling-and-terminal-accounting.md)
and [ADR 0009](../../adr/0009-interrupted-build-resource-accounting.md) define
native sampling/terminal visibility and conservative interrupted-build CPU bounds
without changing the admitted numeric budgets or implying completed qualification.
[ADR 0010](../../adr/0010-governed-throughput-and-qualification-audit.md) adds
observed governing-promotion timing and the [reviewed executable coverage catalog](qualification-matrix.json).
Failure coverage and throughput remain separate; the explicit qualification
command refuses completed M2 while the admitted governed workload is unqualified.

[ADR 0011](../../adr/0011-bounded-validation-source-transfer.md) admits bounded authenticated validation source transfer without
changing the execution allowlist, storage policy or qualification targets.

[ADR 0012](../../adr/0012-eight-builder-governed-fixture.md) admits a separate fixed eight-builder/fifty-file profile, preserving
legacy initialization and every existing budget. Execution and rate evidence
remain separate from design admission.

[ADR 0013](../../adr/0013-current-verification-and-qualification-history.md) separates current verification from retained qualification history. Every current correctness/resource/cadence gate still applies; known unresolved observations remain input-bound full-M2 blockers across clean caches and source changes. Passing current CI does not resolve them.
