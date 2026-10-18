# Production server packet

Status: Draft, B01, October 16, 2026. [ADR 0016](../../adr/0016-production-server-priority.md)
gives this work priority over further SQLite qualification. Design admission and
production qualification are separate decisions.

- [PRD](PRD.md): supported outcome and acceptance requirements.
- [EDD](EDD.md): transaction, content, execution and operating boundaries.
- [Draft public/Admin machine contract](contracts.md).
- [TDD](TDD.md): independent oracles, faults and production capacity contract.
- [Admission status and remaining concrete decisions](admission-status.md).
- [Budgets](budgets.json): frozen candidate workload and limits.
- [Research](../../research/production-server/README.md): actual PostgreSQL lab
  evidence, including failed attempts and the limits of a metadata experiment.

B01 resolves and admits the design. B02 continues on the same integration branch;
no intermediate merge or routine human approval is required. Nothing here marks
CV-024/CV-T17, actual provider delivery or the complete forge replacement passing.
The first release also consumes the remaining execution/provider/forge gates in
[the roadmap](../../product/forge-replacement.md).
