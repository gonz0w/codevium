# Production server packet

Status: Admitted for implementation, B01, October 18, 2026. [ADR 0016](../../adr/0016-production-server-priority.md)
gives this work priority over further SQLite qualification. Design admission and
production qualification are separate decisions.

- [PRD](PRD.md): supported outcome and acceptance requirements.
- [Local deployment](../../implementation/local-deployment.md): installation, two-agent validation and restart evidence for BS-T06 and the ordinary-restart portion of BS-T10.
- [Two-agent acceptance](two-agent-acceptance.md): same-base composition, conflict repair and signed acceptance for BS-T06, with bounded dispatch, supervisor-loss and host-loss recovery cases for BS-T04.
- [EDD](EDD.md): transaction, content, execution and operating boundaries.
- [Typed public/Admin machine contract](contracts.md).
- [TDD](TDD.md): independent oracles, faults and production capacity contract.
- [Source-bound admission](admission.md) and [current status](admission-status.md).
- [Full DDL/role grants](schema.sql), [current-trust recovery](recovery.md) and
  [exact executable workload](workload.md).
- [Budgets](budgets.json): frozen candidate workload and limits.
- [Research](../../research/production-server/README.md): actual PostgreSQL lab
  evidence, including failed attempts and the limits of a metadata experiment.

B01 admits the design under [ADR 0017](../../adr/0017-production-server-contracts.md). B02 continues on the same integration branch;
no intermediate merge or routine human approval is required. Nothing here marks
CV-024/CV-T17, actual provider delivery or the complete forge replacement passing.
The first release also consumes the remaining execution/provider/forge gates in
[the roadmap](../../product/forge-replacement.md).
