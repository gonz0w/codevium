# Production server design admission

Status: Admitted for implementation, October 18, 2026. Actor: Codevium project
agent under the owner's repeated continue-work instruction, B01 #50, AGENTS.md,
[document lifecycle](../../process/document-lifecycle.md) and
[ADR 0016](../../adr/0016-production-server-priority.md). No routine human
admission or intermediate merge is required.

[ADR 0017](../../adr/0017-production-server-contracts.md) adopts PostgreSQL/driver,
full schema/role/discovery boundaries, pooled transaction/receipt rules, durable
content/retention, claim/scheduler/fence rules, typed public/Admin authority,
current-trust restore activation and exact workload/fixture/budgets.
The [machine record](admission.json) binds the adopted PRD/EDD/TDD and supporting
contracts by SHA-256, exact research source inputs, prerequisite decisions and
remaining gates. The SQL file retains its original candidate comment to preserve
the exact bytes executed in the final probe; this record admits those bytes.

The [earlier actual PostgreSQL experiment](../../research/production-server/README.md)
provides load, duplicate/stale/ambiguous COMMIT, independent-project, process/DB
crash, max-content, claim and consistent backup primitives. The
[remaining admission probe](../../research/server-admission/README.md) executes
full DDL with real non-owner logins and 15 passing mechanism assertions, including
fresh-anchor denial of a pre-revocation application backup and current signed
security restoration without reviving the revoked identity. Exact source/module/
DDL/binary hashes, all variants, advisory reports, limits and cleanup are retained.
Cumulative measured research is 138.662/300 seconds. The fourth exact-DDL
attempt tightens current-charter discovery and persists receipt action metadata
identified during first API wiring; initial admission remains in signed `c1da5d3`. Source
hashes identify executed disposable inputs atop base `e5a91f4`; they are not a
claim that the product server was implemented in that base.

Admission criteria are satisfied: decisions and alternatives are explicit;
remaining typed API/discovery/grants/schema/trust/fixture ambiguities are resolved;
actual storage/recovery mechanism evidence supports them; independently specified
product tests and resource/recovery/cost gates are frozen before measurement.
The root Go runtime may now adopt the reviewed pgx graph. B02 is ready and must
continue on this integration branch/PR, preserving existing local M2 checks.

All BS-T01..10 and CV-T17 remain unpassed as integrated production tests. Actual
mTLS APIs, full security controller/registry, production installation/migration,
multiple real workers, independent build/evidence/acceptance/delivery, operational
restore under load and the declared 2,000-agent topology must still be implemented
and qualified. Local fsync/backup primitives are not off-host DR or shared-filesystem
support. Current trusted execution fixture is not arbitrary untrusted execution;
BSD hosts, real providers, FWS and full forge replacement keep their explicit
N01/G01/G02/I01/D01/O02/O01/S01 gates. No paid provision or sibling change is authorized.
