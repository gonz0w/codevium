# Production server design admission

## Current implementation amendment

The next separately selected [BS-10 project-authority source batch](https://github.com/gonz0w/codevium/issues/51#issuecomment-6548454803)
implements the typed update route already present in the admitted machine
contract. The [reviewed project-create source record](admissions/2026-10-31-project-create.json)
is preserved byte-for-byte. Explicit target scope, existing standing authority,
version/epoch fencing, current quota accounting and the external witness remain
mandatory. The recorded patch rules are deterministic interpretations of the
existing contract, not a new capability, schema or permission policy. This
amendment authorizes source implementation and inert checks only; actual grants,
credentials, projects, services and runtime/native qualification remain excluded.

The October 31 [selected project-creation source batch](https://github.com/gonz0w/codevium/issues/51#issuecomment-6548221617)
extends the existing BS-10 implementation to the typed project-create contract
already specified below. The earlier enrollment-only exclusion bounded that
batch; it was an agent-authored scope statement, not an owner hold on project
creation. The [exact October 29 record](admissions/2026-10-29.json) is preserved.
The current machine record binds this new selection and its source test plan.
It adds no schema, capability namespace, signer custody or live effects. Existing
controller project/recovery authority, standing ceilings and external witness
remain required; root and project-authority mutations stay outside the batch.
Separate source review and affected inert checks precede integration. Actual
project creation and changed-source PostgreSQL/mTLS/witness/restart qualification
are **NOT RUN** and not authorized by this amendment.

The rest of this section preserves the October 29 source-amendment rationale.
Its statements about then-unrun execution describe that historical candidate;
later exact-input component records do not qualify this new project-create source.

The later [current-DDL mechanism record](../../research/server-admission-current-format2/evidence/2026-10-30-go1273/result.json)
does cover the format-2 schema for its fifteen stated mechanisms. It does not
refresh the separately enforced read-API resource/source graph or qualify this
new Admin project path. Do not mistake the old rationale below for a current
absence of format-2 mechanism evidence.

## Preserved October 29 implementation rationale

The October 29, 2026 [then-current machine record](admissions/2026-10-29.json) binds the assembled
implementation contracts, including the approved external-signer
[principal handoff](../../implementation/principal-admin-handoff.md). The complete
[previous source amendment](admissions/2026-10-24.json) and
[October 18 record](admissions/2026-10-18.json) remain byte-for-byte history.
Their hashes and executed inputs/results are not assertions about current source.
The changes remain within B02 and the owner's explicit first-workflow, macOS
control/client and external-signer custody decisions. The
[document lifecycle](../../process/document-lifecycle.md) permits this authorized
agent amendment without a new routine human architecture gate.

The amendment records source admission only. It retains the already adopted N02
format-2 schema and FreeBSD worker design, adds no new schema or workload budget,
and does not qualify that schema. The local macOS control/client POC demonstrated
one earlier source revision; the newer onboarding, fetch and Admin assembly has
not passed a real signed-successor/database recovery run. The
[macOS 27.2 profile](../../research/admission/macos-27.2-profile.md) is an integrated
compatibility candidate, still unqualified. No old platform or product evidence
is rebound, and no route, service, credential or protection is activated.

This repairs current **implementation-admission consistency**, not publication.
`tools/check-production-research.py` still independently requires the assembled
runtime Go/SQL bytes to match exact native execution inputs. The retained executed
DDL is format 1; the current format-2 DDL differs and still blocks that check.
Publication, protected check-issuer transition, actual
PostgreSQL/platform/storage qualification and the main freeze remain held.

## Preserved October 18 admission rationale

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
