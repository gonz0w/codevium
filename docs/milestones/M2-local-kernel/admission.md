# M2 design admission record

Status: Admitted for the bounded M2 implementation defined by this packet.
Date: October 14, 2026. Actor: Codevium project agent under the owner's repeated
instruction to continue research and execution. No additional human admission
step is required by AGENTS.md or the document lifecycle.

## Prerequisites and decision scope

R01–R12 are closed in GitHub as observed October 14. Their evidence is merged:

| Research | Accepted source | Decisions |
|---|---|---|
| R01/R02/R05/R06, PR 23 | `750ce9dfc0302e341e0491e5c792864bb50951dd` | ADR 0003: immutable source, authority, recovery and typed native plans. |
| R03/R04/R07/R08, PR 25 | `22f7b6efbc3e8954a8f11ccc5f3ff4d5ebc76666` | ADR 0005: SQLite semantics, composition, protocol and evidence. |
| R09–R12, PR 26 | `2ce0de09b1bfae8ffbfe3ef38050f4a4910b4e90` | ADR 0006: trusted execution scope, measured repair cost, provider gaps and optional console. |

ADR 0004 governs the provider-neutral agent-first product direction. ADR 0007
selects the remaining driver/platform/transport/restore choices. The [PRD](PRD.md),
[EDD](EDD.md), [TDD](TDD.md), [schema](schema.sql) and [budgets](budgets.json)
are the complete bounded implementation contract.

## Admission criteria

- Required storage/binding/platform, transaction/backup, transport/current identity,
  state/schema, scheduler/clock, effect/partial-failure, fixture/oracle and budget
  choices are fixed, with alternatives and revisit triggers.
- All CV-001–CV-016 map to tests/issues. CV-T01–CV-T12/CV-T14–CV-T16 are required
  integrated M2 gates; optional CV-T13 is explicitly deferred to real console work.
- Native driver/TLS probe, security snapshot and all earlier fixtures pass on the
  declared profile. The evidence record must name a clean committed executable
  source revision before this candidate becomes admitted.
- The proof requires no model vendor, lab service, external Git/IaC/CI orchestrator
  or routine approval event. It does not qualify arbitrary source execution,
  production credentials, cloud hosting, native BSD or real provider deployment.

## Evidence record

Native evidence was executed from clean signed source `f9327aa6fb29209b55388c044b9c17e3d60e8d02`.
[The original recorded results](../../research/admission/history/results-f9327aa.json) pass 12 tests and
9 subtests with formatting, vet, Staticcheck v0.8.2 and race checks. They bind
actual compiler/SDK/OS, module/core identity, DDL and the exact-source security
review. The earlier kernel lane passes 21 tests/25 subtests; state/composition
passes 20 tests/113 subtests and 11 SQLite cases. Foundation checks also pass.

The [machine-readable admission](admission.json) binds accepted packet and evidence
hashes, research prerequisites, actor/scope and remaining implementation gates.
The agent admits this design on that evidence; it does not mark a product gate
passing. All required local choices are resolved, and deferred scope is explicit.

## Remaining implementation and qualification

K01–K05 remain open and unpassed. The permission granted is to implement and test
the bounded design, not to claim it already works or to run a real deployment.
Each actual component and integrated gate must produce source-bound results.
A new dependency/platform, broader authority or materially changed contract
requires a recorded design change and applicable evidence. Performance targets
are enforceable future gates, not observed runtime SLOs.

[ADR 0011](../../adr/0011-bounded-validation-source-transfer.md) records the evidence-based authorized-agent admission for bounded
validation source transfer on October 15, 2026. The comparative WAL prototype is
not adopted. Source-size/workload/throughput gates and execution scope stand.

[ADR 0012](../../adr/0012-eight-builder-governed-fixture.md) records authorized-agent admission of the explicit eight-builder fixed
profile on October 15, 2026 from the bounded executable-shape probe. Legacy
authorities retain their manifest; no automatic trust expansion or numeric-gate
change is authorized. Runtime qualification remains evidence, not this decision.

[ADR 0013](../../adr/0013-current-verification-and-qualification-history.md) separates current verification from retained qualification history. Every current correctness/resource/cadence gate still applies; known unresolved observations remain input-bound full-M2 blockers across clean caches and source changes. Passing current CI does not resolve them.

[ADR 0014](../../adr/0014-bounded-batched-source-reads.md) admits bounded batched source reads with complete per-read byte/identity/tree/mirror verification, preserving current authority, stored identities and every numeric gate. Maximum-size and post-read corruption contracts remain required; query counts and exploratory profiles do not establish governing throughput.

[ADR 0015](../../adr/0015-fresh-byte-credential-derivations.md) records the
October 16 authorized-agent admission of selected-profile construction and
bounded exact-byte credential fingerprint derivations. The two private full
lifecycles and independent canonical/tamper/COMMIT/bound/race contracts support
that implementation refinement. Fresh private reads/hashes and all current
security checks remain required. It changes no requirement, schema, public API,
or numeric gate; full native and independent CI evidence remain separate.

October 18 CI bookkeeping: the complete runtime-dependency bootstrap changes only
that script's fingerprint in the R13 fixture. The [current CI replay](../../research/admission/results.json)
passes the same 12 tests/9 subtests on clean signed source `083ec83`. Original
`f9327aa` evidence remains byte-for-byte archived at the link above; the original
machine admission's path/hash refers to that source revision. This does not
readmit the local architecture or change its schema, workloads or open gates.
