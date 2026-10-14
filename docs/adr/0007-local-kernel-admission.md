# Local kernel storage, transport and design admission

Status: Accepted for bounded M2 implementation, October 14, 2026.
Actor: authorized Codevium project agent under the owner's instruction to continue.
Issue: R13. Packet: [M2](../milestones/M2-local-kernel/README.md).
Evidence: [native findings](../research/admission/findings.md),
[results](../research/admission/results.json),
[dependency/security review](../research/admission/security-review.json), and
ADRs 0003–0006. Product qualification remains K01–K05.

## Decision

Admit one local macOS ARM64 Go control authority, colocated source/state SQLite,
conservative source composition, explicit persisted scheduler/operation states,
mutual-TLS machine transport and two independently persistent synthetic adapters.
Use the versioned schema, exact transport/source/resource contracts and numerical
budgets in the M2 PRD/EDD/TDD. Keep source/build/infra/acceptance/repair in one native
lifecycle with no mandatory external Git/IaC/CI orchestration or lab topology.

Select MIT `github.com/mattn/go-sqlite3 v1.14.52`, bundled SQLite 3.53.4, with cgo,
reviewed Clang/SDK and extension-loading compiled out. It has no transitive Go
runtime dependencies. The findings compare pure-Go and service-backed alternatives,
record native mechanisms, licenses, advisory limits and upgrade/removal strategy.
Keep Go 1.27.2, focused Staticcheck v0.8.2 and dated govulncheck v1.9.0 review.
A newer SQLite release exists; driver/core versions and C security review remain
explicit, rather than a claim that a clean Go scan covers C.

Use TLS 1.3/HTTP1 over literal loopback with pinned roots, registered certificate
fingerprints and principal URI mapping. Recheck current identity/expiry/revocation
on every request and current scope/epochs in each mutation/dispatch transaction.
Do not invent production HTTP signatures or derive authority from client location.
Local/cloud profiles are contract fixtures, not real cloud hosting qualification.

Keep current security inputs/logical-time high-water outside DB backups. A mismatch
with DB registry epochs denies mutation/dispatch. Restore requires verified source/
intents/accounting, current revocation, a fresh random incarnation, provider fence
and inventory reconciliation before active dispatch. Preserve unknown effects and
orphans as recovery debt; do not promise globally atomic rollback or restore
post-snapshot source that was never backed up.

Allow only fixed trusted fixture builds/executables and governed oracle artifacts;
arbitrary stored source cannot execute on the host. General runner isolation,
production secrets/encryption, real providers/FWS deployment, public listeners,
BSD support, distributed writes and the optional console remain later qualification.
No routine human approval state is introduced.

## Consequences and revisit triggers

The admitted proof can now be implemented in coherent K01–K05 capability batches.
It is deliberately small and bounded; actual runtime gates remain unpassed until
implementation produces exact-candidate evidence. Native mechanism probes are
neither an integrated factory nor a readiness/release assertion.

Revisit when admitted latency/resource/repair limits fail, general-source execution
is needed, a driver/core/platform security change requires replacement, or actual
provider/host requirements exceed the single-authority synthetic scope. Changes
must preserve independent acceptance, immutable identities, honest partial failure,
current authorization and the zero-routine-approval product objective.
