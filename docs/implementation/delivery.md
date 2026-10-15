# Observed synthetic delivery and integrated qualification

K05 extends K04's exact source/artifact acceptance through observed delivery,
drift repair, retirement and terminal completion. The executable evidence is
`compiled_delivery` in [work-results.json](work-results.json); its candidate and
input hashes identify the tested implementation. K05 remains open: this capability
run does not pass the complete admitted failure, workload or resource matrix.

## Lifecycle and machine contract

`step` drives the existing committed infrastructure intents outside the command
transaction. Once both dependent services converge, the controller rebuilds a
whole-DAG plan against fresh inventories from both persistent synthetic providers.
No effects, no readiness wait, exact accepted artifact/configuration and a closed
owned-resource inventory are required before `deploying` becomes `observing`.
Cached binding readiness and successful create receipts cannot establish release
health. Unknown effects retain their reservation and require reconciliation first.

A later observation step uses the same accepted desired graph. Changed artifact
or mutable configuration creates a fresh repair plan under current authority;
the effect does not also assert healthy delivery. A subsequent fresh converged
inventory records `release-healthy`. Every observation binds the exact accepted
revision, composition, governing evidence and raw artifact identity, plus the full
observation plan and its typed content identity. A separate observation identity
binds the phase, plan, subject and recording authority incarnation/logical time.
Policy/trust/current credential checks still apply at COMMIT and dispatch. An observation describes the recorded
inventory; it does not guarantee that external state cannot subsequently change.

The admitted proof environment is temporary. After healthy verification, subsequent
steps plan an empty desired graph and retire dependents before upstream resources.
Failure/backoff preserves bindings and dependency debt. Only a fresh closed
inventory proving owned absence, with no outstanding effect/fixture debt, permits
`release-complete` and terminal `complete`. The accepted source, binary, evidence,
operation history and observations remain retained. Normal product deployment
retention is a later capability; this bounded fixture retires both test services.

`inspect` with `{id:null,kind:"release",offset:0}` returns at most three canonical
`codevium.release-observation/v1` records: `release-observed`, `release-healthy`,
and `release-complete`. This is the authoritative API projection; no console or
separate release orchestrator participates. Inspection returns historical records,
not a new provider health probe. Cancellation also requires fresh provider inventory
even when cached bindings are empty; it cannot discard orphan cleanup debt.

Activation, backup and restore verify observation phase order, content identity,
recomputed convergence, the exact governing subject and cleanup closure. Current
security and independent provider state are retained separately from backups.
Restoring an accepted release installs new execution fences and preserves its
historical observations. Historical proof does not authorize stale dispatch.

## Executable traceability

| Required boundary | Implemented evidence |
|---|---|
| CV-T05/CV-T10/CV-T15 delivery and repair | Compiled CLI lane: three proposals, actual Go HTTP oracle conflict, bound source repair, actual accepted binary, two dependent provider frontiers, fresh release observation, injected artifact/configuration drift, fresh plan repair and later healthy observation. |
| CV-T04/CV-T05 recovery/fencing | The same lane rotates the verifier before validation, rejects its old credential, requires epoch-2 proofs, drops a provider reply after its durable mutation, observes the retained unknown operation, kills the controller, recovers the same operation/resource with one dispatch attempt and rejects a pre-restart command. |
| CV-T11 accepted-state restore | Backup/restore after initial release observation, using independent current security and original live provider state; exact accepted revision and historical release records survive new fences. |
| CV-T09/CV-T15 retirement | Compiled lane completes reverse retirement and independently inventories both providers after authority shutdown; zero owned resources and observed descendants remain. |
| Transaction correctness | `TestReleaseFreshObservationDriftRepairRetirementAndRestore` exercises the store path; its mechanism artifact is not native binary/deployment evidence. |
| Negative acceptance | `TestReleaseReadinessDebtAndFailedCommitCannotComplete`, `TestReleaseInventoryCannotHideOwnedResources` and `TestReleaseRetirementFailureRetainsDependenciesAndCompletionDebt` reject readiness waits, failed COMMIT, corrupt historical subjects, unaccounted owned resources and failed dependent retirement. |
| Current issuer and cancellation | `TestVerifierUsesCurrentFingerprintAndNeverFallsBackAfterRotation` rejects fallback to a missing/revoked issuer; `TestCancellationRequiresFreshOwnedAbsenceEvenWithEmptyBindings` retains cancellation debt during provider unavailability. |
| Selected CV-T16 elapsed gates | The compiled lane loads the admitted budgets and enforces restart-to-authenticated-inspection, unknown-effect reconciliation, combined backup/restore and complete cleanup elapsed limits using monotonic wall time. Actual samples are recorded, not substituted with logical time. |

Reproduce exploratory execution with `python3 tools/product-check.py --explore`;
record only from committed executable inputs after `tools/scan-product.py` with
`python3 tools/product-check.py --record`. `make verify` verifies the recorded
inputs and reruns the native capability lanes along with the repository checks.
No failed measurement may be relabeled as passing or silently waived.

## Remaining qualification

The [supervised interruption lane](verifier-recovery.md) adds actual signer loss,
compilation cancellation, cache/debt retirement, paused-build issuer rotation and
replacement exhaustion cases. The complete [K05](https://github.com/gonz0w/codevium/issues/19)
gate still requires all 30 deterministic full scenarios;
1,000 durable commands and the eight-builder 64-KiB composition workload; and
complete control/build RSS, CPU, managed-state/cache and latency distributions.
The existing component tests remain prerequisites rather than substitutes.

The actual Go HTTP oracle qualifies only the fixed allowlisted program and local
trusted build facility. Provider health here means synthetic readiness and exact
artifact/configuration identity, not execution of that binary on a deployed target.
No real-provider/FWS, BSD isolation, arbitrary-source execution, cloud hosting,
production scale, completed M2 or forge replacement claim follows from this run.
