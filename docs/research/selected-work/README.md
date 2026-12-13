# Native selected work and bounded replanning

Status: proposed product contract; research source result, not admitted behavior.
Issue: [#64](https://github.com/gonz0w/codevium/issues/64), under
[G01 #31](https://github.com/gonz0w/codevium/issues/31).
Date and actor: October 31, 2026, Codevium project agent.

## Question and bounded outcome

How can a replacement agent recover the selected outcome and remaining allowance
without turning its discoveries into executable work or starting a fresh budget?
Recommend one native transition contract that reuses existing authority, immutable
content, claims, receipts and evidence. This is a product contract investigation,
separate from contributor instructions in #61/#63.

The selected batch contains #64 only. Its boundary is a coverage decision, one
proposed transition contract and rejection/recovery expectations, followed by
separate source review and inert content checks. One source-inspection/design
attempt is limited to 60 minutes; no runtime experiments are part of the attempt.
The owner's additional independent-work selection preserves the existing blocked
#51/#59/#60 batch rather than changing its membership or resetting its attempts.
The [selection record](https://github.com/gonz0w/codevium/issues/64#issuecomment-6548069490)
owns live progress.

No runtime implementation, schema migration, new scheduler, budget service,
credential, native workload, platform setup, priority change or architecture
adoption follows from this note. Source and release gates remain unchanged.

## Inputs and reproducible inspection

[Input hashes](inputs.json) identify the exact inspected production and historical
source. The research worktree starts at published PR54 lineage
`1b325c93d76a59d72a485f0efec6c2259e72d4c0`. The latest retained production candidate
is unpublished, with dirty source over `3dcb9992c8189ee04862fef4493b5032e36f1d5b`;
its HEAD alone does not identify its bytes. The manifest distinguishes those bytes
from the research base, including files absent at that base. Reproduction requires
the matching retained inputs or their eventual reviewed source publication;
checking out either commit alone cannot reproduce this inspection.

The method was passive reading of the named contracts and actual mutation,
replay, claim, dispatch, accounting and reconciliation paths. Compare each file's
SHA-256 with the manifest before repeating the trace. No mechanism was executed.
Temper revision `cf928f4120b687f34f1b1f974603a4979b5b874c` supplies the selected
contributor method; it does not grant the Codevium product new authority.

## Coverage decision

The existing [production direction](../../adr/0016-production-server-priority.md)
and [admitted contracts](../../adr/0017-production-server-contracts.md) supply the
storage and authority boundary. CV-001/003/004/006/007/011/013 in the
[vision](../../product/vision.md) already require durable outcomes, replacement,
exact evidence, bounded resources and machine clients. G01 owns the missing
selected-work contract; it must consume those mechanisms, not replace them.

| Concern | Exact inspected source or contract | Observation and limit |
| --- | --- | --- |
| Atomic work and narrowed authority | `workflow_create.go:createWorkflow`; `workflow.go:workflowTransaction` | Staged production source creates objective/task/checkpoint/queue/storage/receipt atomically. Replay checks current authority and the original request body. It has no selected-member binding. |
| Replacement and finite claims | `workflow_task.go:mutateWorkflowTask` | Source checks version, epoch, base, lease and a three-claim ceiling; checkpoint writes change agent context. Claim attempts are not general verification/effect budgets. |
| Worker task creation | `worker_enqueue.go:enqueueWorker` | Source checks controller authority, objective version, narrowed grants and candidate source. It does not decide discovery disposition or selected membership. |
| Physical uncertainty and custody | `worker_dispatch.go`; `worker_allocation.go`; `worker_reconcile.go:inspectWorkerAllocation` | Source retains the original allocation/history and UNKNOWN. Observation and receipt replay do not issue another start permit. Actual FreeBSD lifecycle acceptance remains unavailable. |
| Worker completion | `worker_allocation.go:advanceWorkerAllocation`; `internal/worker/run.go` | A retired worker job may finish with passed or failed outcome. This is neither governing source acceptance nor objective completion. |
| Shared accounting | `schema.sql`: objectives, tasks, operations, worker_allocations | Existing spent/reserved/attempt structures are reusable. Their presence does not establish general verification-attempt spend enforcement in the staged workflow. |
| Exact acceptance and repair | [K04 contract](../../implementation/validation.md); [K02 contract](../../implementation/agent-work.md) | Historical local proof specifies exact composition/artifact/oracle/policy/trust bindings, bound repair and retained debt. Its recorded Darwin/SQLite evidence belongs to its historical inputs, not the current PostgreSQL server. |
| Native selection and priority | G01; current workflow parser and schema | No authoritative selected-member/exclusion binding, selection-change authorization, discovery disposition or batch-WIP transition was found in the inspected production paths. Agent-authored project documents do not provide that authority. |

These are source observations. This inspection ran no product tests and makes no
new qualified-behavior claim. Prior workflow/restore component passes cover only
their exact inputs and assertions. They do not establish any selection transition
below. Existing production, native, resource and release requirements stay open.

## Recommended transition contract

Use one **controller-owned immutable selection body with an authoritative head on
the existing objective**. Reuse content/policy identity, project authorization,
objective versions and action-scoped receipts. Do not use ordinary checkpoint
context as authority: its owning agent is intentionally allowed to edit it.
This is the proposed semantic contract, not a wire/API catalog or admitted DDL.

1. **Select.** Bind outcome, explicit work-item members and exclusions, acceptance
   references, dependencies, accountable lead, applicable policy, finite bounds
   and the authorized milestone/priority decision reference. Keep milestone,
   selected work, immutable candidate composition and an execution attempt
   distinct. A work-item ID is not a source revision or execution permit.
2. **Revise selection.** Require current project authorization for selection,
   controller class, current objective version and prior selection identity.
   Commit the new immutable binding, decision reason and receipt atomically;
   preserve its predecessor. Controller class alone grants no new action.
   Standing delegated authority permits routine choices; consequential priority
   or scope changes require the authority already responsible for them. Recheck
   the selected binding at affected mutation, post-wait and dispatch boundaries.
3. **Record discoveries.** A finding references its parent and evidence but is
   intake, not executable work. An authorized selection transition may admit it;
   a repair already required by the selected acceptance may remain in scope.
   Ordinary checkpoint text cannot add members, waive gates or authorize work.
   Blocked selected work retains its batch owner/WIP slot. A separate prerequisite
   needs an explicit sequencing/WIP decision; queue capacity is a different limit.
4. **Spend and replace.** Keep original task/operation identities, attempts,
   reservations, spend, deadlines and unresolved effects across replacement and
   selection revisions. A new name must not reset the same work's allowance.
   Exhaustion produces a durable blocked reason and required next authority.
   Additional allowance needs explicit bounded authorization against retained
   history; no current renewal API or new numeric allowance is implied. Preserve
   the existing three-claim limit separately from verification/effect accounting.
5. **Reconcile and evaluate.** Resolve lost responses through the original
   principal's receipt or authorized immutable-result inspection for replacement.
   Absence of a result is not evidence of failure or permission to redispatch.
   Retain attributable effect/custody debt until the existing proof permits action.
   Governing acceptance binds current requirements, selection/members,
   composition/tree, artifact, tools/oracle/environment/capabilities and current
   policy/trust/issuer epochs. Changed governing inputs require a new applicability
   decision; retain historical results. Any reuse rule for unaffected evidence
   must be admitted and deterministic, not an agent's assurance.
6. **Finish.** An inspectable completion binds the selection and all required
   evidence, with relevant uncertainty/custody obligations resolved. A block
   reports unmet predicates and the next required authority or input. Optional
   discoveries cannot extend an accepted outcome. Source acceptance, integration,
   native qualification, deployment and observed healthy release remain distinct
   wherever the existing contracts require them; no required gate is waived.

The simpler alternative is a conventional JSON context document interpreted by
agents. It is useful for proposals, but cannot enforce membership, budget or
selection changes because the agent can rewrite it. A second scheduler/store or
new signing service adds authority and recovery work without solving a missing
storage primitive. The versioned objective binding is the smallest recommendation
that places the decision at the existing deterministic transaction boundary.

## Scenarios fixed before future implementation

These are expected results for a later admitted implementation, **not executed
tests**. Each must inspect durable state and prohibited effects as well as replies.

| Scenario | Required observable result |
| --- | --- |
| Authorized selection and replacement | Fresh claim succeeds; replacement recovers identical members/exclusions, checkpoint and remaining allowance under a new owner epoch. |
| Checkpoint or discovery attempts to add work | Context/proposal may be retained; selected membership is unchanged and no task/effect is authorized from it. |
| Unauthorized or stale selection revision | Reject atomically; no changed head, successful receipt, new reservation or dispatch. |
| Blocked prerequisite or WIP conflict | Retain selected owner and debt; report the missing sequencing decision instead of absorbing work or evicting an owner. |
| Exhausted allowance and renamed work | Block; replacement/revision/new aliases cannot erase spend or attempts. Reject unauthorized renewal without changing the existing three-claim ceiling. |
| Lost COMMIT or Finish reply | Keep original uncertainty and identities; resolve receipts/history before further effects. Replay never supplies another dispatch permit. |
| Changed governing inputs | Reject evidence that no longer covers current selection/composition/policy/trust; keep failed proof and bound repair history. |
| Complete acceptance plus optional finding | Complete the selected outcome once actual predicates pass; leave the finding in intake. An unavailable mandatory native gate instead leaves completion blocked. |

## Decision and remaining work

Recommend the objective-bound selection contract for deliberate G01/B02 admission.
The follow-up is one bounded selection/change/intake/replacement capability, not
the entire forge epic. Admission must fix the typed binding and authorization,
identity of repeated work for exhaustion checks, finite verification/effect
accounting, WIP inspection and evidence-applicability rules. Do not silently infer
these from agent context or add a general budget ledger. Reuse the current
transaction, receipt, immutable-content and worker-uncertainty machinery.

Only after that admission may runtime implementation and its scenario checks be
selected. Exact PostgreSQL/current-authority/restart and target execution evidence
remain necessary for the behavior they cover. This research needs no new fixture
or FreeBSD host, and supplies none. It neither closes G01/B02/B03/N02 nor resolves
their publication, activation, capacity or native gates.
