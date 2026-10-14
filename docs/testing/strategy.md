# Testing and evidence strategy

Acceptance measures the behavior of the exact candidate composition and its
external effects. Agent confidence, a clean textual merge, or a previous revision's
tests cannot substitute for the applicable contract.

## Layers

| Layer | Evidence |
|---|---|
| Foundation | Content/configuration/backlog validation, shell/workflow lint, secret scans, guard regressions. |
| Component | Source materialization, transitions, authorization, evidence bindings, planner behavior. |
| Failure | Crash boundaries, duplicate delivery, unknown mutation outcome, stale workers, cancellation. |
| Native runner | Actual isolation, process lifetime, filesystem/network policy, platform behavior. |
| Provider | Real operation coverage, eventual consistency, ownership, drift, import, recovery, cleanup. |
| Autonomous scenario | Objective completion across code, infrastructure, evidence, rollout, repair, and retirement. |
| Scale and restore | Declared concurrency/workload budgets, contention, backup consistency, retention and recovery. |

## Stable acceptance cases

| ID | Required result | Requirements |
|---|---|---|
| CV-T01 | Independent agent work cannot overwrite an accepted revision. | CV-002, CV-003 |
| CV-T02 | A dependency change invalidates stale acceptance assumptions and evidence. | CV-003, CV-006 |
| CV-T03 | Combined session/cache changes fail the independent contract until repaired. | CV-001, CV-003 |
| CV-T04 | Worker replacement preserves work and rejects stale effects. | CV-004, CV-011 |
| CV-T05 | Ambiguous create recovery leaves one resource binding without blind duplicate creation. | CV-004, CV-005 |
| CV-T06 | Infrastructure drift converges according to policy with recorded effects. | CV-005, CV-007 |
| CV-T07 | Budget exhaustion/revocation prevents new unauthorized effects. | CV-007, CV-011 |
| CV-T08 | Evidence identifies exact composition, tools, policy, environment, and artifact. | CV-006 |
| CV-T09 | Temporary resources are retired and cleanup failures remain actionable. | CV-005 |
| CV-T10 | The proving scenario completes without a human approval event. | CV-007 |
| CV-T11 | Restore preserves reachable accepted state and in-flight effect recovery records. | CV-002, CV-012 |
| CV-T12 | Adapter capability gaps are explicit and FWS claims match tested operations. | CV-008, CV-009 |
| CV-T13 | Optional console uses APIs with authorization, focus and reduced-motion behavior. | CV-010, CV-011 |

R10 defines reproducible seeds, timing controls, resource budgets, and quantitative
targets before M2 admission. These are planned acceptance IDs, not passing tests.
The governing acceptance contract must be independent of candidate-provided tests;
changes to it need separate authority and revision tracking.

Test evidence records exact source revision, content/composition identities,
platform, toolchain, dependency versions, environment/trust scope, policy, seed,
commands, outputs, cleanup, and artifact digests. Native/platform/provider claims
require native/platform/provider execution. Mocks and cross-builds are labeled.
