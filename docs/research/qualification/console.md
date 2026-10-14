# Optional BSD Classic console and machine facts

R12 research, October 14, 2026. This is a wireframe/data contract proposal, not a
product endpoint schema, UI implementation or browser accessibility qualification.
The authoritative control API remains usable without a console or model vendor.

## Shell and information architecture

Use Go templates, semantic HTML5, HTML links/forms, locally pinned HTMX and
project-owned CSS. System sans-serif text, monospace identities and aligned
numbers, restrained warm red header, neutral light/dark surfaces, fine rules,
compact tables and mostly square controls follow the pinned FWS/DNS direction.
No SPA, chart engine or UI framework is selected. An initial console need not
plot anything: exact values and state transitions are more useful than charts.

```text
Codevium                    Objective search       scope / principal
Objectives | Changes | Executions | Environments | Authority

Objectives / sample-service
Deliver session-safe status service        Recovering — stale worker fenced
Budget: 6 / 32 effects     Deadline: 74 s    Observed: generation 12, 2 s ago

Change          Source / composition    Acceptance        Delivery
expiration      rev-a / cmp-4           current pass      active
cache           rev-b / cmp-3           stale — repaired  superseded
status page     rev-c / cmp-4           current pass      active

Execution 18 · epoch 3 · synthetic facility
Blocked reason: downstream create failed; upstream is ready
Pending operation: op-7     Next action: reconcile request token, then retry
Evidence: exact artifact, oracle/policy/tool versions, issuer/class, expires in 28 s

Related: environment-2 · authority charter-1 · cleanup debt · event history
```

The example is synthetic. Names, state, counts and actions come from the API;
the console must not infer success from a green process or a submitted proposal.
The preview links to immutable details rather than creating another authority.

| View | Required API facts | Useful explanation / relationships |
|---|---|---|
| Objectives | Objective ID/revision, outcome, lifecycle, work/dependency IDs, budget/reservation/usage, deadline, reason code and next eligible transition. | Why work is blocked or recovering; related changes and effects. |
| Changes | Stable change ID, immutable member/source/composition identities, read dependencies, oracle/requirement revisions, current evidence eligibility and delivery references. | Candidate tests versus governing acceptance; stale inputs versus failed behavior. |
| Executions | Task owner, epoch/lease, facility identity and qualified capability/evidence class, attempts, checkpoint, pending operation IDs and reconciliation state. | Agent client placement is distinct from execution facility and provider authority. |
| Environments | Desired and observed generation/time, ownership, resources/dependency edges, active artifact/release, readiness, drift and cleanup debt. | Partial upstream success, downstream failure and preserved foreign resources. |
| Authority | Effective principal/charter scope, permitted operations/trust classes, policy/trust epochs, expiry/revocation and redacted audit references. | Why an operation is permitted or rejected, without showing credentials or secret values. |

Cross-links preserve objective/scope, exact revision/generation and time window.
Empty, loading, unauthorized, unavailable, failed and stale are distinct labeled
states. No data is preferable to invented zero counts or successful empty results.
Expose evidence class and freshness in text; a signed simulator result must never
look like native/provider qualification.

## API mapping and stable updates

The research agent command contract already supplies get/discover, checkpoint,
claim, proposal publication, delegation and cancellation with identity, request
ID, scope and version/epoch preconditions. These are agent semantics, not browser
routes. R13 must define authorized read projections for the five views above,
including reason codes, observation timestamps and pagination. Console handlers
call those same public control boundaries; no direct database/provider/host access.
Go templates render full pages and fragments from one typed projection. The
console does not own a scheduler, acceptance engine, effect broker or mutable
shadow state. No proposed HTTP route spelling is a compatibility promise here.

Render list rows in stable identity order; show new events with an explicit count
while a user inspects history. A manual refresh link and normal navigation work
without JavaScript. Use bounded HTMX fragment refresh only for status/details,
never replace an active form, focused control or whole resource list. Give forms
stable IDs and return field-level errors without destroying values/focus. Stale
writes use API precondition errors and show current facts; refreshing does not
silently replay a mutation. Mutating forms require the API's authority plus
server-side session/CSRF enforcement and namespaced request identity.

A small status summary can use `role="status"` / `aria-live="polite"` for meaningful
changes, without repeatedly announcing an entire table. Tables have captions,
headers and text status labels. Navigation indicates the current page; details
use headings and related links. Visible focus, skip navigation, keyboard-only
forms and readable contrast must be tested in light/dark and narrow layouts.
Respect `prefers-reduced-motion`; avoid list entrances on polling or moving rows
under the pointer. Preserve browser focus and scroll during bounded updates;
if this cannot be demonstrated, use the full-page/manual-refresh fallback.

## Deferred implementation acceptance

CV-T13 belongs to the eventual console slice. Exercise no-JavaScript navigation,
keyboard/focus preservation under stale/error/refresh responses, session expiry,
CSRF/authorization/precondition rejection, XSS escaping, reduced motion, light/dark
contrast and exact API freshness/class labels in a real browser. Those are required
checks, not results claimed by this document. CV-T10/CV-T14/CV-T15 must complete
with the console process absent; no UI click is a proving-scenario gate.
