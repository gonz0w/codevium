# Local kernel contract proposal

These are semantic design inputs from R01, R02, R05 and R06. They are not a
published wire API. R07 defines transport/identity and R13 admits the M2 design.

## Source and changes

| Object | Required identity and fields |
|---|---|
| Blob | Hash algorithm/domain version and exact content bytes. |
| Tree | Canonical paths, declared kind/mode and blob references; explicit empty directories. |
| Change | Stable opaque identity, objective/intent and immutable revision lineage. |
| Revision | Tree identity, change identity, parent/dependency revisions and schema version. |
| Candidate view | Explicit revision composition and the base/dependency versions used to derive it. |

Hash canonical content with type/schema domain separation. File contents are
bytes, not normalized text. Metadata affecting materialization belongs to tree
identity. Revision identity includes causal input; the stable change ID survives
revision changes. Record conflicts rather than silently choosing a side.

Whole-path preimage edits are the initial conservative edit contract. R04 selects
composition and invalidation semantics; no patch algebra or semantic merge is
implied. R03 selects storage, atomic metadata updates, reachability and restore.

## Objectives and authority

The normal path is proposed → ready → running → validating → deploying → observing
→ complete. Repair returns to running. Unknown effects enter reconciliation;
insufficient authority or contradictory requirements produce a durable blocked
reason. Cancel requests stop new dispatch, then reconcile already dispatched work
before declaring cancellation complete. Complete/cancelled are terminal outcomes.

A charter binds authenticated subject/delegation, resource scope, capabilities,
policy version, governing contract identity, budgets, validity and revocation.
A plan/effect authorization binds exact parameters and revision preconditions.
The executor derives cost reservations from an authoritative quote or operation
class; it never trusts an agent-supplied lower price.

Reservations have stable identities tied to logical effects. Dispatch rechecks
current authority, contract/policy identity, ownership epoch and plan/effect
preconditions. Refund only an unstarted reservation or a reconciled effect with
an admitted accounting outcome. Worker replacement must transfer recovery
ownership without silently resetting operation identity, spend or retry limits.
Transactional transfer and concurrent budget accounting are R03 design work.

Candidates may add tests, but cannot alter the governing acceptance oracle through
ordinary coding authority. Oracle/policy changes are separate capabilities.
R04/R08 define independent evidence guards on lifecycle transitions. Routine
progress contains no human approval state.

## Operations and worker ownership

Persist intent before dispatch; record each attempt and its worker epoch; store
provider receipts/resource bindings before accepting completion. The operation
ID is stable across attempts and worker replacement. Its identity scope includes
provider/account/region or other provider-defined deduplication domain. Bind the
ID to the exact parameter digest and the provider's retention guarantees.

Leases have owner, epoch and deadline; expiration denies new work, and replacement
advances the epoch. Time/lease authority and persistence are centralized in the
M2 scope. Do not infer distributed clock safety from the logical-clock fixture.

An expired local lease cannot cancel an in-flight remote write. Prefer external
fencing plus idempotency where the provider supports both. For weaker providers,
qualify serialized execution and unique observation strategies individually;
unresolvable ambiguity remains blocked. Persist enough context for an autonomous
alternative or later reconciliation without making human intervention mandatory.

States distinguish planned intent, dispatched/unknown, observed effect, recorded
receipt, reconciled completion and blocked recovery. Cancellation or timeouts do
not establish that no resource exists. Retries/deadlines have bounded, durable
accounting even when the worker is replaced. R13 fixes the exact transition schema.

## Resources and plans

Desired resources declare logical identity, owner/scope, kind/schema, typed
properties and dependencies. Values distinguish known, unknown and secret
reference; resolving a secret is a scoped execution capability. Observations
carry provider ID, ownership, generation/freshness, readiness and uncertainty.

Capabilities declare supported operations, schema/version, observation semantics,
idempotency scope/retention, fencing, cost, credential needs and recovery options.
Import/adoption is explicit and separately authorized; a matching name alone is
insufficient proof of ownership.

A plan binds desired revisions, observed preconditions, capability content,
authority/policy and ordered effects. It is immutable and its accepted identity
is bound into effect authorization. Agents cannot authorize changes by editing a
saved plan. Revalidate relevant preconditions and authority before every external
effect, and preserve expected results from earlier effects in the same plan.

Replacement retains old ID, new ID, readiness, current binding and cleanup phase.
Switch only after the required readiness evidence; retain the old-resource
retirement record until absence is observed. Unknown outcomes, failed retirement,
and changed desired state remain explicit reconciliation work. External effects
and source acceptance are distinct transaction boundaries.

The first model is typed data with a versioned schema. A DSL and SDK are optional
authoring frontends producing this model. The actual wire format, secret store,
provider protocol and metadata engine remain open until their research is admitted.
