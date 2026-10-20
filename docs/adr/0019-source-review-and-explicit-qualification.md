# Source review and explicit native qualification

Status: Accepted design direction and finite local source implementation,
October 20, 2026. C01 / [issue 56](https://github.com/gonz0w/codevium/issues/56).

The owner approved separating source review/portable tests from explicitly
scheduled native qualification, keeping applicable native checks mandatory for
merge/release. This admits this local source/design increment. It does not admit
publication, CI permission/protection/live security changes, native execution,
image preparation, credential provisioning or consumed ownership reuse.

## Decision and implemented boundary

Candidate data inspection, portable execution and native qualification have
distinct results. Only an independently admitted immutable verifier processes
candidate data. Portable tests execute candidate code inside a separately
bounded environment. Native scheduling requires exact inputs and action-time
authority; source changes and classifiers cannot dispatch it.

`tools/source_review.py` reads exact base/head objects without checkout, filters,
hooks, textconv, candidate imports or executable candidate policy. It pins its
entry/helper bundle, trusted checker, Python and Git against caller-held admitted
digests. That caller and repository object store must already be trusted; matching
digests does not establish protected-controller trust or verified remote ownership.

Full two-tree inventories preserve additions, deletions and mode changes; rename
is delete/add. Unsupported modes, unsafe/excluded paths, case/prefix collisions,
malformed/truncated objects and resource overflows fail. Files are materialized
as non-executable regular data in an exclusive private temporary snapshot. The
trusted checker runs under isolated Python outside that snapshot. Its
`--snapshot-root` mode invokes no Git and confines local Markdown links to the
snapshot, so host files cannot supply missing candidate dependencies.

V1 emits only `candidate_data_checks=PASS` or failure. Overall source review,
portable and native results remain `NOT_RUN`; merge eligibility remains false.
It grants no native exemptions, including for explanatory documents. It does not
implement or claim signatures/DCO, full secret/advisory scans, production evidence
validation, independent review or authenticated status provenance. Missing
obligations are explicit in its inert lane plan.

`tools/qualification_plan.py` separates portable command descriptions from an
inert native request bound to base/head/tree and verifier/tool identities. The
request names exact execution-packet and authority-receipt digests and a canonical
UTC start/expiry. Syntax validation authenticates neither authority nor original
custody and always returns `dispatch_allowed=false`, `status=NOT_RUN`,
`merge_eligible=false`. No dispatcher, automation, evidence acceptance endpoint
or passing native-status emitter is implemented.

## Preserved gates and platform scope

Workflow/events/permissions/runner/cache/bootstrap, Makefile and protections remain
unchanged. `repo-hygiene` still means the complete current lane; `pr-title`, `dco`,
signed canonical history, independent review and exact-candidate checks remain.
An exit-zero data inspector is not a passing required status.

Mac research/client/execution-agent and Linux/PostgreSQL assertions and evidence
remain scoped to their original inputs. They do not qualify FreeBSD/OpenBSD.
BSD component functionality and resource results remain separate from full
BS-T01..10/CV-T17, production capacity, providers/execution and independent recovery.
No numeric budget, failure history or OPEN/UNKNOWN custody obligation changes.

The platform design in [PR55](https://github.com/gonz0w/codevium/pull/55) remains
separate. This decision permits preparation/review of separation before BSD
qualification; it grants no live CI/profile transition or native run. The
[migration contract](../engineering/source-review-migration.md) records remaining
action-time decisions. No routine product human approval stage is added.

## Evidence and revisit

Adversarial cases cover candidate checker/workflow/import traps, Git replacement,
host-link escape, unsupported modes, full-diff deletion/rename/mode changes,
collisions/bounds, mismatched identities, malformed contracts, expired schedules
and forged native statuses. They establish this finite data boundary, not OS
containment, issuer authenticity, native cleanup or support.

Revisit when a protected controller and enforceable result issuer are available,
or a real packet needs broader inputs. Review any future exemption or automatic
execution explicitly; neither follows incidentally from this increment.
