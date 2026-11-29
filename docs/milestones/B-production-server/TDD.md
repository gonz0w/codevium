# Production server test design

Status: Admitted for implementation, B01, October 18, 2026. The adjacent `budgets.json` freezes the
candidate production workload before its measurement. Admission does not mark
any of these product gates passing. B01's direct-SQL lab is supporting mechanism
evidence only; B02 must execute real authenticated API and worker paths.

The current additive/stricter implementation revision is bound by the
[October 29 amendment](admission.json); the complete [original admission](admissions/2026-10-18.json)
and all executed inputs/results remain unchanged. This is implementation
admission, not a new passing native result.

| Test | Requirement | Independent acceptance oracle |
|---|---|---|
| BS-T01 | BS-01/02 | Two API processes use current mTLS identities and non-owner DB credentials. Cross-project reads/writes/receipt IDs/blob references and missing/pooled tenant scope deny. Concurrent revocation/rotation orders correctly; historical replay cannot bypass current authority. Authentication completion rechecks fresh DB time after authorization locks: expire a client/intermediate/root or project charter while blocked and require denial before a transaction is handed to the operation. Scripted certificate/clock tests are source regressions; actual blocked-transaction/native checks remain required. |
| BS-T02 | BS-02/04 | Hold project A's state while B durably commits within 1 s. Concurrent same-key/same-body requests return one receipt/effect; changed body rejects. Blackhole server-confirmed COMMIT acknowledgment, kill before COMMIT, then independently count rows and resolve by the same key. |
| BS-T03 | BS-03/06 | Independently compute canonical source/tree/revision identities from actual bytes. Test same-base contention, causal dependencies, canonicality, maximum sizes, post-publication corruption, unauthorized IDs and content/FK/receipt rollback. Accepted source cannot be overwritten by proposals. |
| BS-T04 | BS-05 | Two or more actual worker processes contend for persisted jobs. Lock one project/job; others continue. Kill a claimant at every durable boundary. Reclaim by DB-clock lease and increment epoch; stale heartbeat/result/provider attempt cannot succeed. Eligible projects cannot starve under the hot-project workload. |
| BS-T05 | BS-06/08 | Read/hash maximum 32-MiB incompressible content, reject +1 and quota overflow, enforce aggregate byte budgets. No JSON/base64 materialization or sort of full binary contents. Retention cannot remove live or uncertain references. Restore must preserve fresh byte hashes and all logical references. |
| BS-T06 | BS-07 | Real Go build plus independent HTTP oracle, signed exact-input evidence; deny self-attestation, tampering, stale policy/dependencies/claims and replay into another project. Acceptance and operation intent either both commit or neither. Count verified promotions separately from source publications. |
| BS-T07 | BS-05/07/08 | Real worker replacement/cancellation and qualified provider boundary: stable operation identity, resource fence, actual inventory/receipt reconciliation and honest partial/unknown/cleanup outcomes. Synthetic adapters remain explicitly labeled and cannot qualify a real provider. |
| BS-T08 | BS-08/10 | DB/client/API/worker process termination during load, with zero acknowledged-commit loss. Independently export a consistent metadata/content backup outside the primary failure domain; restore into a new instance, current security and external fences reconcile before activation. Measure recovery time and backup age. |
| BS-T09 | BS-09 | CV-T17: frozen sustained/burst workload over actual APIs, source/history and artifacts, multiple API/worker processes, independent durable counts, per-project fairness and classified overload. Record latency from scheduled arrival through durable response, including queue/pool wait and all retries. |
| BS-T10 | BS-10 | Recorded install/upgrade/rollback/backup/rotation procedure on each claimed OS/architecture, migration version/fence refusal, fresh dependency/advisory scan and actual platform/provider matrix. A cross-build is insufficient. |

## Frozen production capacity procedure

The exact fixture, route/byte mix, lease scheduling, independent oracle and queue
semantics are normative in [workload.md](workload.md) and [budgets.json](budgets.json).
Create 200 authorized repositories and 2,000 distinct clients with live owned tasks.
The 1,800-second window schedules 500 agent HTTP requests/s, including the required
200 heartbeats/s. Request intervals are independently phased; the four-second
aggregate mean is not a uniform think time. Report all route/byte counts, lag,
incomplete requests, denials, conflicts and retries from scheduled arrival.

Half of payload writes target ten hot projects, with 16 same-base contenders in
fault phases. Heartbeats stay with each agent's owning project. Repeat 1,000/s
bursts for 30 seconds every 300 seconds; account for worker/control and binary
source/artifact traffic separately without excluding their resource/latency cost.
Clear API backlog within 60 seconds. Fair scheduling is bounded by 200 dispatch
opportunities and one second with a free matching slot/no prior eligible backlog;
admitted executor queue wait/drain is at most 400 seconds, with 400 global and
100/project queue caps. First qualify >=1.25 actual build jobs/s spare service
capacity. Do not promise 200 build starts in ten seconds on a one-build/s service.

The candidate 4-vCPU/8-GiB PostgreSQL primary, two APIs, four worker controllers and
16-vCPU execution capacity have not been provisioned or qualified. The small B01
VM cannot pass this gate. No paid resource or sibling deployment is authorized.
Observe CPU/RSS, IO/WAL/disk, query/queue/pool wait, security recovery debt and
execution/model cost, and preserve every failed attempt.

The draft per-project content quota is 512 MiB: a hot project can retain about
90 distinct 4-MiB delivery artifacts plus source/history during this window.
The earlier 256-MiB draft would exhaust before the full hot-project trial. This
planning correction precedes production measurement and does not change the
B01 lab's 256-MiB owned-data cap or any existing M2 gate.

Concurrently drive one actual Go-build/independent-HTTP-validation promotion per
second and one synthetic observed delivery per second, with distinct 4-MiB
artifacts and retained input/evidence/intent lineage. Count attempted and completed
builds, successful evidence, governing acceptance, intent commits and observations
separately. Do not relabel synthetic delivery as real FWS/cloud support. Real
provider, isolated native BSD execution and self-hosting gates remain in the
canonical dependent issues. Qualification must retain failures rather than lower
these rates to fit the available machine.

Inject API and worker death, connection loss and database restart under traffic.
Measure the relevant RTO from loss to correct durable progress; a readiness ping
alone cannot pass recovery. Recover receipts/claims with exact original identities,
verify no duplicate acceptance/effect and no stale success, and retain all unknown
outcomes and cleanup debt. After an independently protected backup, restore a new
instance, compare canonical rows and fresh content hashes, apply current security
and fences, then resume clients. Explicitly restore a pre-revocation backup into a fresh
anchor: deny requests until current signed witness/floor and provider fences are
installed, and keep the revoked identity denied afterward. Inject witness-publication
and activation failure; pending operations must survive process replacement and
replay without rollback or duplicate authority. Test persistent TLS connections
across root revocation, exact request replay after original expiry/incarnation
change, and unknown receipt queries while another request is in flight. Off-host backup RPO is at most 300 seconds and
restore RTO at most 600 seconds; same-cluster dump/restore does not qualify that.

## Existing evidence and test reuse

Reuse K01 canonical identity/path/object corruption contracts, K02 certificate,
receipt, stale ownership, revocation and process replacement contracts, K03 typed
plan/effect/incarnation/partial-failure oracles, and K04 independent execution,
signed predicate, exact composition and atomic acceptance/intent contracts. Port
the assertions onto real PostgreSQL and server processes, not SQLite mocks. Keep
existing M2 tests/evidence intact, including K05's unqualified governed throughput
and retained observer failures. Their mechanism-specific mutex, local trust journal,
file lock, single connection and fixture timing are not production assumptions.

Evidence binds executable inputs, compiler/modules/image/schema, exact topology,
fixture/observer configuration, outcomes and all failed attempts. A candidate can
be admitted for implementation while these product tests remain unpassed. No
full production or scale claim follows from the B01 metadata result.

## First-work implementation increment

The owner-approved [frozen first-work contract](first-workflow.md) is traced to
BS-T01/02/03/04/08. `internal/server/workflow_test.go` exercises the actual staged
transaction functions through the existing pgx boundary: atomic controller
creation and quota/queue/ID rollback, nested exact payload fields, durable receipt
recovery, claim capacity and owner fencing, context-only checkpoints, task-backed
private publication, verified revision retrieval and checkpoint recovery through
a new API object. `command_assembly_test.go` also caps heartbeat at the narrowed
checkpoint deadline; the opt-in native heartbeat fixture now supplies a real
immutable checkpoint rather than a NULL checkpoint.

These are source/ordering regressions. Scripted rows do not qualify SQL/RLS,
concurrency, database durability, process restart, mTLS or COMMIT ambiguity.
The actual two-API PostgreSQL/fault/native acceptance for the new first-work
inputs remains NOT RUN, and the public dispatcher stays heartbeat-only. No
existing native result, failed attempt, capacity budget or BS gate is replaced.

`chain_expiry_test.go` supplies the bounded BS-T01 B03 operation-wait regressions
using literal authenticated session deadlines and scripted pgx clocks, without
creating certificates, keys, connections or services. Its oracle rejects exactly
at the selected-chain deadline and just after it, permits just before it, and
fails closed on absent lifetime. Create/claim/checkpoint/revision/content/heartbeat
checks inspect the exact final SQL timestamp argument and rejection/rollback;
claim and renewal leases retain every narrower existing bound. Task/revision
inspection, raw content reads and committed/unknown receipt queries expose no
body or commit after expiry. Read corruption, clock failure, expiry and ambiguous
commit release content reservations. Exact historical replay retains original
request/body/incarnation semantics under current authority.

The affected worker negative scripts now expect missing/expired chain authority
to reject before object reads. These are source regressions, not native evidence.
Actual PostgreSQL/RLS/mTLS operation waits, restart and COMMIT-loss acceptance for
these changed inputs remain NOT RUN; retained fixture evidence is not rebound.
The Discovery BS-01 source continuation is covered separately in
`discovery_expiry_test.go`: fresh DB time follows complete row consumption/close;
selected-chain and every page/lookahead charter deadline are checked immediately
before, at and after expiry. Missing chain lifetime denies even
an empty page, while a live empty page needs no project charter. Whole-response
denial exposes no names/cursor; valid ordering, limit+1 cursor, actor/membership/
RLS query and parser stay unchanged. Query/scan/iteration/policy/clock/commit
failures return no page and release rows/transaction. All selected tests use inert
literal sessions/policies and no key/certificate/credential helper. These source
checks do not qualify actual PostgreSQL/RLS/mTLS/recovery waits, full BS-01 or
native acceptance, or relax publication/activation gates.

The explicit nonproduction local Mac POC source adds inert startup/HTTP/parser
checks in `cmd/codevium-server/local_poc_test.go` and
`internal/server/local_poc_test.go`. They cover exact Darwin/arm64 and literal
loopback/private-DB scope, fixed 300-second or earlier parent lifetime/cancellation,
scope rejection before separate TLS files/DB/listener, exactly six first-work
actions with existing envelope normalization, rejection of worker/provider/Admin
actions before DB, unchanged default heartbeat-only dispatch and existing HTTP
protocol/request-deadline guards. Inert config inputs have empty credential fields;
HTTP recorder inputs contain only a nil peer placeholder, never actual certificate
material. No credential helper, listener, service or database runs in these tests.
The executable reads private config to learn scope; the tests do not claim its
inline DB password field was unread. Local POC runtime, native/C01 and full
production acceptance remain NOT RUN/held and require their existing gates.

The focused actual case is now implemented in
`internal/server/workflow_integration_test.go` and selected only by the separately
admitted `--first-workflow` option of the existing driver. It exercises actual
PostgreSQL/RLS, mTLS, concurrent claims, ambiguous COMMIT, pre-COMMIT process death,
restart and different-principal resume; see the frozen first-work contract above.
Its execution remains NOT RUN. The test-only child uses the same HTTP router;
production command activation remains held. Omitted-scope RLS is checked only
after independently counted durable task creation, with an authenticated scoped
positive control and a post-COMMIT unscoped pool check.

The admitted fresh-install/recovery boundary now has
[private prepare/stage/finish/inspect source](../../implementation/fresh-install.md).
Portable tests cover signed authority/role separation, complete imported
projections, actual temporary-directory witness publication/readback, conditional
activation and exact read-only COMMIT-loss inspection after expiry. The actual
PostgreSQL driver consumes that code and retains native imported-key tampering
and backend-confirmed activation-COMMIT loss cases. Those cases remain NOT RUN;
local fsync tests do not qualify independent storage, BSD installation or BS-T10.

The production content client traces BS-T01/02/03 discovery, actor-scoped receipt
recovery and hash-verified binary retrieval to `internal/serverclient/client_test.go`
and the existing real-API integration case. Portable synthetic transport tests
reject credential redirects, unauthorized framing, ambiguous receipt shapes and
corrupt bytes before exposure. The actual integration case is NOT RUN.

BS-T03/04/06 upload-client regressions bind actual bytes, original request identity,
incarnation and deadline, reject nonregular/oversized file input and preserve an
unverified dispatched result as unresolved without resubmission. Historical replay
keeps current activation separate. The existing actual driver now also executes
client upload, same-key receipt lookup and verified read-back of existing bytes,
without changing the independent workflow quota oracle. That case remains NOT RUN.

Future exact-input capture now consistently includes wire, installer and client
sources in the existing driver, guardian binding and native comparison. Earlier
executed input inventories remain unchanged. Adding those dependencies strengthens
the required source comparison; no old native result qualifies the new closure.

The offline production preparation path traces BS-T03/04/06 to actual native
objects: a Go service and brief/research/decision/acceptance files, parent-linked
updates, full parent read preimages and the existing server revision verifier.
Tests reject parent substitution/malformed metadata, output overlap/adoption and
allocated-directory replacement. SnapshotServer applies production bounds before
allocation; local Snapshot limits remain unchanged. This adds no command route,
SQL schema, source execution or native acceptance claim.

The owner-approved [N01 Go-service source slice](../N01-go-worker/TDD.md) is staged
separately from production activation. Future driver/guardian/source comparison
now bind its worker, guest entry and exact service example (including go.mod and
project records). The PostgreSQL lane compiles the guest entry for input capture
only and never transfers/executes it; this cannot qualify bhyve or N01. Earlier
executed inventories remain unchanged. Actual DB-time worker authority, durable
custody, containment and independently protected result acceptance remain required.

N02's private worker artifact increment is exercised by `TestWorkerCustody*`:
runner/root-build-task/source/policy fencing, actual blob/quota/request SQL and
original receipts, post-wait deadline checks, lost-COMMIT uncertainty, signed
initializer action validation and current verified-chain expiry on worker receipt
GET. These scripted tests do not qualify actual PostgreSQL/RLS, fsync/durability,
mTLS, concurrent quota/replay or native custody. The public command route and
host Boundary remain inactive; no new principal/grant/issuer is installed.

The N02 continuation additionally tests runner root-build/validate claim,
checkpoint, heartbeat and original receipt recovery through those existing
transactions (`internal/server/worker_claim_test.go`). Worker class/role/source,
version/epoch/lease and chain boundaries are checked without changing agent
publication or the existing SQL schema. A renewed current lease does not rewrite
the original Job digest. Concrete facility allocation/result/retirement authority
is still absent; no task claim or expiry releases native capacity.

N02 allocation source traces to the [admitted finite contract](../N01-go-worker/allocation.md)
and its intercepted transaction/DDL/old-format tests. Format2 does not rebaseline
any native/schema/research evidence; current native equality remains mandatory.

N02 creation/dispatch/reconciliation source additionally traces to
`../N01-go-worker/dispatch.md` and its focused enqueue, claim/source preparation,
separate worker-role connection and original allocation inspection tests. These
use the same parser/SQL/authority paths, without activating routes or opening a
database connection. Native role/RLS/mTLS/restart and exact-input qualification
remain mandatory; this continuation does not rerun the known equality failure.

## BS-T10 principal handoff source continuation

The approved [external-signer handoff](../../implementation/principal-admin-handoff.md)
is exercised by `internal/server/admin_handoff_test.go`, the principal Admin SDK
tests and `cmd/codevium-admin/main_test.go`. Inert checks cover strict request and
response identity, public signature pins, current controller capabilities,
exclusive authority ordering, durable pending/unknown COMMIT boundaries,
same-operation replay after request expiry, conditional principal/key projection,
unchanged incarnation, framing limits and private retained output. Retained public
fixtures use a fixed historical clock; no test signs a new witness, generates a
key or creates credentials. Scripted authorized SQL phase tests do not establish
a valid signed successor or actual PostgreSQL/RLS/mTLS ordering.

The required runtime case must stage an authorized rotation, retain pending debt
across Admin replacement, publish an independently signed exact successor,
reconcile witness/SQL ambiguity and deny the old certificate on an existing
connection while the new binding retains its memberships. It must also cover
expired/stale/changed-body/controller rejection, publication failure and current
issuer/floor/storage verification without resetting unknown outcomes. Those
assembled checks remain NOT RUN. No BS-T10, off-host recovery, native capacity or
production acceptance follows from the focused source tests.

## BS-T10 typed project creation source continuation

The separately selected [project-creation batch](https://github.com/gonz0w/codevium/issues/51#issuecomment-6548221617)
implements the already admitted `codevium.admin.project-create/v1` contract, not
project-authority updates, root management or a new identity mechanism. It reuses
the separate Admin connection/authority/witness path. The public API and local
POC gain no Admin route or credential. The API receives only existing public
principal bindings and never receives the recovery signing key.

Before implementation, the source expectations are:

- Current `server:projects:create` plus recovery authority and the controller's
  standing charter bound project actions, quota, total count and deadlines.
  Possessing principal-management authority alone cannot create a project, and
  possessing project-creation authority cannot manage a principal.
- Strict canonical body, exact source profile, bounded/sorted membership actions,
  unique members and current nonrevoked principal/credential epochs are required.
  Project collisions return no existing project details. The request cannot
  supply a registry, active-queue limit, principal credential or larger ceiling.
- Pending work binds the original route/controller/body/epoch before returning
  an unsigned plan. Only the independently signed and durably published exact
  successor permits activation. Expired exact replay can reconcile the original
  operation; changed-body reuse rejects, and unknown COMMIT never becomes success.
- Fresh authority checks after waits precede final effects. Project, immutable
  charter, quota/queue state, memberships and public-key projections activate with
  the signed authority head and original receipt in one transaction. Unmentioned
  projects, operational usage, work ownership and resource incarnation are not reset.
- The SDK and existing saved-request CLI dispatch one exact retained body, validate
  its result identity and retain uncertainty. No implicit retry, ID/deadline
  generation, signing or credential provisioning is added.

Focused `TestProjectAdmin*` tests use fixed public fixtures, scripted pgx
transactions, request recorders and mock transports. They generate no keys or
certificates and bind no listener. They establish source behavior only. Actual
PostgreSQL/RLS/mTLS concurrent creation/collision/quota, external witness/restart,
lost-COMMIT and post-wait authority ordering remain required and **NOT RUN** for
this changed source. Prior principal/workflow/restore evidence remains historical
for its exact inputs; this continuation does not refresh or replace it.

## BS-T10 scoped project-authority source continuation

The [next selected source batch](https://github.com/gonz0w/codevium/issues/51#issuecomment-6548454803)
implements only the already specified typed project-authority route. Source
expectations are fixed before implementation:

- Current target-project `project:authority`, controller class/recovery authority,
  trusted certificate and standing delegation ceilings are required. A grant in
  another project, project-create capability or an agent's body claim cannot
  authorize the operation. Request target is the canonical route only.
- Exact expected security/project versions and membership/credential epochs
  reject stale updates. Omitted members stay unchanged; named revoked entries
  retain history, empty action arrays grant nothing, and no-op updates reject.
  Granting access cannot revive a revoked/expired principal or exceed the resulting
  charter/standing ceiling. Narrowing requires explicit patches for retained
  nonrevoked grants where necessary; revoked history remains non-authorizing.
- A changed membership advances its epoch once. Project version advances once
  per effective operation; a charter/quota change advances policy epoch once.
  Counter exhaustion rejects rather than wrapping. Current used+reserved bytes
  constrain quota before staging and conditional activation, without resetting
  usage, queue/work, pending effects or resource incarnation.
- The same external-witness, immutable pending body, route/controller identity,
  expired exact replay and unknown-COMMIT semantics apply. Conditional authority,
  membership/key and quota writes, signed projection and original receipt share
  one activation transaction. Post-wait authority is checked before effects.
- The SDK and CLI require an explicit target for this schema, reject target flags
  for other operations and never invent an ID, target, retry or signature.

`TestProjectAuthority*` checks use only existing static public fixtures, fixed
time, scripted transactions and mock transports. Actual PostgreSQL/RLS/mTLS,
concurrent authority/quota changes, signed successor/restart and physical
qualification are **NOT RUN** for this new source. Earlier component passes do
not cover it. No real project, permission, credential or service changes occur.

## Focused Mac project Admin component case — NOT RUN

`TestPostgresProjectAdminAPI` is the bounded next runtime case for the newly
implemented create/update behavior. It reuses the existing PostgreSQL ownership,
fresh installation, real API/Admin children, external witness publication,
backend-confirmed lost-COMMIT bridge, child retirement and RSS observation paths.
It does not substitute another run of the old source-handoff/principal-rotation
demonstration for new project assertions. Existing cases remain unchanged.

The intended observations are durable pending creation with no premature project,
Admin replacement and expired original-body recovery, exact new project/charter/
quota/membership/key state and discovery/content isolation; current quota rejection
including reservations; stale/cross-project/changed-body rejection without writes;
an externally signed combined charter/quota/membership update; original receipt
recovery after backend-confirmed activation COMMIT loss; current denial of a revoked
established client, preserved unmentioned peer access, and persisted state after
an owned ordinary API restart. Private fixture permissions and keys are never
production authority or candidate-issued acceptance.

The Mac runner retains its existing 300-second profile and explicit component
limits. Its selected case must be closed and bound into the exact descriptor;
an arbitrary test/command override is not permitted. Source preparation, inert
selector tests and compilation create no fixture or credential. Running the real
case requires the complete reviewed effects approval before any creation.

A pass would establish only the named functional Admin/SQL/mTLS/recovery component
assertions on that exact Mac source/runtime. It would not pass full BS-T01..10,
read-API resource/source qualification, native containment/capacity, N02/bhyve,
off-host recovery, production activation or release. Historical failures remain
unchanged and all unexecuted gates stay open.
