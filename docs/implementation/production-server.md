# Production control server: durable source content and receipts

B02, October 18, 2026. The [admitted production packet](../milestones/B-production-server/admission.md)
and [ADR 0017](../adr/0017-production-server-contracts.md) govern implementation.
`cmd/codevium-server` is a direct Go/pgx/PostgreSQL binary. Its linked runtime does
not include the historical SQLite store. It currently implements:

- `GET /v1/projects`: current authorized project/charter discovery and bounded
  cursor pagination, with explicit own-membership/current-charter RLS policies.
- `GET /v1/projects/{project}/content/{digest}`: current project/charter authority,
  canonical blob hash verification before exposure, bounded binary output and
  aggregate count/byte admission, including canceled-client reclamation.
- `PUT /v1/projects/{project}/content/{digest}`: bounded raw binary publication
  with current `content:write`, verified actual bytes, durable actor-scoped request
  key and atomic content/quota/response commit. Equal content adds no quota charge.
- `GET /v1/projects/{project}/receipts/{request}`: originating principal and current
  stored-action authority; original committed response/status, or explicit unknown.
- `POST /v1/projects/{project}/commands`: the [first-work route](#first-work-workflow)
  supports objective creation, claim, heartbeat, checkpoint, task-bound revision
  publication and inspection. Worker enqueue and pilot governance remain private.

All supported routes require real TLS 1.3 client certificates and current DB identity/root state
on every supported request, including persistent connections. Ordinary process
restart retains shared authority. A mismatched fresh installer nonce denies
requests. Pooled transactions use shared authority locks and transaction-local
certificate-derived actor/project scope; a held project does not lock unrelated
projects. Immutable content, source identities and honest denials remain required.

The source follow-up for content publication guards receipt completion with fresh
database time after quota/content row waits. Both the new request expiry (including
its original 60-second ceiling) and current project-charter deadline must still
hold; a zero-row completion rejects and rolls back staged content, quota and
reservation. Exact content replay and committed/unknown receipt queries recheck
the charter after lookup, without reapplying historical request expiry or
incarnation. Scripted PostgreSQL-boundary regressions cover these guards and
unchanged lost-COMMIT classification. The [blocked publication checks](#blocked-publication-and-replay)
exercise actual PostgreSQL contention.

The BS-01 authentication follow-up reads fresh database time after the principal,
membership and charter lock waits, then re-verifies the client certificate and
its current chain and checks the project charter deadline before returning an
authenticated transaction. Leaf expiry at its exact deadline is rejected, as in
the principal binding check. Discovery refreshes certificate validity without
requiring a project charter. A failed clock read denies authentication. The
scripted transaction and disposable in-memory certificate regressions cover
these completion-time boundaries. The two-API lab also checks charter expiry
and membership restriction during actual waits. The [blocked publication checks](#blocked-publication-and-replay)
cover client leaf, intermediate and root expiry during membership, quota, receipt and read waits.
The full rotation matrix remains open.

The BS-01/BS-06 stored-upload receipt validator also checks the documented canonical
`{id,byte_length}` result, 64-hex content/incarnation identities and the original
0..32-MiB upload bound. A malformed stored result fails recovering before replay
or receipt-query exposure. Historical valid incarnations remain accepted as data;
current authorization is still checked separately. Pure corruption regressions
preserve the zero/max-size boundaries and reject absent, duplicate, unknown,
mistyped or out-of-bound result fields. These checks validate response shape, not
cryptographic authenticity or an independent reconstruction of a lost request.

The production source validator separately admits 1,024 files/4,096 entries,
1 MiB/file and 32 MiB materialized tree. Reused blobs count at every materialized
path. Path/case/mode/link/hash/canonicality guards are shared with the old validator;
M2's default 50-file limit and fixed execution allowlist stay unchanged. This
validator grants no execution capability.

## Local PR54 assembly: heartbeat and receipt compatibility

This candidate selects the reviewed heartbeat server source and unit/integration
test source from `c9d3ee7` alongside the private revision and content receipt fixes.
It does not import that branch's native harness changes or evidence summaries,
or the separate broad local-kernel/native-lifecycle work through `644c77c`.
Those lineages and their original evidence remain preserved independently.
Existing native reports qualify only their recorded inputs; this assembly has no
new PostgreSQL, native resource, BSD or full-production qualification. No existing
workflow, Makefile, native harness or required gate is changed by assembly.

Heartbeat keeps the admitted strict empty-payload envelope, project/principal
request identity, objective-before-task lock ordering, current owner/epoch,
uncancelled state and database-time lease/deadline predicates. Its task version
and checkpoint do not change. One shared authenticated `session.grant` supplies
the charter deadline to both heartbeat and revision/content code.

Receipt queries dispatch by stored action before checking its typed canonical
result: content `{id,byte_length}`, revision `{change_id,revision_id,tree_id}`, or
heartbeat `{task_id,owner_epoch,lease_until_unix}` plus a positive task version.
No action's valid result can substitute for another. Exact heartbeat replay
returns the original bytes only after a fresh database-time charter check; it
does not reapply the old request expiry, incarnation or task mutation conditions.
The private pgx transaction extraction exists to check this production path
without creating credentials, listeners or a database fixture.

`command_assembly_test.go` checks cross-action receipts, corrupt heartbeat data,
replay immediately before/at/after charter expiry, failed clock reads, unchanged
historical responses, current action-scoped receipt queries and ambiguous COMMIT.
The selected native integration test source is retained for future qualification;
portable execution does not exercise it or establish SQL/RLS/TLS behavior.

## Private revision transaction increment

`internal/server/revision_publication.go` adds a reusable authenticated PostgreSQL
transaction for `publish-revision`. It is deliberately not connected to HTTP:
the public command parser accepts only heartbeat and still returns 405 for
`publish-revision` and every other command. This is B02/#51 source implementation, not a passing
BS-T01/02/03 gate or a completed server publication capability.

The component reuses current certificate/anchor/principal/membership/charter
authentication and retains the current principal class and project charter.
The actor/project request digest binds POST, the normalized project route and
the complete strict command. An exact committed receipt returns before new
expiry, incarnation, objective, task or content-allocation preconditions. New
publication locks the objective's accepted base and, where present, the task's
source/version/owner/epoch/DB-clock lease, cancellation lineage and narrowed
checkpoint grants. A controller without a task uses the objective version.
Project, objective and task grants bound every declared source read/write path.
For a new task publication, every leaf grant path must also remain within the
current project charter, including unused paths; an outdated wider checkpoint
does not silently become a valid narrower delegation. Exact replay still precedes
these new-mutation task preconditions.

Exact replay rechecks the current project charter's deadline against database
time after the duplicate reservation and receipt lookup, since a SQL wait can
outlive the time observed during authentication. Expired authority denies the
historical response; unavailable database time fails unavailable. This does not
recheck the original request expiry, incarnation or task state. Portable scripted
transaction coverage includes the instant before, at and after charter expiry,
clock failure and preservation of the exact old response. Actual contended SQL
and native qualification remain required before public command activation.

All blob/tree/parent/dependency/change lookups carry explicit project predicates;
revision references additionally belong to this objective. Actual bounded bytes
are hashed and canonical source/preimage semantics are checked. Parent and current
content are verified in separate stages, explicitly clearing each owned content
map before the next stage. Each tree keeps the admitted 1,024-file/4,096-entry,
1 MiB/file and 32 MiB materialized limits; the local 50-file profile is unchanged.
One existing 32 MiB/eightfold aggregate reservation serializes this private
publication's content processing per API. Canonical manifest/dependency/parent
metadata is bounded independently. Driver-copy/GC/RSS behavior and throughput
still require real PostgreSQL measurement; these source bounds do not claim the
512 MiB RSS gate passed. Lineage metadata work is bounded at 4,096 nodes and by
the five-second operation deadline; exhaustion fails unavailable rather than
silently treating a partial ancestry as authorized.

Immutable change/tree/entry/revision/dependency writes, new stored tree/revision
byte charges and the complete response share one transaction. Existing publication targets
must match their actual bytes, normalized entries and dependency edges, and add
no repeated charge. An existing change cannot acquire another objective or
intent. DB-time request/authority validity is checked again after all row waits
before completing the receipt. Errors roll back; a COMMIT transport failure
returns `unresolved-request` without retrying under a new identity. Receipt-query
validation recognizes this action while retaining current originating-action
authority and actor/project scope.

Publication changes no accepted source, task completion or provider state.
The existing K01/K02 parent/base semantics permit a new change to parent an
accepted revision from another change. No new change-head version field or
mutable `change_heads` semantics are invented by this slice.

`revision_preparation_test.go` uses literal canonical bytes and independent
SHA-256 domain preimages. `revision_publication_test.go` scripts the actual pgx
transaction boundary to check ordering, scope, replay, stale/cancelled claims,
path restrictions, corruption, quota, post-wait expiry and ambiguous COMMIT.
Its maximum-tree driver generates 32 distinct 1 MiB objects for each stage without
retaining a 64 MiB caller input map. No mock establishes SQL syntax/constraints,
RLS, actual mTLS/revocation ordering, multi-replica contention or crash recovery.
Those exact authenticated PostgreSQL tests are required before enabling the
public command route. No new native campaign is run by this source increment.

## Bootstrap and configuration boundary

This slice expects an installer-initialized PostgreSQL authority; the production
installer, complete security witness/controller and activation workflow are not
implemented. The API never creates roles, migrates schema, imports old SQLite or
activates a restore. The embedded DDL must byte-match the exact admitted/executed
schema. Command actions other than heartbeat, Admin and worker routes remain explicitly unsupported. Binary content
publication cannot publish or accept a revision, validate code or deploy an outcome.

Start the binary with `codevium-server --config PRIVATE_FILE`. The strict JSON
configuration has exactly `activation_nonce`, `database`, `listen`, `schema`,
`server_certificate`, `server_key`; schema is `codevium.server-config/v1`.
The database object has exactly `database`, `host`, `password`, `port`, `root_ca`,
`server_name`, `user`. Root CA is base64-encoded PEM bytes; the runtime user must
be `codevium_api`. Explicit verified CA/name TLS and SCRAM authentication are
mandatory; there is no plaintext/insecure option or fallback. Nonempty ambient
`PG*` environment settings reject before driver parsing, instead of inheriting a
service/passfile or modifying shared process environment. Role checks refuse
owners, superusers, role/database creators, BYPASSRLS and schema-creation rights.

Configuration/certificate/key files are regular private files owned by the process
user. Keep credentials and keys outside tracked files/backups and off command-line
arguments. The nonce pins the independently initialized anchor; possession of a
portable application backup cannot set it. The server refuses newer/mismatched
schema/authority state during authentication. Transport has bounded headers,
handshake/read/write/request/SQL deadlines, 16 pooled DB connections, 128 admitted
requests and 16/project/API. Reserve eight times content size against 256 MiB per
API; a maximum 32-MiB object occupies the complete reservation. Network output
happens after the read transaction commits. Uploads authenticate before byte
allocation, release SQL locks during client input, then reauthenticate before the
publication transaction. The mutable project usage row is separate from authority
locks, so one project's write does not serialize other projects.

## Durable publication and recovery

Use `Content-Type: application/octet-stream`, known Content-Length 0..33,554,432
and exactly one each of `Codevium-Request-ID` (32-hex), `Codevium-Expires-Unix`
(canonical integer) and `Codevium-Incarnation` (64-hex). The request digest binds
method, normalized project/blob route, authenticated principal, request key,
expiry, incarnation, length and actual recomputed blob ID. Changed body or controls
under the same scoped key conflict. Malformed, oversized, unauthorized, canceled
and quota-rejected requests leave no completed receipt or partial publication.

An exact committed receipt resolves after current authorization and full body/hash
validation, before checking new-mutation expiry/incarnation. Original response
bytes/status remain unchanged; `Codevium-Replayed` identifies replay and
`Codevium-Incarnation` reports current authority. New mutations require current
incarnation and expiry within the next 60 database seconds. Retry only confirmed
transaction deadlock/serialization failures, at most three attempts within the
request deadline. A COMMIT error returns `503 unresolved-request`; use the same
key for receipt query or exact retry. Never infer rollback or invent a new key.
An unknown receipt says no committed receipt was observed; another transaction
may still be in flight. Current revocation can deny historical replay/query.

Receipt reservations, verified bytes, quota charges and original response commit
in one PostgreSQL transaction. Completed receipts and blobs are immutable under
the API role, and deferred constraints reject incomplete reservations. This slice
retains history; it does not introduce collection or remove uncertain references.

## Actual checks and remaining gates

`make server-contracts` builds pinned Linux ARM64 binaries, then executes them
inside the existing Podman VM against an exclusively UUID-labelled disposable
PostgreSQL 18.6 instance. It requires an available existing VM and never creates,
restarts, prunes or reconfigures one. It owns/cleans only its container, volume,
private directory and child process group. Credentials are generated privately.
The lab pins its image, caps setup/download/CPU/memory/connections/disk/time, and
retains exact sources, module/compiler/binary hashes, failures and cleanup under
ignored `.tools/server-contracts/`. `make verify` runs it after the native historical
product campaign so the two suites do not compete. The standing [source CI
workflow](../engineering/ci-activation.md) holds native product execution.

Both PostgreSQL contract modes require at least one successful disk observation
and reject any observation error or budget breach, including one reported during
observer shutdown. The driver waits for the observer before disposing of the lab.
If the observer is still running, the driver records failed acceptance and unknown
ownership, and retains the lab and its private recovery file.

The native test launches two actual API processes, verifies PostgreSQL CA/name
TLS and the non-owner login, tests current authorized pagination/expired-charter
filtering, foreign IDs and fresh binary hashes, and holds an actual SQL authority
row while another project progresses. Established connections deny revoked/
rotated certs and roots on subsequent requests. It injects an activation nonce
mismatch and source corruption, then kills/replaces an API without changing
incarnation. The actual 32-MiB incompressible PUT/read, byte-budget overload denial and
stalled upload/download cancellation/reclamation pass. Upload cancellation uses
an observed HTTP 100-continue boundary, then proves another SQL actor can lock
the charter while the client has stopped sending bytes. Blob identities use a
separate SHA-256 oracle rather than the product's helper.

Publication tests hold a real usage row, query unknown while two replicas are in
flight, durably write another project within one second, then independently count
one receipt/charge. They test changed body/control conflicts, same bytes/new key,
foreign project/principal receipts, current action/charter denial and quota rollback.
A lab-only PostgreSQL protocol bridge verifies TLS on both legs, withholds an actual
backend COMMIT/ReadyForQuery acknowledgment, and proves `unresolved-request` resolves
by the same key on another API. It never intercepts production traffic or stores
protocol frames/credentials. Killing an API at an independently observed pre-COMMIT
SQL wait leaves no acknowledged success; retry on the surviving API commits once.
Expired exact replay after an injected incarnation change preserves original bytes
and reports the current incarnation. These privileged lab changes do not establish
the unimplemented public Admin/restore workflow.

Kernel high-water RSS is required
for all three API process lifetimes and the control test; a missing/zero emitter
fails. Their conservative sum includes the replaced process, so it is an upper
bound rather than an instantaneous or steady-state usage claim. Database cgroup
memory/OOM events and final owned disk size are also checked.

Fixture seeding and authority fault injection use privileged SQL solely in the
owned lab; they do not prove a public security Admin controller. The content/receipt capability
has actual Linux ARM64 VM execution evidence, not general platform/provider or
production-image support. Mac race/unit checks and cross-builds do not broaden it.
The [retained implementation evidence](server-read-api/README.md) distinguishes
functional results from a rejected zero-RSS development record.

BS-T01/02/03/05/08/10 have these component checks; none is yet a complete integrated
production gate. Native revision/work publication,
objectives/workers/fair claims, full security controller/restore, independent
validation/atomic governing delivery and BS-T09/CV-T17's real 2,000-agent workload
remain B02 work on this same integration PR. Real providers, BSD/untrusted execution,
FWS and complete forge replacement keep their dependent gates. No capacity claim
or paid infrastructure follows from this bounded read fixture.

## First-work workflow

The [owner-approved contract](../milestones/B-production-server/first-workflow.md)
now connects controller-only atomic objective/explicit initial task creation to
root-agent claim, durable context checkpoint, private revision publication and
verified task/revision inspection. Queue slots, ready/active counters, immutable
policy/checkpoint bytes, quota and mutation receipts use the existing PostgreSQL
schema and transaction boundary. Reclaim advances the owner epoch; exact receipt
replay resolves the original request without repeating queue or quota effects.
Heartbeat validates the checkpoint lineage and cannot renew beyond its grant.

`workflow` handles the staged PostgreSQL fixture and the two explicit local
modes. They share one HTTP allowlist for first-work and pilot governance.
Worker enqueue remains internal even when its envelope is well formed.
The [merged B03 server](https://github.com/gonz0w/codevium/pull/83) uses the ordinary `codevium-server --config`
entry point. Its command route accepts create-objective for one root task
without a base, claim, checkpoint, task-bound publish-revision, task or
revision inspection and heartbeat. A proposal never advances the accepted
base. There is no new server switch. Discovery, content and receipts retain
their existing routes. The installed local deployment retains its own source
bounds. The previous heartbeat-only build at `145aa83` is the rollback point.
Preserve its database and receipts, including unresolved results.

The [focused integration driver](../milestones/B-production-server/first-workflow.md#focused-actual-integration-driver-not-executed)
exercises the workflow through actual PostgreSQL/RLS, mTLS, a COMMIT bridge
and process replacement. Preserve the original [execution evidence](https://github.com/gonz0w/codevium/issues/59#issuecomment-7333689398).
Production activation requires a separate review and qualification of the
exact production route. Pilot governance and worker commands are outside
the first production command contract.

## Staged admission check · December 13, 2026

The [admitted test design](../milestones/B-production-server/TDD.md#first-work-implementation-increment)
and [original workflow](../milestones/B-production-server/first-workflow.md)
record the initial scope and execution status. The following evidence covers
BS-T01/02/03/04/08 for this component. It does not change the admitted contract.

The six first-work commands are create-objective, claim, checkpoint,
publish-revision, inspect and heartbeat. The two additional pilot actions
are compose and publish-evidence. `TestWorkflowParserPreservesFirstWorkCommands`
checked all eight identities and `TestLocalPOCDefaultHandlerStillHoldsWorkflow`
checked the then heartbeat-only boundary at `145aa83`. `TestFirstWorkflowRejectsValidWorkerEnqueueBeforeDatabase`
requires a valid internal enqueue to fail at the HTTP boundary.


[Issue #59](https://github.com/gonz0w/codevium/issues/59) covers the production
first-work route. On base `612b729efae0126009087de44020989006539de4`, the new
regression reproduced a valid internal worker enqueue passing the staged HTTP
parser. After sharing the pilot allowlist, the staged, installed, POC and
default handlers all returned 405 before database access. Internal enqueue
tests still passed. Go tests and vet passed for the server, client and both
command packages using Go 1.27.4.

The reviewed pre-evidence tree was `ce8b152d96f955bf936e29b011eaf5f320befc78`.
The two existing drivers ran serially on a local Linux ARM64 Podman guest
with the pinned PostgreSQL image.

| Check | Observation |
| --- | --- |
| [Publication and recovery](server-read-api/evidence/65799e1c8bba4506abe904ae7bebd4cc/result.json) | Passed in 11.93 seconds. The disposable read lab was removed and its absence verified. |
| `--first-workflow --go-archive` with the pinned Linux ARM64 Go archive | Run `455de0d609894d92a2c561dc248e1c37` passed in 54.55 seconds. All 218 common input digests matched the read run. The seven additional inputs were six Admin source files and the Go artifact pins. |

The workflow exercised mTLS and RLS, duplicate and quota rollback, competing
claims, checkpoint persistence, backend-confirmed COMMIT loss, pre-COMMIT API
death, restart, lease expiry and retrieval by a different principal. Two agents
published against the same parent. The independent Go/HTTP check found a
conflict, one replay-safe repair succeeded and fresh signed acceptance survived
lost acknowledgment with one acceptance and one intent.

The workflow result SHA-256 is
`1a6ccc334edcbe973d4acc64d4196b83b05de748c06d589f66a6eb7c0dbccb85`.
The workflow container stopped, its private fixture was retained and the VM
was shut down. This run used the staged test child. It does not qualify the
default server executable for new commands, BSD workers or production scale.

## Production first-work candidate · December 13, 2026

The [B03 qualification scope](https://github.com/gonz0w/codevium/issues/59#issuecomment-7676639922)
uses the same owned Linux ARM64 PostgreSQL lab. Run `tools/server-contracts.py`
for the read and heartbeat case. For the production case add
`--first-workflow --production-server --go-archive PATH` with the pinned Linux
ARM64 archive. Omitting only `--production-server` selects the wider staged
pilot, which separately tests conflict repair and signed acceptance.

`TestFirstWorkProductionCommands`, `TestFirstWorkProductionRejectsPilotExtensions`
and `TestFirstWorkPrincipalBoundary` check the six commands and role restrictions.
`TestPostgresProductionFirstWorkAPI` starts two real server executables and
a replacement. It uses the shared BS-T01/02/03/04/08 recovery checks, rejects
pilot controls and retrieves the exact published `go.mod` and `main.go` from
`examples/first-go-service` through the production client. The driver requires
the selected test to pass and both replacement and recovery proofs to appear.
This case covers source retrieval only. It does not build or deploy the service.

The [independently reviewed tree](https://github.com/gonz0w/codevium/issues/59#issuecomment-7676761618)
was `9c6a7d6b3dc58cb8281b29f4f5b98d72258df3b7` on `145aa83`. Before the
change, five new commands failed the production parser regression. The affected
server, client and command package tests and vet passed with Go 1.27.4, along
with all 12 driver tests. The three native cases ran serially in the local VM.

| Case | Result |
| --- | --- |
| [Read and heartbeat](server-read-api/evidence/64bb95e927e84c2881a58a0b436ab4f8/result.json) | Passed in 12.82 s. Cleanup verified the container, volume and private directory were absent. |
| Production first-work | Passed in 47.19 s. The competing claims produced one owner. PostgreSQL confirmed a committed proposal after response loss. Its receipt replay charged no extra quota. A separate pre-COMMIT process death left no partial checkpoint. After restart and real lease expiry, the new owner recovered the expected revision from the checkpoint and verified both files. The old epoch and revoked session were refused. No acceptance was written. |
| Staged pilot | Passed in 53.50 s. Two agents published against one parent. The Go/HTTP test detected a conflict. One repair passed fresh validation and signed acceptance. Recovery after loss of the acceptance acknowledgment found one acceptance and one intent. |

The [workflow records](b03-first-work-results.json) include test output,
resource peaks, binary hashes and seven inputs in addition to the
[219 shared inputs](server-read-api/evidence/64bb95e927e84c2881a58a0b436ab4f8/inputs.json).
All shared hashes matched. Both workflow runs used identical inputs and builds.
The read archive uses main commit `612b729` for durable source reconstruction.
Both workflow process groups retired. Their owned containers stopped and their
private data stayed in custody. The VM returned to its stopped state.

Only the staged pilot exercises governance. This evidence covers the local
Linux ARM64 component and the unmerged executable. Public activation still
requires the applicable review and publication checks. No live installation
was upgraded. BSD, provider and full B02/CV-T17 gates remain open.

## First-work requalification with Go 1.27.5 · December 13, 2026

The [first product job](https://github.com/gonz0w/codevium/actions/runs/49140503222/job/151164072416)
stopped before the product matrix because the recorded security scan covered
older source. The source scan with Go 1.27.4 then reported six standard-library
advisories (GO-2026-7037, 7038, 7039, 7049, 7051 and 7052). All specified
Go 1.27.5 as the fix. The [updated scan](security-review.json) recorded zero
findings for the source, CLI and Linux server. The installer continues to
verify signed 1.27.2 and 1.27.4 releases. Signing and new worker execution
require 1.27.5. The release and manifest regressions passed with the new pin.

The [rerun plan](https://github.com/gonz0w/codevium/issues/59#issuecomment-7677207653)
applied the same method and limits to the changed compiler. The
[read and heartbeat case](server-read-api/evidence/02a8002053d742b5afa9ce3a7a96830a/result.json)
passed in 12.91 s. The [workflow records](b03-go1275-results.json) cover
the ordinary server (46.92 s) and staged pilot (58.97 s).
The production client recovered both Go files after the server and owner
changed. Only the staged pilot repaired a conflict and obtained signed
acceptance. The read lab was removed, the two workflow containers stopped
with their private data retained, and the Mac's test VM stopped.
These runs did not upgrade a deployment or qualify a new QEMU worker image.

On signed source `2e4fd30`, all three research batches passed. The refreshed
[product record](work-results.json) and advisory scan match all 289 product
inputs. Go 1.27.5 passed 2,159 cases across 21 race-tested packages, three
bounded fuzz targets, six interrupted schedules, 30 normal schedules and
40 of 40 reviewed cases. Two historical M2 blockers remain open. These
results do not qualify full M2 or production throughput.

## Blocked publication and replay

[B02 #51](https://github.com/gonz0w/codevium/issues/51#issuecomment-7680100160)
covers these BS-T01 and BS-T02 cases. Run `python3 tools/server-contracts.py`
in the owned Linux ARM64 lab. The [test](../../internal/server/lock_expiry_integration_test.go)
uses PostgreSQL time to schedule expiry 250–500 ms ahead. It observes an API
backend blocked by the fixture transaction with `pg_blocking_pids` before
expiry and checks the same backend after expiry. The fixture must release
the lock within the existing one-second timeout. In the authentication case
an authorized control reaches body verification and returns 400 for an
incorrect digest. The same upload blocked past charter expiry must return 403
before reaching that verification.

The [client certificate test](../../internal/server/client_leaf_expiry_test.go)
runs four sets of three trials in project C. A different certificate expires in each
trial, starting with the leaf, then the intermediate, then the root. Each
issuer trial uses a fresh client trust root and keeps the leaf and the other
issuer valid for at least another minute. The API and PostgreSQL server
credentials stay unchanged.

In each authentication trial, both APIs must first return
400 `body-mismatch` on its own connection. The fixture locks the membership
row and repeats both PUTs on those connections with reconnects disabled.
The same two PostgreSQL sessions must wait on that lock before and after
the selected certificate’s `NotAfter`, measured by the database clock. Both replies must be
401 `identity-rejected` with no receipt metadata. All 34 application tables
must match their pre-control snapshots. The verifier requires one complete
record per certificate. The earlier leaf trial alone cannot establish
issuer expiry.

The second set tests BS-T01 at publication after authentication. Each API
warms its connection with the bad-digest control, then sends a different
valid PUT with a fresh key, new bytes and enough quota. The fixture locks
project C’s quota row. Both sessions must reach the quota update query
before expiry and remain blocked across the same database deadline.
PostgreSQL may queue one session behind the other, so the observer also
accepts a waiter blocked by the direct quota waiter. Request and charter
deadlines remain live. Both APIs must return 409 `expired-authority`
without receipt metadata, and all 34 tables must match the initial snapshots.
The verifier requires separate evidence for each certificate at both waits.

The [receipt wait trials](../../internal/server/receipt_wait_expiry_test.go)
cover BS-T01 historical replay and receipt visibility. Before rotating the
peer credential, the fixture publishes a new blob in project C. Once the
original request has expired, each API must still replay its exact response
and distinguish a committed key from an unknown key on separate connections.

A row lock would leave ordinary reads free to proceed. In the disposable
database only, the fixture locks `codevium.requests` in
`ACCESS EXCLUSIVE` mode to block reads and writes. Both replay reservations and
all four lookups must wait on the fixture transaction before and after
the selected certificate deadline, with the same backend IDs and operations.
All six replies must be exact 403 `scope-rejected` responses with no replay
or incarnation headers. The charter must remain live and all 34 application
tables must match the snapshot taken before the controls. This checks
authority after a wait. It does not measure cross-project progress.

The read trials check BS-T01 on both APIs. While the client is authorized,
each API must return the exact stored bytes, a 404 for an absent blob and
a discovery page containing only project C. In the disposable database,
the fixture then locks `blobs` and `projects` in `ACCESS EXCLUSIVE` mode.
The same four content queries and two discovery queries must wait across
the certificate deadline. Each response must be 403 `scope-rejected` with
no content, project list, ETag or incarnation. The charter must remain
live and all 34 application tables must match. A missing blob requires the
same fresh authority check as a successful read before returning its result.
A database clock failure returns 503. The check adds one clock query for
a miss and leaves the successful read path unchanged.

Two further BS-T01 trials keep the peer’s original certificate chain and
expire only its project charter. The fixture installs a short charter before
each set of controls, then holds the six receipt or read queries across its
database deadline. Each blocked request must return the exact 403 denial.
The fixture checks the selected policy deadline and verifies that both APIs
still authenticate the peer after expiry. Fresh discovery must return 200
with an empty project list and no cursor. All 34 tables must match their
pre-control snapshots before the fixture changes the charter again. The
certificate trials alone cannot establish these results.

The paginated BS-T01 trials use two projects and a one-project page on
both APIs. Before the wait, A must advertise a cursor and the next page
must contain B. Expire either A or the lookahead B while the same two
queries wait on the projects table. Both responses must be exact 403
denials. Fresh requests on the same connections must return the survivor
without a cursor. The original cursor must yield B if A expired and an
empty page if B expired. Three separate empty-page trials require denial
after leaf, intermediate or root expiry even when no row was selected.
Every trial must preserve the same 34 application tables.

The [January 1 pagination run](server-read-api/evidence/ba21744f9ccd46dcb0a8a8cf6dd391ac/contracts.stdout)
passed all five discovery trials on Linux ARM64 alongside the prior fourteen
expiry trials. Both APIs denied all ten blocked requests. After charter
expiry the four fresh pages and four prior-cursor checks matched the
expected results. All 34 tables matched in each trial. The publication
test took 72.08 seconds. [Peak database memory](server-read-api/evidence/ba21744f9ccd46dcb0a8a8cf6dd391ac/result.json)
was 359,526,400 bytes with no OOM kills. Cleanup verified the owned
container, volume and private directory were absent. Full BS-T01 remains open.

The [January 1 charter run](server-read-api/evidence/00cdd4229e814bb0a8d4e8e034cbd037/contracts.stdout)
passed both charter trials and all twelve certificate trials on Linux ARM64.
All twelve blocked charter requests returned 403. The four subsequent
discovery responses were authenticated empty pages. Each trial preserved
all 34 tables. The publication test took 56.72 seconds. [Peak database memory](server-read-api/evidence/00cdd4229e814bb0a8d4e8e034cbd037/result.json)
was 372,797,440 bytes with no OOM kills. Cleanup confirmed the owned
container, volume and private directory were absent. Full BS-T01 remains open.

The [January 1 read run](server-read-api/evidence/abe52a8996f749d593b5044ff9b1fd7c/contracts.stdout)
passed all twelve certificate trials on Linux ARM64. For each of the three
read trials, both APIs denied the existing blob, missing blob and discovery
requests after expiry. The charter stayed live and all 34 tables matched.
The publication test took 50.10 seconds. [Peak database memory](server-read-api/evidence/abe52a8996f749d593b5044ff9b1fd7c/result.json)
was 364,183,552 bytes with no OOM kills. Cleanup confirmed the owned
container, volume and private directory were absent. These trials cover
the tested read paths only. Full BS-T01 remains open.

The [December 31 receipt run](server-read-api/evidence/c481308d0e4e4f83b4b53c62a8b9136c/contracts.stdout)
passed all nine certificate trials on Linux ARM64. In each receipt trial the
same six sessions waited across expiry. Both APIs denied all three operations
while the charter remained live. All 34 tables matched in each trial. The
complete publication test took 42.02 seconds. [Peak database memory](server-read-api/evidence/c481308d0e4e4f83b4b53c62a8b9136c/result.json)
was 338,288,640 bytes with no OOM kills. The owned container, volume and
private directory were absent after cleanup. This result applies to upload
receipts. Full BS-T01 and production qualification remain open.

The [December 31 publication run](server-read-api/evidence/1912392ff62647c2aa882d461f6ac487/contracts.stdout)
passed all six trials on Linux ARM64. For each certificate, both APIs
returned 401 after the membership wait and 409 after the quota wait. The
fixture checked that the charter and both requests were still valid after
the 409 replies. All 34 tables matched in each trial. The complete test
took 33.11 seconds. [PostgreSQL peak memory](server-read-api/evidence/1912392ff62647c2aa882d461f6ac487/result.json)
was 349,712,384 bytes with no OOM kills. Cleanup verified the absence of
the owned container, volume and private directory. These trials cover
content uploads only. Other operations and full BS-T01 remain open.

The [December 31 chain expiry run](server-read-api/evidence/a2646a6b6c394b43a10d853ef71f0db6/contracts.stdout)
passed all three trials on Linux ARM64. Both APIs returned 400 before each
wait and 401 after each deadline. The same two sessions waited across each
deadline and all 34 tables matched in every trial. The complete publication
test took 24.17 seconds. [PostgreSQL peak memory](server-read-api/evidence/a2646a6b6c394b43a10d853ef71f0db6/result.json)
was 344,227,840 bytes with no OOM kills.

The [December 31 leaf trial](server-read-api/evidence/1f378e306be54c4589526e7192c51a1a/contracts.stdout)
passed both controls and both denials across the deadline. The same two
sessions remained blocked and all 34 tables matched. The complete publication
test took 17.05 seconds on Linux ARM64. The [resource record](server-read-api/evidence/1f378e306be54c4589526e7192c51a1a/result.json)
shows a PostgreSQL peak of 355,540,992 bytes and no OOM kills.

The [December 13 run](server-read-api/evidence/9ea9884e80a64889aa4697ad17aef566/contracts.stdout)
used PostgreSQL 18.6 and two mTLS API processes plus a replacement. An upload
to project B used the same principal and request key while A was blocked.

| Project A wait | A result | B upload through acknowledgement |
| --- | --- | ---: |
| Request expires at quota lock | 409 expired-authority | 7.27 ms |
| Charter expires at quota lock | 409 expired-authority | 6.27 ms |
| Charter expires at authorization lock | 403 scope-rejected | 10.04 ms |

Independent SQL reads found B's committed receipt and matching bytes in each
case. A had no receipt or blob and unchanged used and reserved quota.
A separate [replay test](../../internal/server/publication_integration_test.go)
committed a membership restriction while an exact retry waited. The retry,
a fresh upload retry and a receipt lookup through the other API were denied.
Restoring permission exposed the original committed response unchanged.

The [driver result](server-read-api/evidence/9ea9884e80a64889aa4697ad17aef566/result.json)
records 15.19 s for the contract. [Cleanup](server-read-api/cleanup-all.json)
confirmed removal of the owned container, volume and private directory.
These timings describe individual requests. The full BS-T01/02 matrix,
multi-worker fairness, off-host restore and CV-T17 capacity remain open.

### Same-key heartbeats across projects

The [BS-T01/02 heartbeat trial](../../internal/server/commands_integration_test.go)
sends the same actor, task, request ID and command bytes to both projects.
While A waits on its task row, B must return within one second. The fixture
reads B’s committed receipt and task before releasing A. After A’s lease
expires, its lookup must report unknown while B returns the original receipt.
The fixture then grants A a live lease and submits the same command again.
Different task versions distinguish the two committed responses. Both APIs
must reproduce each project’s bytes on lookup and replay without changing
any of the 34 application tables.

In the [January 1 Linux ARM64 run](server-read-api/evidence/aeb1a3c2a68342d3a536cb66209f3b0d/contracts.stdout),
B returned in 10,044,678 ns while the same PostgreSQL backend for A
remained blocked across lease expiry. Both commits, six receipt lookups,
four exact replays and all 34 table comparisons passed. The
[publication and recovery fixture](server-read-api/evidence/aeb1a3c2a68342d3a536cb66209f3b0d/result.json)
took 73.18 seconds and PostgreSQL peaked at 360,914,944 bytes. The owned
container, volume and private directory were absent after cleanup.
This single observation leaves sustained capacity and full BS-T01/02 open.

The follow-up fixture removes only A’s heartbeat permission. On both APIs,
A’s lookup and replay must return the exact scope denial while B’s lookup
and replay must reproduce B’s original receipt. After the fixture restores
permission, both APIs must return each project’s original bytes again.
The test compares all 34 tables during revocation and against the original
state after restoration.

The [follow-up PostgreSQL/mTLS trial](server-read-api/evidence/6fed0d2e92254517bce03766d80f6622/contracts.stdout)
passed on Linux ARM64. Both APIs denied A’s two lookups and two replays
in total and returned B’s exact bytes for all four requests. After restoration,
four lookups and four replays matched. All 34 tables matched in both phases.
The [fixture](server-read-api/evidence/6fed0d2e92254517bce03766d80f6622/result.json)
took 72.79 seconds. The owned container, volume and private directory were
removed. This tests a completed membership change. It does not establish
ordering for revocations concurrent with a heartbeat.

### Heartbeat requests during revocation

The next fixture holds A’s membership change open. Each API must block
one receipt lookup and one heartbeat replay for A. While the same four
PostgreSQL sessions wait, both APIs must return B’s original receipt and
replay. Rolling back must return A’s original responses. Committing must
deny all four A requests without disclosing the receipt. Both trials compare
all 34 tables with the expected state for that decision. The completed
revocation and restoration controls still run afterward.

The [January 2 UTC PostgreSQL/mTLS trial](server-read-api/evidence/5b4f7c43cd1e483181ee82a67450f0c8/contracts.stdout)
passed on Linux ARM64. In each trial the same four A sessions remained
blocked while B completed two lookups and two replays. Rollback returned
A’s four original responses. Commit returned four exact scope denials.
All 34 tables matched in both trials. The [publication and recovery fixture](server-read-api/evidence/5b4f7c43cd1e483181ee82a67450f0c8/result.json)
took 74.24 seconds. Cleanup removed the owned container, volume and private
directory. This covers historical replies. It leaves fresh heartbeat
renewals during a membership change and full BS-T01/02 open.

### Fresh heartbeat renewals during revocation

Both APIs submit an identical unused request
for A while its heartbeat permission is changing. The same two database
sessions must remain blocked across B’s historical lookups and replays.
Commit must deny both submissions and leave all 34 tables unchanged apart
from the membership edit. Restoring permission must recover the baseline.

The rollback trial reuses that command before the original lease expires.
One response must match a newly stored receipt and the extended lease at
the objective deadline. The other must replay the exact response. A read-only
comparison substitutes the original lease and excludes that one new receipt
to check every other value across the 34 tables. The historical trial above
cannot establish these outcomes. BS-T01/02 remain open.

The first setup failed before provisioning when the VM stopped. A separate
inspection confirmed that no owned objects remained. The authorized
[replacement trial](server-read-api/evidence/71cb4777b3dc4665b85034bda2abb069/contracts.stdout)
passed on the same signed source tree on Linux ARM64 with PostgreSQL 18.6
and mTLS. Commit denied both submissions with zero receipts. Rollback
produced one renewal, one exact replay and one receipt. Both trials matched
all 34 tables after the expected changes. The [full fixture](server-read-api/evidence/71cb4777b3dc4665b85034bda2abb069/result.json)
took 71.71 seconds. The owned container, volume and private directory were
absent after cleanup and the VM returned to stopped.

## Worker turns, local restore and HTTP load

[B02 #51](https://github.com/gonz0w/codevium/issues/51) · December 13, 2026.
The [component plan](https://github.com/gonz0w/codevium/issues/51#issuecomment-7680757701)
and [longer HTTP window](https://github.com/gonz0w/codevium/issues/51#issuecomment-7681082552)
apply the [admitted budgets](../milestones/B-production-server/budgets.json).
**Sustained HTTP qualification failed.** Keep BS-T04, BS-T08, BS-T09 and
CV-T17 open.

### Worker selection

The [private supervisor](../../internal/server/worker_supervisor.go) takes
original named assignments matched to the available facility and profile.
A single assignment preserves directed recovery. For a batch the
[selector](../../internal/server/worker_turn.go) reads the runner's eligible
projects in ticket order, then authenticates each project again. It reserves
the original request before locking the objective, task and queue in that
order. A skipped lock or changed ticket rolls the reservation back. An actual
claim attempt returns the selected identity even on an ambiguous commit.
Resolve the original request before scheduling more work. A sequence gap is
neither an attempt epoch nor evidence of dispatch. Successful ready worker
claims update the queue ticket, active count, slot, lease, epoch and receipt
in one transaction. No public worker route or native facility was enabled.

The [reviewed resilience run](server-read-api/evidence/b17f2ed197114006a0eaabdf98db41b6/contracts.stdout)
used 200 SQL-seeded projects. Ten had 16 jobs each and 190 had one each.
An initial controller probe skipped a held queue, task and objective to
claim independent work in 31.18 ms. Four separate runner processes competed
for the remainder. All 350 tasks reached epoch and attempt one with 350
committed claims, correct project counters and 400 free queue slots. The
largest gap in successful dispatch opportunities was **200**, at the limit.
The test also checked missing execution authority and stale version rollback.
This measures ready-task claims. Build throughput, execution-slot scheduling,
repeated refill, cancellation, claimant loss and drain under real service
remain separate gates.

### Resolving claims before dispatch

Run 52167770366 exposed a source reconstruction failure after the squash
merge of #108. Its deleted branch held 13 base files for run `4f759751`.
Those files and the new publication run `d3cc7bcc` now reconstruct from
merged commit `23cba23`. Candidate identities and executed input hashes
are unchanged. When adding archives, use a merged base and advance the
merged checkpoint in `ArchiveReads` as needed. Older first-workflow
archives also use the retained `evidence/server-qualification-20261201` ref.

The [claim recovery fixture](../../internal/server/claim_loss_integration_test.go)
covers parts of BS-T02, BS-T04 and BS-T08. Run
`python3 -B tools/run_retained.py core-server-contracts -- python3 tools/server-contracts.py --resilience`
in the admitted lab. After the locked-project probe and before the four
competing workers start, spend two of the existing 350 turns.

* For project 3, the TLS database bridge withholds the commit reply after
  observing the receipt update and PostgreSQL's COMMIT. Require a 503
  unresolved request, the exact original offer and an empty task. Another
  eligible project must remain untouched.
* For project 6, a separate dispatcher process signals that the claim returned
  and pauses before dispatch. Kill and reap that child. The parent keeps the
  request identity and runner certificate. Include the child's high-water
  RSS in the worker sum.

In both cases, a fresh worker pool must read the committed receipt before
replaying the original command. Compare the exact response with PostgreSQL,
including the task, objective, source, owner, epoch and lease. Require replay
to refuse dispatch and a changed version under the same key to conflict.
Check the stored response, lease, ticket, attempts, task version, queue
counts and free slots again before letting the fleet proceed.

The [first claim-loss attempt](server-read-api/evidence/d7a6a96f02dd487199acd281488ee602/contracts.stdout)
passed both recovery checks but **failed fairness**. The largest interval
was 201 successful turns against a limit of 200. Totals still matched all
350 claims, four owners, 200 projects and 400 free slots. The run stopped
before restore, HTTP load and the replacement API sample. The aggregate
does not identify the delayed project or the cause.

The [driver](../../tools/server-contracts.py) now checks the ticket trace
independently of the SQL maximum. Each byte in the hex string identifies
one project (1–200) in ascending committed ticket order. Count from zero
to the first turn, then between consecutive turns of each project.
The first three must be projects 5, 3 and 6. The trace must include 16
claims for each of projects 1–10 and one for each remaining project.
Run `python3 -B -m unittest tools.tests.test_server_contracts` to exercise
missing or duplicate observations, incorrect order, counts and gaps.

The [December 27 retry](server-read-api/evidence/c5cb07ebc1654eb390f8cd6fdb236035/contracts.stdout)
passed with the same 200-turn limit and a measured maximum of 200.
From return of the ambiguous claim to completion of the replay and
accounting checks took 30.50 ms. From requesting the child kill through
the same checks took 30.15 ms. The 100.39-second run verified all 60,000
scheduled responses and denied stale authority on a same-host restore
with 34 application tables and 405 blobs. The [publication check](server-read-api/evidence/f9d242b1a8994043a66e7bfc9a38653b/result.json)
passed in 16.01 seconds with the same 262 inputs. Both successful runs
and the failed attempt have verified lab cleanup. The earlier 201-turn
failure remains unexplained. No scheduler change was made.

These are controlled failures before dispatch. They do not measure recovery
time under contention, prove unattended key retention after host loss, or
exercise a public client dying during the HTTP load window.

### Public client loss during HTTP traffic

For BS-T08 and BS-T09, run the same `--resilience` command above. At ten
seconds the [client-loss fixture](../../internal/server/client_loss_integration_test.go)
starts a separate production Go client with a disposable mTLS identity over
a private pipe. The controller retains the request key, bytes, expiry and
incarnation. This additional PUT uses new content outside the 60,000
scheduled requests. On the first HTTP response byte the child blocks in the
transport before the application receives a result. Kill and reap it, then
use a new connection to the other replica. Require a committed receipt,
exact content and one quota charge before replay. Replaying the same request
must return the original response without adding a receipt or charge.

The [December 27 run](server-read-api/evidence/083b88adf7ac4da0a939447e6b06942c/contracts.stdout)
passed in 99.37 seconds. The probe including process startup and recovery
took 39.616 ms of five seconds. Eighteen scheduled responses completed
during the probe. Client and controller peak RSS summed to 52,666,368
bytes against 512 MiB. All 60,000 scheduled responses verified. The
snapshot held 43 receipts and the final count was 123 (two seeds, 120
scheduled writes and one additional PUT). Restore verified 34 tables and
406 blobs and rejected stale authority. The maximum gap across 350 claims
was 200. The [publication run](server-read-api/evidence/a5b662acd04e4b1b9eaa6daa568128fb/result.json)
passed in 16.58 seconds on identical 263 inputs. Both labs were cleaned up.

This covers client death during reply delivery with intent retained by
the controller. Losing that intent, death before commit, sustained mixed
load, independent recovery and full CV-T17 remain open. The earlier
201-turn fairness failure remains unresolved.

### Client death before upload commit

For BS-T08 and BS-T09, the same `--resilience` fixture now adds a
second client at 20 seconds. The controller locks project B’s quota row.
New scheduled writes target A, and existing-key replays return before
the quota lock. PostgreSQL must show the API blocked by this controller
on the quota query with a transaction ID and its exclusive lock. Kill and
reap the client while the quota lock prevents commit. Keep the lock until
the writer’s transaction ID lock disappears. Cancellation or the existing
database lock timeout can retire it. Verify zero requests for this key,
no corresponding blob and unchanged usage before releasing the row.

A fresh mTLS client on the peer must see an unknown receipt. That reply
alone cannot prove rollback. With the preceding database evidence, resume
the retained intent with its original key, body, expiry and incarnation.
Require a fresh success, an identical committed receipt, exact bytes and
one charge. Replay must preserve the response and accounting.

The [two-probe run](server-read-api/evidence/ae5609e5bf404266934477be61bae3bd/contracts.stdout)
passed in 99.51 seconds. The pre-commit probe took 53.486 ms with 28
scheduled completions. The reply-delivery probe took 32.694 ms with 16.
Each had a five-second limit. The controller and both client peak RSS
values summed to 76,210,176 bytes against 512 MiB. All 60,000 scheduled
responses verified. The snapshot held 44 receipts and the final count was
124 (two seeds, 120 scheduled writes and two probes). Same-host restore
verified 34 tables and 407 blobs and rejected stale authority. The largest
gap across 350 claims was 200. The [publication check](server-read-api/evidence/94e17b7ee92349d68bcf4851aea019f5/result.json)
passed in 16.27 seconds with the same 263 inputs. Both labs were cleaned
up. These observations leave lost intent, sustained mixed load, independent
recovery, the earlier 201-turn failure and full CV-T17 open.

### API death during live uploads

The [API-loss fixture](../../internal/server/api_loss_integration_test.go)
moves the existing replacement into the 90-second `--resilience` window
for BS-T04 and BS-T08. In this earlier run the fixture sent the final 15,000 scheduled
requests to the survivor from 60 seconds onward. At 65 seconds, start
a separate PUT on the original API, observe its transaction waiting on
project B’s quota lock and kill and reap that API. Require the production
client to return an unresolved outcome for the original key. Prove
transaction retirement and zero effects as in the client-loss check above.

Measure from the kill request through replacement startup, an unknown
receipt lookup, original-key commit, content and charge checks, exact
replay and both seed receipt reads. Count only survivor requests scheduled
and completed inside that interval. After drain, compare the replacement’s
receipts byte for byte with all 120 scheduled write replies. Those extra
reads are outside the timed recovery and scheduled response counts.

The [99.54-second run](server-read-api/evidence/5b0638e1a97247dfb3abb90575bf1044/contracts.stdout)
measured **1.070077 seconds** against the 30-second restart limit.
The survivor completed 531 requests during recovery. All 60,000 scheduled
responses and 120 write receipts verified. The snapshot held 44 receipts,
and the final 125 included two seeds, 120 scheduled writes, two client-loss
probes and one recovered API upload. Final steady-window p95/p99 reached
156.995/341.719 ms compared with 6.230/7.369 ms in the first window.
Both passed the 250/1,000 ms limits. Peak scheduling lag reached 438.375 ms.
This single run does not isolate the cause of the latency increase.

The largest gap across 350 claims was 200. Same-host restore verified
34 tables and 407 blobs and denied stale authority. The [publication
check](server-read-api/evidence/d897dc4c2d724742af7a938261e14c00/result.json)
passed in 16.44 seconds on identical 264 inputs. Both labs were cleaned
up. Routing was preselected by the fixture and the controller retained
intent. Automatic failover, lost intent, sustained load, independent
recovery and CV-T17 remain open, as does the earlier 201-turn failure.

The later [product sampling failure](native-resources.md) on `c278446`
added a fifth portable qualification hold. The [refreshed publication
check](server-read-api/evidence/f74b35fe82bd40e69011ba6e78975805/result.json)
passed in 16.37 seconds with verified cleanup. Only the input inventory in
`tools/product-check.py` changed among the 264 captured lab files. The Go
and SQL sources and the resilience driver stayed identical.

After the [CI composition failure](qualification.md#composition-latency-in-ci-run-52188631183),
the sixth hold changed the same inventory. The [publication refresh](server-read-api/evidence/126a6c0d35ec46d7b651a2f93099b6dd/result.json)
passed in 14.59 seconds with verified cleanup. Again, only
`tools/product-check.py` differed among the 264 captured lab files.

### Live routing after API loss

For BS-T02, BS-T08 and BS-T09 the [routing fixture](../../internal/server/live_routing_test.go)
keeps both APIs serving until the quota-blocked PUT loses its API. Each of
the 16 affected lanes must observe connection loss, retry its read or exact
known replay once on the survivor and resume on the verified replacement.
Latency includes the retry from the original scheduled arrival. In this earlier run all 120 fresh
scheduled writes stayed on the survivor. The separate interrupted PUT still
requires reconciliation by its original key.

The [first run](server-read-api/evidence/8570a09632cb46f29b11d510b06e59e4/contracts.stdout)
recovered all lanes and verified the write replies but failed before the kill
in the first 30-second window. Its p95/p99 reached 902.496/1,154.763 ms
against 250/1,000 ms limits. Peak dispatch lag reached 1,342.734 ms.
The cause remains unknown. The retry added per-lane call counts and
five-second timing summaries after drain, keeping the same limits.

The [99.29-second retry](server-read-api/evidence/3bbed19a6233470f81b929d5bd86be44/contracts.stdout)
verified 60,000 scheduled responses in 60,016 application calls, excluding
any internal transport retries. Recovery took 1.077440 seconds with 537
survivor completions. The replacement matched all 120 write receipts.
The first and last steady windows measured p95/p99 of 6.152/17.282 ms and
8.293/11.066 ms. Both client losses passed. The largest gap in 350 claims
was 200. Same-host restore verified 34 tables and 407 blobs.
The [publication run](server-read-api/evidence/a5f6e0f8fbfc4a7ab35160f108abd93d/result.json)
passed in 16.17 seconds on the same 265 inputs. Cleanup verified for all
three labs. The fixture knows the endpoints and retains intent. Product
discovery, automatic failover, independent restore and sustained capacity
remain open along with the earlier 201-turn failure.

After the [CI rotation failure](native-resources.md#rotation-sampling-in-ci-run-52305042349),
the [publication refresh](server-read-api/evidence/fa94008691574a3583b2111f8fd6bdf7/result.json)
passed in 16.46 seconds with verified cleanup. Only the input inventory in
`tools/product-check.py` changed among the 265 lab inputs.

### Receipt continuity across API loss

For BS-T02, BS-T08 and BS-T09 the 90-second resilience fixture swaps
the first two operations in each group of 1,000 arrivals. Both target
project A. The 120 fresh PUTs retain their keys and payloads. Sixty use
the survivor lanes at offset 500 and sixty use the odd lanes at offset
1. Each odd lane starts on the API that will die, uses the survivor after
a connection loss and returns to the verified replacement. A fresh PUT
failure fails the run without retry. The separately blocked project B PUT
still requires resolution under its original key.

After drain, query every scheduled write receipt on both live APIs and
compare each stored reply byte for byte with the original acknowledgment.
These 240 reads fall outside scheduled traffic and the restart timer.
The [driver](../../tools/server-contracts.py) derives the expected origin
of each acknowledgment from its lane's retry and rejoin arrivals. It
requires writes from all three processes, recorded in key order as `S`
(survivor), `K` (killed API) and `R` (replacement). This checks receipt
continuity on shared PostgreSQL storage. Independent storage recovery
and automatic product routing remain separate gates.

In the [100.02-second run](server-read-api/evidence/4d93fc1a14964c6dbef258c3ccf168ba/contracts.stdout),
the killed API acknowledged **48 writes**, the survivor 61 and the
replacement 11. Both live APIs reproduced all 120 replies. Recovery took
1.058494 seconds with 528 survivor completions. All 16 affected lanes
rejoined. The fixture verified 60,000 responses from 60,016 scheduled
application calls. The first and last steady windows measured p95/p99
of 6.716/24.917 ms and 6.825/7.783 ms. Both client losses passed.
Four workers verified 350 claims with a maximum gap of 200. Same-host
restore verified 34 tables and 407 blobs. The [publication check](server-read-api/evidence/950b9cf2037445bfaa0b1789d48c7e38/result.json)
passed in 15.60 seconds on the same 265 inputs. Cleanup verified for
both labs. The earlier latency and fairness failures remain unresolved.

### Restore under live traffic

At 35 s of a 90 s two-project mTLS run, the driver exported a repeatable-read
snapshot and passed it to PostgreSQL 18.6 `pg_dump` for schema `codevium`
alone. It bounded the archive at 32 MiB while streaming and restored it in a
single transaction into a new database on the same instance. All 34 application
tables matched by ordered row hashes. The driver separately checked 405
blob hashes and lengths. The snapshot contained 42 actor receipts and the
live database finished with 122. A fresh inactive anchor denied authentication.
The local copy and checks took 0.812 s. This is a denial and consistency test
with fixture authority and shared cluster roles. It leaves independent backup
storage, new logins, current signed witness reconciliation, outstanding
effects, activation, and off-host RPO/RTO unqualified.

### Client acknowledgments at the snapshot boundary

For BS-T02, BS-T08 and BS-T09, the [restore check](../../internal/server/snapshot_receipts_test.go)
compares the inactive database with the replies clients received. Matching
source and restored table hashes alone would miss a receipt already absent
from the source. The fixture records the interval from just before beginning
the read-only transaction through the return of `pg_export_snapshot()`.
All times use the load generator’s monotonic clock.

For each of the 120 scheduled keys, require an exact reply if the client
finished before the interval. Exclude writes dispatched after it. An
overlapping call can fall on either side. Every present receipt must match
the project, actor, key, content-write action, successful status and raw
reply. Read the restored rows without activating the database. Wait for
all sender lanes to finish before comparing their acknowledgments.

The [driver](../../tools/server-contracts.py) independently checks dispatch
and completion times against the schedule and snapshot interval. The number
of present scheduled replies plus two seed writes and two client-loss probes
must equal the snapshot total. This same-host check leaves off-host recovery,
activation and post-snapshot replay open.

The [100.98-second run](server-read-api/evidence/daed5e9c0df4430093305b8442a118bf/contracts.stdout)
bracketed snapshot acquisition between 35.000863 and 35.002460 seconds.
All 40 scheduled writes acknowledged before that interval matched exactly.
All 79 dispatched afterward were absent. The remaining write started at
35.001270 seconds and completed at 35.019018 seconds. Its absence was
consistent with the snapshot. The two seeds and two client-loss probes
brought the total to 44. The inactive restore verified 34 tables and
407 blobs and denied authentication. The live database finished with
125 receipts. Both live APIs reproduced all 120 scheduled write replies.

All 60,000 scheduled responses verified. API recovery took 1.090649 seconds
with 540 survivor completions. The maximum gap across 350 claims was 200.
The [publication check](server-read-api/evidence/6eefa36930594058875defadd0a57a97/result.json)
passed in 16.96 seconds on the same 266 inputs. Both labs verified cleanup.
Earlier latency and fairness failures remain unresolved.

### Restored content and quota charges

For BS-T02, BS-T05, BS-T08 and BS-T09, the [content check](../../internal/server/snapshot_content_test.go)
keeps the first 30 scheduled PUTs on the project A seed during both
client-loss probes. Each of the remaining 90 PUTs repeats its own
32-byte request key 256 times to produce a distinct 8 KiB body. This
changes only the 90-second resilience fixture. Reads and known replays
continue to use the original seeds.

In the inactive restore, verify each blob’s length and content hash.
For each new key, its expected project A blob must be present exactly
when the corresponding receipt is present. The [driver](../../tools/server-contracts.py)
checks all 90 membership decisions against the receipt trace, including
any write overlapping snapshot acquisition. Require 8,192 bytes of
project usage per restored new blob. The baseline includes usage after
seeding and one project A client-loss upload. Both subsequent loss probes
write to project B.

After drain, read all 90 new payloads through both live APIs and compare
the bytes with the original inputs. Require exactly 737,280 additional
bytes of live project usage. These 180 reads are outside the scheduled
responses and restart timer. The same-host fixture leaves independent
storage recovery, activation and sustained capacity open.

In the [101.20-second same-host run](server-read-api/evidence/e528aa86c6194109a4621f3732a7379f/contracts.stdout),
all 40 earlier scheduled receipts matched and all 80 later writes were
absent. The restored project contained exactly the first 10 new blobs
and 81,920 additional charged bytes. The inactive restore verified 34
tables and 417 blobs and denied authentication. Both live APIs returned
all 90 new bodies and reproduced all 120 write replies. The live charge
increased by exactly 737,280 bytes.

All 60,000 scheduled responses verified. API recovery took 1.098250 seconds
with 547 survivor completions. The maximum gap across 350 claims was 200.
The [publication check](server-read-api/evidence/8ab09bdbcc6b46708305ff1cb9e868e1/result.json)
passed in 16.53 seconds on the same 267 inputs. Both labs verified cleanup.
The host switched power sources around lab startup. These observations
do not establish sustained capacity or resolve prior latency and fairness
failures.

### Replay after API replacement

For BS-T02, BS-T05, BS-T08 and BS-T09, the [replay check](../../internal/server/replay_continuity_test.go)
keeps the original expiry for each acknowledged PUT. After the scheduled
traffic drains, send a changed body with its correct content ID under the
original key, project, incarnation and expiry to each live API. Require
HTTP 409 with `body-conflict`. Then repeat the original PUT. Require an
explicit replay, the current incarnation and the original response bytes.
Compare ordered row hashes for every application table before and after
the probes. Recheck receipts, content and usage through the existing checks.
The 480 extra calls fall outside the scheduled arrivals and recovery timer.

The [103.55-second run](server-read-api/evidence/4145307568d74d23bd32a9af4dd1a8a3/contracts.stdout)
verified 240 exact replays and 240 conflicts. PostgreSQL’s clock showed
72 of 120 requests had expired at the start of the probes. The inactive
snapshot contained 40 scheduled keys. All 34 live application tables
matched across the probes. API recovery took 1.073586 seconds with
535 survivor completions. All 60,000 scheduled responses verified and
the maximum gap across 350 claims was 200. The [publication check](server-read-api/evidence/f979d193de1c45f6abcc747738bce06c/result.json)
passed in 15.54 seconds on the same 268 inputs. Both labs verified cleanup.

The survivor and replacement shared the live database. The restored
database remained inactive. Replay after off-host recovery, activation,
sustained capacity and earlier latency and fairness failures remain open.

After the [CI sampling failure](native-resources.md#sampling-gap-in-ci-run-52367613699),
the [publication refresh](server-read-api/evidence/868b3f8c2ad64dbfad02dd4635cf4a2a/result.json)
passed in 15.72 seconds with verified cleanup. Only the input inventory
in `tools/product-check.py` changed among the 268 lab inputs.

### Project revocation after API replacement

For BS-T01, BS-T02 and BS-T08, the [revocation check](../../internal/server/live_revocation_test.go)
opens one mTLS connection to each live API after the scheduled workload
and replay checks finish. Both must return project A’s committed seed
receipt. The disposable fixture then revokes that principal’s membership
in A and increments its epoch in a single committed update. Each client
allows only one TCP dial across all seven requests. A reconnect fails the test.

On each existing connection, repeat A’s original PUT, query its receipt
and read its content. Require HTTP 403 and the complete `scope-rejected`
response with no replay or incarnation header. Repeat the three operations
in project B using the same principal and request key. Require the original
B reply, committed receipt and distinct content. Compare all application
table hashes across the twelve requests following the membership change.

The [first run](server-read-api/evidence/839ea7a4afc043c1b6c129416b530c4c/contracts.stdout)
failed despite passing the revocation probes. In the final 30-second window,
one scheduled replay returned no HTTP status (`replay/0`). The trace cannot
identify its endpoint, arrival or cause. The next fixture records the arrival,
endpoint role and underlying error type for this failure without logging URLs
or changing which failures permit a retry. The missing response remains
unresolved and blocks a claim of reliable replay under load.

The [102.40-second retry](server-read-api/evidence/24275048a3c745279c5a171b19a3136e/contracts.stdout)
verified both initial receipts, six denials and six successes over the two
connections. All 34 tables matched. The run verified 350 claims, all 60,000
scheduled responses, 240 exact replays and 240 conflicts. The
[publication check](server-read-api/evidence/2bf231ccf32f4c45ba87fd231c7512b1/result.json)
passed in 15.77 seconds with the same 269 inputs. Cleanup was verified
for all three runs.

After recording the [local sampling gap](native-resources.md#sampling-gap-during-local-project-revocation-verification),
the [publication refresh](server-read-api/evidence/d8a2e2da37fe4c8eb5dbef125ccc80d7/result.json)
passed in 15.55 seconds with verified cleanup. Only the input inventory in
`tools/product-check.py` changed among the 269 lab inputs.

The two processes share a live database. This fixture exercises a committed
membership change after drain. It leaves the restored database inactive.
Concurrent revocation, off-host activation and sustained capacity remain open.

### In-flight replay during project revocation

The [pending revocation fixture](../../internal/server/pending_revocation_test.go)
extends BS-T01, BS-T02 and BS-T08 after drain. The surviving API and its
replacement each receive project A’s original PUT on a warmed connection.
With `Expect: 100-continue`, the client can pause after the server checks
membership and releases its first transaction, before sending the body.

In each trial, wait for every API response of HTTP 100 Continue. Update
the membership in an open fixture transaction and release the bodies.
Before deciding the transaction, require PostgreSQL to show a distinct
API session per upload waiting on that transaction in the membership
query. Keep the one-second lock timeout.

1. **Rollback** — Send two replays. Both must return the original bytes
   and incarnation with the replay flag. Compare all rows with the state
   before the transaction.
2. **Commit** — Alongside both replays, send one fresh PUT per API over
   a separate connection. Check that the two request keys and two 8 KiB
   blobs are distinct and absent from the project, with quota for both.
   All four requests must return complete HTTP 403 scope denials before
   the fresh requests expire according to PostgreSQL. Compare all rows
   with the fixture’s view after its update and before releasing the
   bodies. Apart from the membership change, only the independently
   verified project B receipt described below may persist.

The original post-commit checks for both projects still follow on the
warmed connections. These probes run outside the timed workload. They
do not explain the earlier missing replay response.

#### Independent progress during the membership wait

For BS-T02, wait for all four project A sessions to block, then send
identical project B PUTs to the surviving and replacement APIs. Use B’s
existing bytes, the same principal and one of A’s blocked fresh request
keys. Hold both bodies until both APIs send HTTP 100 Continue. Measure
from connection setup through the second complete reply. Within one
second, either API may commit first. The other must return an exact
replay. Read the new receipt through both APIs and directly from
PostgreSQL before committing the revocation. Require the same four
database sessions to still be waiting on the fixture transaction.

The [progress check](../../internal/server/project_progress_test.go)
compares the earlier receipt inventory with every row except B’s new
receipt. It then includes that receipt in the final comparison of all
tables. This adds one successful request to the previous 125, without
changing blob storage, quota charges or the 60,000 scheduled arrivals.

With that new receipt in the expected inventory, stage four more PUTs
before releasing project A. Each live API receives one exact retry and one
retry using project A’s blocked bytes and their correct blob ID. Keep B’s
project, principal, request ID, incarnation and deadline fixed. Wait for
all four HTTP 100 Continue responses before releasing the bodies. Both
APIs must replay the original reply byte for byte and return HTTP 409
with `body-conflict` for the changed bytes. Read both receipts again and
compare all 34 tables before committing A’s revocation. Check the same
four waiters and repeat the state comparison after commit. These retries
fall outside the initial one-second publication measurement.

The [mixed retry run](server-read-api/evidence/fd7e117bb72b4166900fadbae1b8e945/contracts.stdout)
verified both decisions and the receipt on each API. The initial pair
completed in 6.616 ms with one new receipt and no extra charge. The same
four project A sessions waited through the retries. All 34 tables matched
before and after revocation. The run verified 350 claims and all 60,000
scheduled responses. The [resilience lab](server-read-api/evidence/fd7e117bb72b4166900fadbae1b8e945/result.json)
took 101.07 seconds. The [publication and recovery lab](server-read-api/evidence/f49d3c54b6944755a136744963e82329/result.json)
passed in 14.33 seconds with identical binaries and all 278 inputs matching.
Both labs verified cleanup. Three unrelated QEMU guests were active at
preflight, so the timings carry no isolated-host performance claim.

The following runs predate the mixed retry check.

The [100.57-second resilience run](server-read-api/evidence/4f3cf50845654179ba339213071d1d72/contracts.stdout)
received both replies in 7.807 ms. One API committed and the other replayed.
Both returned the same receipt on read while the same four sessions waited.
All four project A uploads were denied after commit. All 34 tables matched,
with 126 successful receipts and no additional charge. The run verified
350 claims and 60,000 scheduled responses. The
[publication and recovery run](server-read-api/evidence/fe38bb5173e642aaa7052d5cca3d00ef/result.json)
passed in 14.72 seconds on the same 273 inputs. Both labs verified cleanup.
These post-drain observations do not establish sustained latency.

After the [rotation sampling failure](interrupted-resources.md) on
`88680e4`, the revised qualification inventory added the failed report.
Only `tools/product-check.py` changed among the 273 lab inputs.
The [publication refresh](server-read-api/evidence/9f029e79017747508e87420199ce5359/result.json)
on `4f9d668` passed in 14.02 seconds with verified cleanup. The concurrent
PUT observation belongs to the original pair of runs.

The earlier single-writer [100.49-second resilience run](server-read-api/evidence/9ff540155a4b4d48a4d2ea4cfae03d75/contracts.stdout)
observed project B’s reply in 5.725 ms. The replacement read the receipt
while the same four sessions waited. All 34 tables matched after revocation,
including 126 successful receipts and no additional quota charge. The run
verified 350 claims and all 60,000 scheduled responses. The
[publication check](server-read-api/evidence/7891b9b794cc4802ac9d93637a67af98/result.json)
passed in 14.80 seconds on the same 273 inputs. Both labs verified cleanup.

#### Earlier fresh upload trial

The [100.72-second resilience run](server-read-api/evidence/f2b3f955b6a94ef987ae6e20cdeaf035/contracts.stdout)
observed two blocked sessions on rollback and four on commit. Both fresh
uploads and both replays were denied on commit. All 34 table hashes matched
in each trial. The other project remained readable and replayable through
both APIs. All 60,000 scheduled responses and 350 worker claims passed.
The [publication and recovery run](server-read-api/evidence/95f48ed1f24e4bcab21fb3ae54121cec/result.json)
passed in 14.84 seconds on the same 272 inputs. Both labs verified cleanup.
The trials used a shared live PostgreSQL instance on Linux ARM64. Independent
restore and sustained capacity remain open.

#### Earlier replay-only trials

The [100.71-second run](server-read-api/evidence/dcf5a8b72242488f90b3cae40e87d796/contracts.stdout)
observed two blocked API sessions in each trial. Both exact replays succeeded
on rollback and both were denied on commit. All 34 table hashes matched
the expected state in each trial. The run verified 350 claims, 60,000
scheduled responses and all six post-commit checks on each connection.
The [publication run](server-read-api/evidence/384467f7e43747c38e310cb49fac8ed0/result.json)
passed in 14.53 seconds on the same 270 inputs. Both labs verified cleanup.
These results cover a shared live database after API replacement. The
restored database stayed inactive.

After integrating the [publication diagnostics](publication-diagnostics.md),
the [100.64-second resilience run](server-read-api/evidence/00d26535632747709cec0715a09675be/contracts.stdout)
again verified both waiting replays for each membership decision, all 34
tables, 350 claims and 60,000 scheduled responses. The
[publication check](server-read-api/evidence/1d85c3693b5245c0930f00331ca6681d/result.json)
passed in 14.11 seconds on the same 272 inputs. Both labs verified cleanup.

### Thirty-minute HTTP result

The [sustained run](server-read-api/evidence/090def44419747fa9195139effffc2b5/contracts.stdout)
used two real API processes, 2,000 distinct mTLS identities, 200 projects and
one outstanding request per identity. Seeded shuffled client phases used
500 scheduled requests/s for 270 s and 1,000/s for 30 s in each five-minute
cycle. The six bursts began 30 s into each cycle. Latency includes scheduling
lag. Late arrivals remained scheduled. The test counted each response once
without retrying overloads.

| Scheduled phase | Requests | Verified successes | HTTP 429 |
| --- | ---: | ---: | ---: |
| Steady | 810,000 | 808,489 | 1,511 |
| Bursts | 180,000 | 179,306 | 694 |
| Total | 990,000 | 987,795 | 2,205 |

The 60 windows account for all arrivals. Successes comprise 328,644 binary
reads, 328,526 receipt reads, 328,650 exact PUT replays and 1,975 new PUT
receipts for existing 8 KiB content. The 429 responses covered 1,468 reads,
732 replays and five new writes. The SQL count matched 2,000 setup receipts
plus the successful new writes across all projects and identities. Per-project
charges stayed at one object each. This checks aggregate durable counts.

Eight windows saw overload. In the steady window starting at 7 min 30 s,
p95 was 1.044 s and p99 was 2.215 s against 250 ms and 1 s targets. Maximum
arrival lag was 2.248 s in that window. The longest gap between independent
[resource samples](server-read-api/evidence/090def44419747fa9195139effffc2b5/resources.json)
was 4.498 s near the same interval. All windows drained within 17 ms of
their scheduled ends. A timing gap alone cannot identify which process stalled.
Keep the [failed receipt](server-read-api/evidence/090def44419747fa9195139effffc2b5/result.json).
The [reruns](#bounded-client-dispatch-and-sustained-reruns) below separate
client wake-up, dispatch and transport timing. Traces on separate load and
server resources and retry debt remain open.

This subset omits leased tasks, full history and revision traffic, the hot
mutation mix and the concurrent execution, governance and delivery lane.
The 2-vCPU, 768 MiB PostgreSQL container is below the qualification topology.

### Reproduction and scope

Use the owned Linux ARM64 lab described above. Run the following modes serially
with a fresh measurement budget. The default publication test stays unchanged.

| Command suffix for `python3 tools/server-contracts.py` | Evidence |
| --- | --- |
| `--resilience` | [Initial probe](server-read-api/evidence/4f52690b624b45a6b4572572f7e98cc6/result.json) and [rerun after lock-order and streaming fixes](server-read-api/evidence/b17f2ed197114006a0eaabdf98db41b6/result.json) |
| `--http-window preflight` | [90-second credential and traffic preflight](server-read-api/evidence/0a2be64ad80c4b7c8db92f701d35ae04/contracts.stdout) |
| `--http-window sustained` | [1,800-second HTTP window](server-read-api/evidence/090def44419747fa9195139effffc2b5/contracts.stdout) |
| No suffix | [Publication, lost reply and restart regression](server-read-api/evidence/064e414750044b61aed0608dcb254884/contracts.stdout) |

Only the sustained mode extends disposable server and database certificate
validity to 35 minutes and sets a 1,950 s test timeout with a 2,100 s
container fail-safe. The five [recorded runs](server-read-api/results.json)
used 2,126.70 of 2,400 measured seconds. All five [owned labs](server-read-api/cleanup-all.json)
were removed. Earlier probes keep their original source bindings. The
reviewed resilience, sustained and publication runs used the same executable
inputs on base `835ca4f`.

### Bounded client dispatch and sustained reruns

The [original run](server-read-api/evidence/090def44419747fa9195139effffc2b5/contracts.stdout)
returned HTTP 429 for 2,205 requests. Its fixed placement gave each API only
five clients per project, each with at most one request outstanding. Those
lanes cannot exhaust the per-project cap of 16. The handler rejected requests
at its aggregate 128-slot limit before starting their SQL transactions.
Late wakes let many clients send together. The evidence does not isolate
the cause of the original VM scheduling delay.

The Go client now shares eight active requests per HTTPS host and port
within a process. Up to 2,000 outstanding requests per destination include
those waiting. Each client retains its own mTLS transport. Waiting consumes
the request deadline. A canceled or excess request fails locally. A transport
error or response close releases the slot. Separate processes and aliases
do not share the limit. The server admission and database pools are unchanged.

The [preflight](server-read-api/evidence/f9019740e7f74df6bc75c847010e1ace/contracts.stdout)
sent two waves of 256 simultaneous receipt reads through the same warm
identities on one replica. Each wave waited on a briefly held fixture row.
Direct dispatch produced 128 verified reads and 128 HTTP 429s. Bounded
dispatch verified all 256. Both probes ran outside the 90-second window.
All 60,000 scheduled requests then verified. The sustained scenario omits
the probe. Both use the production dispatch wrapper with the lab transports.

| Client limit per destination | Preflight | 30-minute result | Measured seconds including preflight |
| --- | --- | --- | ---: |
| 32 | [Passed](server-read-api/evidence/9859eabd52e541efb507499e951e23da/result.json) | [Failed steady latency](server-read-api/evidence/d29464a335e2462a988034a4062ea561/contracts.stdout) | 1,911.24 |
| 8 | [Passed](server-read-api/evidence/16e1cabb7dda4d71b10f22e9cc7d8e6d/result.json) | [Failed resource observation](server-read-api/evidence/347559f8249f4b7b87abed751a1e5d28/result.json) | 1,910.12 |
| 8 with persistent disk observer | [Passed](server-read-api/evidence/f9019740e7f74df6bc75c847010e1ace/result.json) | [Passed HTTP subset and resources](server-read-api/evidence/9d0cd3684b474657829c2e094a08230b/result.json) | 1,925.83 including [publication and restart](server-read-api/evidence/40150c1eb21c4459ac620dc00107c196/contracts.stdout) |

All three reruns eliminated observed rejections. At width 32 both pools
reached 32 sampled transactions in aggregate. The steady window at 9 min
still failed at 616 ms p95 and 1,038 ms p99. At roughly 500 requests/s per
replica during bursts, eight slots allow a 16 ms average service time at
saturation. This limits the client's contribution during catch-up to half
a pool. The first eight-slot run passed its [traffic assertions](server-read-api/evidence/347559f8249f4b7b87abed751a1e5d28/contracts.stdout).
The [disk observer](server-read-api/evidence/347559f8249f4b7b87abed751a1e5d28/resources.json)
timed out after its 438.36 s sample, invalidating resource acceptance.

Only the HTTP modes now reuse one local VM connection for disk observation.
Each poll requires a fresh numbered reply with database bytes from inside
the container and guest free space on `/var`. The two-second wait, disk
limits, mandatory final checks and failure on observer error remain in
force. The two eight-slot campaigns used identical API and test binaries.
Each candidate had its own 2,400 s ceiling. All seven owned labs were
[removed](server-read-api/cleanup-all.json). The Mac used
`caffeinate -i` scoped to the test command.

#### Final window results

The [60 windows](server-read-api/evidence/9d0cd3684b474657829c2e094a08230b/contracts.stdout)
verified 329,380 content reads, 329,258 receipt reads, 329,382 replays and
1,980 new writes. SQL counted 3,980 successful receipts including 2,000
setup receipts. All 200 projects retained one content charge each. No late
arrival was dropped or rescheduled. No overload was retried.

| Phase | Scheduled and verified | Worst window p95 | Worst window p99 | Maximum drain |
| --- | ---: | ---: | ---: | ---: |
| Steady | 810,000 | 77.7 ms | 507.2 ms | 7.11 ms |
| Burst | 180,000 | 566.5 ms | 739.3 ms | 6.32 ms |

The 250 ms p95 and 1 s p99 gates apply to steady windows. Burst recovery
has a 60 s limit. The slowest burst still incurred substantial queueing.
Latency includes the original schedule delay, request preparation, dispatch
wait, transport and response validation. The maximum pre-send interval was
788 ms. The fixture observed up to 16 transactions and no lock wait across
17,997 database snapshots. Snapshots can miss short waits and cannot measure
pgx acquisition time. The [869 disk samples](server-read-api/evidence/9d0cd3684b474657829c2e094a08230b/resources.json)
had a maximum gap of 2.26 s.

This covers the content and receipt subset of the
[CV-T17 workload](../milestones/B-production-server/workload.md).
Qualification still needs independent client processes, all leased-task
routes and hot writes, concurrent real worker service, governance, delivery
and independent restore. Keep [B02](https://github.com/gonz0w/codevium/issues/51)
open. The [original failure](server-read-api/evidence/090def44419747fa9195139effffc2b5/result.json)
and both failed reruns remain in the evidence inventory.

## Independent leased agents

The [30-minute run](server-read-api/evidence/0f3f6fb6894b4bfbaebf68bbb5c54158/contracts.stdout)
on December 13, 2026 verified all 990,000 responses but **failed** the
steady latency gate. Eight independent OS processes drove 2,000 mTLS
identities against two API processes and PostgreSQL. See the
[commands, limits and reproduction steps](leased-agents.md).
The test covers the nine agent routes in the
[admitted mix](../milestones/B-production-server/workload.md). It excludes
worker traffic, execution, promotion, delivery and fault-phase contention.

| Scheduled requests | Verified | Durable effect |
| --- | ---: | --- |
| Heartbeat | 360,000 | All 2,000 original owners live at the end |
| Checkpoint | 105,000 | 107,000 checkpoint receipts including setup |
| Binary upload | 105,000 | Two 8 KiB files per proposal |
| Native publication | 52,500 | 72,500 revisions including 20,000 seeded |
| Task inspection and exact replay | 105,000 each | No new receipts |
| Discovery, eight-entry history and delivery status | 52,500 each | Read only |

PostgreSQL confirmed 624,500 receipts, 109,000 summed task versions and
200 charged projects. A replacement API found a committed setup receipt.
All 54 steady windows cleared 13,500 timely responses, with a minimum of
14,763. Three missed the 250 ms p95 and 1 s p99 limits. All six bursts
cleared the 60 s drain gate. Times below are measured from the original
schedule, with queueing included in percentiles.

| Window start | Phase | p95 | p99 | Maximum start lag | Maximum active call |
| --- | --- | ---: | ---: | ---: | ---: |
| 9 min 30 s | Steady | 3.195 s | 5.538 s | 8.185 s | 1.032 s |
| 10 min 30 s | Worst burst | 4.250 s | 7.433 s | 10.136 s | 316 ms |
| 11 min | Steady | 1.166 s | 4.150 s | 6.786 s | 194 ms |
| 29 min 30 s | Steady | 683 ms | 1.291 s | 2.827 s | 477 ms |

The worst burst took 7.272 s to drain. The other five finished draining
within 118 ms. The maxima above need not describe the same request. Waiting
before dispatch contributed to latency even outside bursts. Across 17,988
database samples, up to 32 transactions and five lock waiters were visible.
These observations cannot attribute individual delays to SQL locks, pool
admission, filesystem stalls or process scheduling. Correlate per-process
queue and per-route service times with database and host waits on the next
run. Preserve the original arrivals and latency limits.

The [resource record](server-read-api/evidence/0f3f6fb6894b4bfbaebf68bbb5c54158/result.json)
and [865 samples](server-read-api/evidence/0f3f6fb6894b4bfbaebf68bbb5c54158/resources.json)
show 4,682,091,685 final database bytes, 4,371,742,720 minimum free bytes
and 771,751,936 bytes peak database memory. No OOM kill was recorded.
Summed API peaks including replacement were 410,902,528 bytes, the
controller reached 119,349,248 bytes and summed client peaks before report
encoding were 494,649,344 bytes. The failed run contributes no passing
resource qualification.

### Leased preflights and regression

All three 90-second preflights failed and remain in the inventory.
The [first](server-read-api/evidence/efeda90eea584c6caff477b9213fe091/contracts.stdout)
lost three leases with 104 HTTP 409 responses and exceeded the memory
ceiling by one page. The [second](server-read-api/evidence/25da310adce142b18dfcf59a93369763/contracts.stdout)
kept every lease live after reducing redundant metadata and file processing,
increasing PostgreSQL from two to four CPUs and limiting the container to
736 MiB. Burst drain fell from 22.92 s to 7.74 s, but the following steady
p95 reached 697 ms. These first two fixtures changed one file per seeded
step. All measured proposals changed two. The
[third](server-read-api/evidence/3f17d0e8600b4af4ab37497c7b87a519/contracts.stdout)
also seeded two changes per step and enforced the tighter heartbeat
response cap. Assigning two active calls per API per process still missed
the following steady gate with 17.34 s burst drain. The sustained run
instead shared four slots per process across both endpoints.

The separate [publication and recovery regression](server-read-api/evidence/18c65f58dd484a67b0470cc0ccfd6412/contracts.stdout)
passed on the sustained candidate, including lost commit acknowledgement,
authority expiry and restart. Keep [B02](https://github.com/gonz0w/codevium/issues/51)
open for latency, shared worker and API load, independent restore and
the remaining production gates.

## Leased dispatch recovery

The [December 14 rerun](server-read-api/evidence/613cc81b8b0246efa7815da26849724c/contracts.stdout)
passed all 54 steady windows and all six bursts. The 1,800-second test
verified 990,000 of 990,000 responses. The rates, eight independent processes,
2,000 mTLS owners, four active calls per process, nine routes, database and
[thresholds](../milestones/B-production-server/workload.md) stayed the same.
The change is confined to the agent load driver. The
[previous failure](#independent-leased-agents) remains in the inventory.

| Phase | Verified | Minimum timely per window | Worst p95 | Worst p99 | Maximum drain |
| --- | ---: | ---: | ---: | ---: | ---: |
| Steady | 810,000 | 14,996 of 15,000 | 47.21 ms | 443.18 ms | 12.35 ms |
| Burst | 180,000 | 29,988 of 30,000 | 157.69 ms | 333.28 ms | 28.37 ms |

PostgreSQL reported 2,000 live leases, 200 charged projects, 109,000 summed
versions, 624,500 committed receipts and 72,500 revisions including setup.
The replacement API found the setup receipt. The separate
[publication and recovery test](server-read-api/evidence/735ebdf53e8f48fcaa59fee8a7f0177b/contracts.stdout)
passed on the same source, including lost commit acknowledgement.

### What delayed dispatch

Each owner previously waited on a shared channel after its preceding call
finished. During a backlog, an overdue upload or renewal could return to
the back of that queue behind more recent arrivals. The
[new dispatcher](../../internal/server/leased_queue_test.go) keeps only
the next call of each idle owner in a heap. When a call finishes, its
successor competes by original arrival index. A completion also wakes a
dispatcher waiting on a later timer. Calls are never issued early or
concurrently for the same owner. All wait time counts.

Two separate 90-second diagnostics held the 1,000 arrivals due in the
interval [40 s, 41 s) until second 41, inside the burst. Both verified 60,000
responses against the unshifted schedule. The hold is visible in the
archived source and logs. It was removed before the final preflight and
sustained run.

| One-second hold | Maximum start lag | Burst p95 | Burst p99 |
| --- | ---: | ---: | ---: |
| [Previous queue](server-read-api/evidence/55d7288486394fb698af8316bd12a0d5/contracts.stdout) | 1.713 s | 222 ms | 1.011 s |
| [Oldest eligible first](server-read-api/evidence/4798a58cfa5c443f9f498783f3ec2d03/contracts.stdout) | 1.025 s | 356 ms | 910 ms |

Maximum lag beyond the one-second hold fell from 713 to 25 ms. The p95
trade-off matters. Serving overdue work first can make newer callers wait.
The [unpaused baseline](server-read-api/evidence/5c6cecef3112439dbcd10f0500885c7d/contracts.stdout)
and [unpaused candidate](server-read-api/evidence/6d4e4d21cd0a486eb1bcff6d0847f0c4/contracts.stdout)
both passed. The controlled pause demonstrates queue amplification. It
does not identify the original host stall or establish repeatability across
different host loads. No extra guest probes ran during the timed rerun.

The [873 disk samples](server-read-api/evidence/613cc81b8b0246efa7815da26849724c/resources.json)
show at least 5,103,529,984 bytes free. [Final data](server-read-api/evidence/613cc81b8b0246efa7815da26849724c/result.json)
measured 4,646,030,501 bytes, with database peak memory of 771,751,936
bytes and no OOM kill. Client peaks summed to 467,955,712 bytes before
report encoding. API peaks including replacement summed to 416,915,456
bytes. The controller reached 163,270,656 bytes. The six labs together
took 2,261.07 measured seconds within the 2,400-second budget. All retired
their owned database, volume and temporary directory.

This passes the [agent HTTP workload](leased-agents.md) on this local lab.
[B02](https://github.com/gonz0w/codevium/issues/51) remains open for
concurrent real worker service, governance, delivery, contention and
independent recovery. The full CV-T17 gate remains unqualified.

### Concurrent execution and governed delivery

On December 14, 2026 the [30-minute local workload](server-read-api/evidence/880e911ca3e54f1bb7d095e37d016d86/contracts.stdout)
passed all 60 windows. Eight client processes held 2,000 leases across 200
projects and verified 990,000 scheduled HTTP responses. Four separate worker
controllers each completed 450 builds, with four slots available per controller.
The workload used two API processes and the same PostgreSQL 18.6 database.
[Source and scope](governed-load.md) describe which paths are test-only.

| Window | Count | Worst p95 | Worst p99 | Smallest count completed within window | Longest drain |
| --- | ---: | ---: | ---: | ---: | ---: |
| 500 agent requests/s | 54 | 25.57 ms | 424.83 ms | 14,991 of 15,000 | 33.78 ms |
| 1,000 agent requests/s | 6 | 33.42 ms | 70.03 ms | 29,987 of 30,000 | 29.39 ms |

The separate capacity phase finished 32 real builds through delivery in
12.756 s (2.509/s against the 1.25/s minimum). During the window, 1,800
distinct Go executables passed independent HTTP checks, signed promotion
and fresh-process synthetic delivery. The longest job took 1.432 s from
scheduled arrival. The maximum recorded Go build plus service CPU was
0.491 s. Worker HTTP p95 was 121.32 ms and p99 was 218.96 ms. There were
9,000 worker requests with a peak of nine in a one-second bucket.
No jobs needed a lease renewal or a retry.

| Worker transfer | Calls | Payload bytes |
| --- | ---: | ---: |
| Source download | 1,800 | 1,887,436,800 |
| Artifact upload | 1,800 | 7,549,747,200 |
| Artifact download | 1,800 | 7,549,747,200 |
| Promotion and observation | 3,600 | Included in totals below |

Worker requests sent 7,555,323,870 body bytes and received 9,438,971,400,
including control messages and responses. Headers, loopback service checks
and controller pipes are separate from these API counts.

The final census took 15.895 s. It verified 2,000 live leases, 624,500
agent receipts, 72,500 initial and agent revisions, and balanced counters
in all 200 projects. Including the separately timed 32 capacity jobs, five
hot/quiet jobs and one repair, SQL recorded 1,838 acceptances with observed
delivery. The extra failed oracle produced evidence without acceptance.
The replacement API read back the original checkpoint receipt.

[Resources](server-read-api/evidence/880e911ca3e54f1bb7d095e37d016d86/result.json)
show 11,372,055,718 owned database bytes and 8,055,808,000 bytes of peak
database memory with no OOM kills. Summed API high-water RSS including
replacement was 500,613,120 bytes. The worker controllers reported 308,150,272
bytes summed, excluding compiler and service children. The agent processes
reported 488,615,936 bytes and the coordinating test 143,323,136 bytes.

### Scheduled enqueue and claim

The [December 15 follow-up](governed-load.md#scheduled-worker-tests-december-15)
replaced direct assignment with production enqueue and claim. After a
90-second preflight, the [30-minute run](server-read-api/evidence/b1e0ddf055db4d1aa66b84bbeca52d7a/contracts.stdout)
verified 990,000 agent requests and 1,800 scheduled deliveries on signed
commit `83d3f404`. All 2,000 leases remained live across 200 projects.
PostgreSQL held 624,500 agent receipts and 72,500 revisions in the agent
objectives including history. A replacement API read a checkpoint receipt.

| Agent rate | Windows | Worst p95 | Worst p99 | Fewest completed in the window | Longest drain |
| --- | ---: | ---: | ---: | ---: | ---: |
| 500/s | 54 | 17.96 ms | 30.22 ms | 14,995 of 15,000 | 11.05 ms |
| 1,000/s | 6 | 53.17 ms | 281.16 ms | 29,986 of 30,000 | 41.25 ms |

The 10,800 worker HTTP calls peaked at eight/s and carried 7,555,637,760
request bytes and 9,440,461,800 response bytes. They included one enqueue,
a 1 MiB source download, a 4 MiB upload and download, promotion and
observation per job. Scheduler claims use PostgreSQL separately. Worker
HTTP p95 was 71.93 ms and p99 was 101.86 ms. Maximum delay before source
download was 335.81 ms including queue admission and selection. The slowest
job finished in 1.263 s. Capacity reached 2.513 deliveries/s over 32 jobs.

Including the 32 capacity jobs, five contention jobs and failure/repair
pair, all 1,839 jobs had one claim attempt and matching durable receipts.
One intentionally wrong build failed. The repair yielded one acceptance
and 15 stale responses. All 1,838 successful builds had recorded observations.
All 400 queue slots were free, and each project retained ten active agents.
The separate 16-owner phase detected all 120 overlapping pairs.

The [resource report](server-read-api/evidence/b1e0ddf055db4d1aa66b84bbeca52d7a/result.json)
shows 11,394,215,078 database bytes and peak PostgreSQL memory of
8,054,034,432 bytes. The cgroup reported 1,757 memory limit events and no
OOM kills. Summed API high-water RSS including replacement was 574,541,824
bytes. The controllers reported 308,690,944 bytes excluding compiler and
service children. The agent processes reported 488,267,776 bytes.

## Worker fairness and recovery during drain

On December 16, 2026, two fresh local PostgreSQL labs passed the
[same saturation procedure](governed-load.md#saturated-worker-queue-december-16)
on tree `591a06fa04c1146bf81623c2807aef56199eb05c` over `f045196f`.
The 400 jobs in each run reached signed acceptance and synthetic observed
delivery. The first 200 successful selections covered all 200 projects.
Both the 101st submission to one project and the 401st globally returned
HTTP 429 with no task, objective or request receipt. All 400 slots returned,
and every project finished with zero active and ready tasks.

| Measurement | [First run](server-read-api/evidence/809c99657c264d428ea154a0b1459c36/contracts.stdout) | [Repeat](server-read-api/evidence/2c98b96cddcb44d291f923769e8464f8/contracts.stdout) | Bound |
| --- | ---: | ---: | ---: |
| Capacity over 32 jobs | 2.511/s | 2.513/s | ≥1.25/s |
| Largest gap in successful turns | 200 | 200 | ≤200 |
| Maximum enqueue to first claim | 86.305 s | 86.386 s | ≤400 s |
| First submission to final observation | 91.532 s | 91.561 s | ≤400 s |
| Maximum job wall time | 1.088 s | 1.361 s | ≤10 s |
| Maximum build and service CPU | 302.353 ms | 293.464 ms | ≤12 s |
| Peak control HTTP requests/s | 32 | 32 | ≤64 |
| Worker loss to recovered delivery | 31.358 s | 31.409 s | ≤60 s |
| API loss to receipt readback | 33.23 ms | 40.03 ms | ≤30 s |

The four runner identities completed 113/91/104/92 and 103/100/104/93
jobs respectively. The largest batch had 16 results. Both runs recorded
1,272 empty selections during contention, with only the busiest project
left for the last 88 turns. Empty turns are excluded from the opportunity
count and included in elapsed time. Each run made 2,404 HTTP calls including
overflow, receipt retrieval and stale promotion. Request bodies totaled
1,679,056,149 and 1,679,056,479 bytes. Each received 2,097,881,381 bytes.

The first worker was killed after it received a durable claim, before
compilation. PostgreSQL denied early replacement, then allowed epoch 2
after lease expiry. A signed result submitted with epoch 1 received HTTP
409. The recovered job completed after 218 other deliveries. Each census
found exactly 401 claim receipts including the replacement. With 383 jobs
ready and 17 active, one API was killed. Its replacement returned the
original enqueue receipt byte for byte while builds used the survivor.

| Resource | [First run](server-read-api/evidence/809c99657c264d428ea154a0b1459c36/result.json) | [Repeat](server-read-api/evidence/2c98b96cddcb44d291f923769e8464f8/result.json) |
| --- | ---: | ---: |
| Execution group peak bytes | 1,231,970,304 | 1,241,825,280 |
| Execution group CPU seconds | 172.763 | 174.123 |
| Group I/O bytes read / written | 151,552 / 134,431,232 | 151,552 / 134,544,896 |
| Controller RSS peaks summed including victim | 684,277,760 | 688,701,440 |
| API RSS peaks summed including restart | 361,041,920 | 346,537,984 |
| Coordinator RSS peak bytes | 266,768,384 | 264,847,360 |
| PostgreSQL peak bytes | 2,928,545,792 | 2,967,146,496 |
| Final database bytes | 1,915,041,819 | 1,929,930,606 |

No group recorded an OOM kill. Execution totals include the APIs, controllers,
compilers, service children and coordinator. RSS sums are conservative and
overlap the execution group. PostgreSQL was measured separately.

Four failed attempts led to test harness fixes. The [first](server-read-api/evidence/e241d920ae154f4c87647ef4a1a87b95/contracts.stdout)
exposed a shared request ID across concurrent slots. Each slot now has
its own claim ID. Replayed or uncertain claims still stop dispatch.
The [second](server-read-api/evidence/c7d36b71f2bc49609a57cee0f1a1eaf7/contracts.stdout)
hit the surviving API's content limit. Bounded artifact transfers preserve
the existing 32 MiB reservation limit. The [third](server-read-api/evidence/19a43474e07a4dffb2d340a2a3bb32b7/contracts.stdout)
omitted runner and epoch on observation. The [fourth](server-read-api/evidence/c81ec92e9a964d2194d976ecae4755d2/contracts.stdout)
hit Linux `ETXTBSY`. Serializing executable staging through process start
keeps overlapping forks from inheriting writable descriptors.

On those same inputs, the [first mixed preflight](server-read-api/evidence/a6f338d711f34c5ab7734b95b3f06402/contracts.stdout)
failed on job 49. The upload reported a TLS bad record MAC after 5.000 s
without an HTTP response. Its commit outcome and the cause remain unknown.
The harness left this attempt failed. The [first rerun](server-read-api/evidence/e35e640d44af41a0849ae25b7e82df6d/contracts.stdout)
and [second rerun](server-read-api/evidence/2426e2dc773d462f97fd801595b8d199/contracts.stdout)
each verified 60,000 agent responses, 2,000 live leases and 90 deliveries
with unchanged TLS and deadlines. The [resilience test](server-read-api/evidence/35e92c7286b64baba4b163ec1ab7e0ec/contracts.stdout)
also passed 350 claims across 200 projects, lock skipping, same-host
restore denial and 60,000 responses. [Publication and restart](server-read-api/evidence/35e625baf58c44179447839fd0ab362c/contracts.stdout)
passed. These 11 attempts consumed 944.99 of 2,400 measured seconds,
leaving 1,455.01 seconds.

The [local product report](work-results.json) for signed source `63adde57`
records 2,204 passing cases in 21 race-tested packages. Its 317 input
digests match the [30 normal](native-scenarios.json) and
[six interrupted](interrupted-scenarios.json) schedules. All 36 passed
with no owned processes left after cleanup. These Mac checks exercise
the fixed local fixture. The two [historical sampling failures](../milestones/M2-local-kernel/qualification-blockers.json)
and the governing throughput target still prevent full M2 qualification.

These are finite backlog results from a shared Linux VM. The saturation
test ran separately from the 2,000-agent window. It cannot establish
16 simultaneous builds or fairness during continuous replenishment.
[B02 #51](https://github.com/gonz0w/codevium/issues/51) remains open for
additional loss boundaries including running compiler custody, uncertain
claims, interruption of live client traffic, database loss under load,
independent restore and the complete production workload. Native FreeBSD
and real provider execution remain separate gates.

## Compiler and database loss during drain

Two runs of the [recovery workload](governed-load.md#recovery-while-draining-the-queue)
used the same Linux ARM64 guest profile, PostgreSQL 18.6, pinned Go 1.27.5
and identical test inputs. Both completed 400 unique signed acceptances
and synthetic observations across 200 projects, counted 401 claims, freed
400 slots and rejected the stale promotion. The busiest project started
with 100 jobs. Both overflow requests returned 429 without effects.

| Observation | [First pass](server-read-api/evidence/77bba248a6184288b598fac1f038be3d/contracts.stdout) | [Repeat](server-read-api/evidence/f6b333d6b9a44c6b956fd2be50e2f680/contracts.stdout) |
| --- | ---: | ---: |
| Replacement completion after controller loss | 31.582 s | 31.995 s |
| API restart to original receipt | 51.47 ms | 55.23 ms |
| PostgreSQL kill to verified durable progress | 649 ms | 693 ms |
| Receipt stream exact / HTTP 503 | 3 / 4 | 4 / 4 |
| Drain from first enqueue | 112.063 s | 111.852 s |
| Maximum opportunity gap | 200 | 200 |
| Jobs by runner identity | 104/99/89/108 | 108/95/95/102 |
| HTTP calls including probes | 2,427 | 2,428 |
| Execution group CPU seconds | 217.129 | 248.559 |
| Execution group peak bytes | 1,273,282,560 | 1,204,203,520 |
| PostgreSQL peak bytes across both lifetimes | 2,139,348,992 | 2,005,975,040 |
| Final database bytes | 1,913,070,443 | 1,913,250,667 |

The test coordinator killed the controller with its compiler present,
reaped the Go driver and compiler and found no remaining process group.
The replacement was refused before expiry. It finished at epoch 2 after
219 and 218 other deliveries. This demonstrates explicit test-coordinator
cleanup on Linux. It does not establish autonomous worker custody.

At database loss, 32 jobs had finished, 351 were ready and 17 were active
in the database. Sixteen had uploaded artifacts awaiting verification
and one was the interrupted claim. The server had a blocked 4 MiB PUT
and ongoing receipt reads. The PUT and both offline API probes returned
503. All 615 successful request rows matched their pre-crash digest in
each run. The interrupted write left neither a receipt nor a blob. After
confirming rollback the test issued it once more and read the committed
receipt and bytes through the peer. Neither execution nor database
cgroups recorded an OOM kill.

### Diagnosing the missing TLS response

Before filling each queue we delayed a single committed 4 MiB upload's
reply beyond the unchanged five-second write timeout. After 5.105 and
5.104 seconds the client reported `local error: tls: bad record MAC`
on a reused connection, with the request written and no HTTP response
byte. A fresh peer lookup found the committed receipt and all original
bytes both times. We did not retry the upload.

This reproduces a plausible explanation for the [earlier failure](server-read-api/evidence/a6f338d711f34c5ab7734b95b3f06402/contracts.stdout).
In Go 1.27.5, `crypto/tls.Conn.writeRecordLocked` encrypts and advances
the record sequence before the socket write. If that write times out,
`closeNotify` can send an alert with a fresh deadline and a later
sequence than the peer expects. This can look like failed authentication
of the next record. The earlier run lacked server-side timing and a
receipt readback. Its trigger and commit outcome remain unknown.

The [first fault attempt](server-read-api/evidence/7f2247c5ed9c432c833df57165a1b041/result.json)
remains failed. The Go test finished, but the database was down before
the final resource sample. Starting its monitor in a separate transient
scope kept it alive through measurement. Both passing runs include
the final sample and verified cleanup. The [mixed preflight](server-read-api/evidence/12cff49c65e646a9bb4c7a64f5d8848e/result.json)
verified 60,000 responses, 2,000 live leases and 90 deliveries in its
separate 90-second scheduled window. [Publication and recovery](server-read-api/evidence/67c2882e721045369b4986ade84271b7/result.json)
also passed. The five attempts used 593.85 measured seconds. Including
the preceding 11 attempts brings the total to 1,538.83 of 2,400 seconds,
leaving 861.17 seconds.

[B02 #51](https://github.com/gonz0w/codevium/issues/51) remains open.
These tests exercise finite queues, trusted builds, synthetic delivery
and same-volume crash recovery. Uncertain claims, client process loss,
independent protected restore with current authority and fencing, and
the full sustained workload with failures remain unqualified.

### Publication check after integrating the single-server alpha

On December 27, 2026, the [publication and recovery run](server-read-api/evidence/4f75975146bf4cbda8e1d8e4897b9382/result.json)
checked the combined sources from `4132baa` and `84e588a` with the revised
TLS evidence checker. The [input inventory](server-read-api/evidence/4f75975146bf4cbda8e1d8e4897b9382/inputs.json)
covers 261 inputs. Run the default case with
`python3 -B tools/run_retained.py core-server-contracts -- python3 tools/server-contracts.py`
on the admitted local lab.

The first setup (`448bd9e898984ca3abdcfc1b942b4dea`) failed at the first
VM disk query. The VM was offline and cleanup reported unknown ownership.
Before the authorized retry, the operator verified absence of the named
container, volume and private directory. No database test ran in that attempt.

The retry used Linux ARM64, PostgreSQL 18.6 and Go 1.27.5. Two API processes
and a replacement passed the [publication, authority and lost-commit checks](server-read-api/evidence/4f75975146bf4cbda8e1d8e4897b9382/contracts.stdout)
in 15.99 measured seconds. Database peak was 362,266,624 bytes with no OOM
kills. Owned data ended at 135,742,278 bytes. The container, volume and
private directory were absent after cleanup. The VM returned to stopped.

The independent replay check now requires the delayed TLS error, receipt
and five-to-seven-second interval on the same probe line. Both archived
fault runs passed this check. This publication run did not repeat the load
or fault campaign. The earlier fault measurements apply only to their recorded inputs.

The [product report](work-results.json) and [advisory review](security-review.json)
bind 332 inputs on signed source `6c1679c`. The first product attempt stopped
in the race suite because the controller's private mask changed fixture
permissions. With the [CI child mask](../engineering/ci.md), 2,221 cases
passed across 22 race-tested packages, along with three bounded fuzz runs,
six interruptions and 30 schedules. Two historical sampling blockers and
the throughput gate remain open. Independent review and required CI checks
are separate from these local results.
