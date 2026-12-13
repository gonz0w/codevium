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
- `POST /v1/projects/{project}/commands`: the selected heartbeat implementation
  renews a current task owner's lease using database time. Revision publication
  and every other command remain unsupported over HTTP.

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
unchanged lost-COMMIT classification. Actual PostgreSQL contention/native checks
remain required before publication of this source follow-up.

The BS-01 authentication follow-up reads fresh database time after the principal,
membership and charter lock waits, then re-verifies the client certificate and
its current chain and checks the project charter deadline before returning an
authenticated transaction. Leaf expiry at its exact deadline is rejected, as in
the principal binding check. Discovery refreshes certificate validity without
requiring a project charter. A failed clock read denies authentication. The
scripted transaction and disposable in-memory certificate regressions cover
these completion-time boundaries; they do not qualify actual PostgreSQL waits,
revocation ordering, or certificate/charter expiry during later operation waits.
Those effect-time and native acceptance gates remain open.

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

## Staged first-work workflow

The [owner-approved contract](../milestones/B-production-server/first-workflow.md)
now connects controller-only atomic objective/explicit initial task creation to
root-agent claim, durable context checkpoint, private revision publication and
verified task/revision inspection. Queue slots, ready/active counters, immutable
policy/checkpoint bytes, quota and mutation receipts use the existing PostgreSQL
schema and transaction boundary. Reclaim advances the owner epoch; exact receipt
replay resolves the original request without repeating queue or quota effects.
Heartbeat validates the checkpoint lineage and cannot renew beyond its grant.

`workflow` is a staged application entry point using actual current certificate
authentication and transaction functions. It is deliberately not called by
`ServeHTTP`; no flag or alternate public route activates it. The public API can
still run only the previously exposed discovery/content/receipt/heartbeat
capabilities at their recorded qualification limits. The new workflow cannot yet
be run end to end through a supported HTTP command route. It needs actual
PostgreSQL concurrency/RLS, mTLS, COMMIT-loss and restart qualification followed
by independently reviewed activation under the unchanged native gates. Project
and identity installation, scheduling, governing acceptance and provider delivery
remain separate open production work.

The [focused integration driver](../milestones/B-production-server/first-workflow.md#focused-actual-integration-driver-not-executed)
now supplies the missing whole-workflow case using the existing PostgreSQL/TLS,
COMMIT bridge and process fixture. It is explicit opt-in, uses only an admitted
already-local pinned image with `--pull=never`, and stops/retains its exact owned
container instead of deleting data. It has not executed. The historical
ownership/cache/consumed-attempt holds must be reconciled independently before any
new campaign; changing a run name does not satisfy that precondition.
