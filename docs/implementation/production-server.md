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

All supported routes require real TLS 1.3 client certificates and current DB identity/root state
on every supported request, including persistent connections. Ordinary process
restart retains shared authority. A mismatched fresh installer nonce denies
requests. Pooled transactions use shared authority locks and transaction-local
certificate-derived actor/project scope; a held project does not lock unrelated
projects. Immutable content, source identities and honest denials remain required.

The production source validator separately admits 1,024 files/4,096 entries,
1 MiB/file and 32 MiB materialized tree. Reused blobs count at every materialized
path. Path/case/mode/link/hash/canonicality guards are shared with the old validator;
M2's default 50-file limit and fixed execution allowlist stay unchanged. This
validator grants no execution capability.

## Bootstrap and configuration boundary

This slice expects an installer-initialized PostgreSQL authority; the production
installer, complete security witness/controller and activation workflow are not
implemented. The API never creates roles, migrates schema, imports old SQLite or
activates a restore. The embedded DDL must byte-match the exact admitted/executed
schema. Native command/Admin/worker routes remain explicitly unsupported. Binary content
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
product campaign so the two suites do not compete. CI uses this same required path.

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
