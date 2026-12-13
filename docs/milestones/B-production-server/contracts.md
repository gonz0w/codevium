# Server machine contract

Admitted for implementation, B01, October 18, 2026. These are normative implementation
contracts, not a statement that the endpoints exist. Existing local M2 behavior
and its qualification limits remain unchanged.

## Identity and project selection

Every public/Admin request uses TLS 1.3 and a verified current client certificate.
Reuse `security.Identity`, canonical fingerprints and expiry checks. Bind the peer
to current DB principal/credential epoch and project membership/charter. Agents
never have DB credentials. Check anchor/application activation, current identity
and operation authority before returning data or a historical receipt.

The trusted API sets transaction-local actor from the verified certificate and
project from the normalized route only after authorization. Never accept either
SQL setting from a body/header. Discovery uses only the actor and its own current
membership rows, without an unrestricted tenant scope. API/worker roles are
non-owner, NOSUPERUSER, NOBYPASSRLS and cannot change authority columns. RLS backs
up explicit predicates; it does not sandbox a stolen application DB credential.
Project-scoped public verifier keys are an atomic projection of the security
snapshot; peer grant actions are not exposed to other principals. Snapshot bodies
are Admin-only; API roles can read only their epoch/digest/operation/signature.

| Route | Semantics |
|---|---|
| `POST /v1/projects/{project}/commands` | Strict native command envelope; project-scoped IDs, dependency snapshots, current preconditions and durable receipt. Unsupported actions explicitly reject. |
| `GET /v1/projects?limit=N&after=ID` | Authorized projects ordered by ID; limit 1..32, default 16, optional last returned 32-hex ID. Exact response: `{schema:"codevium.projects/v1",projects:[{id,name,source_profile}],next_cursor:ID-or-null}`. No total/global catalog or foreign names. |
| `GET /v1/projects/{project}/receipts/{request}` | Current authorization and originating principal only. Exact response: `{schema:"codevium.receipt-query/v1",request_id,state,response,status}`. `state` is `committed` with immutable decoded response/status, or `unknown` with null response/status. Unknown means no committed receipt observed, not proof of rollback; another transaction may still be in flight. |
| `GET /v1/projects/{project}/content/{digest}` | Verify complete bounded binary object against canonical blob ID before exposing bytes; current `content:read` capability. `Content-Type: application/octet-stream`, exact Content-Length, quoted digest ETag. |
| `PUT /v1/projects/{project}/content/{digest}` | Publish actual raw bytes with canonical blob identity and durable receipt, without publishing/accepting a revision. Requires `content:write`. |
| `POST /v1/admin/projects` | Current controller `server:projects:create`; create project, charter/quota and initial memberships with one durable operation/receipt. An ID collision reveals no existing project details. |
| `POST /v1/admin/projects/{project}/authority` | Current scoped `project:authority` controller; expected global security epoch and project version; update precisely named grants/charter/quota via the current-security witness protocol. |
| `POST /v1/admin/principals` | Current controller `server:principals:manage`; bind/rotate/revoke one explicitly identified principal and its public certificate/key under the current-security witness protocol. |
| `POST /v1/admin/roots` | Current controller `server:trust:manage`; explicitly add/revoke one public trust root under that same protocol. Root changes do not automatically grant a principal capabilities. |

Project/request/principal/task/operation IDs are lowercase 32-hex. Canonical
content/tree/revision/policy IDs and the existing wire resource incarnation are
lowercase 64-hex. A fresh installer anchor/activation nonce is 32-hex, a distinct
concept from resource incarnation. No cross-project composition follows from
knowing an object digest. No multi-project mutation is implicit.

## Commands and durable replay

The owner-approved [first-work contract](first-workflow.md) fixes the initial
controller creation and root-agent claim/checkpoint/retrieval payloads. Its staged
implementation is not public route activation or native acceptance.

Reuse all exact `wire.Command` fields, schema `codevium.commands/v1`, strict
integer-only JSON decoding, duplicate/case-alias/unknown-field rejection and
explicit null references. Preserve canonical source/payload semantics from the
K01–K04 contracts; never forward a request into the SQLite store. The direct
PostgreSQL implementation must reject each not-yet-implemented action explicitly.

Add server `heartbeat` with payload `{}`, required task ID/owner epoch, null
objective/base references and expected_version=0. It extends only the matching
unexpired owner lease using DB time, without changing task version/checkpoint;
it cannot revive an expired claim. Renewal also validates the current immutable
objective policy and checkpoint lineage, including the heartbeat capability,
path narrowing and all grant deadlines; renewal cannot widen a task grant. A checkpoint changes its own causal version
under the existing ownership contract. Agent and executor claims have separate
30-second leases/10-second heartbeat schedules in the frozen workload.

The receipt digest binds the method, normalized route (including project and
content digest), authenticated principal, request key and canonical full body.
Equivalent JSON object key order has one normalized body. Reject extra path
segments, encoded separators, dot traversal and unsupported query parameters
before route/digest selection. The body cannot select another project's scope.
A request key is scoped to `(project, principal, request)`; same key/changed body
conflicts. Persist the originating action with each receipt so receipt-query authorization
checks that same action. A completed response is immutable; an uncompleted reservation must
roll back rather than survive COMMIT. Never send success before durable COMMIT.
A commit transport error is unresolved, not proof of rollback.

After current security/body validation, return an existing exact receipt before
checking new-mutation expiry/incarnation/stale preconditions. Otherwise a lost
COMMIT could become impossible to resolve once its original deadline passes.
New mutations require the current incarnation, valid expected versions/epochs
and `expires_unix` in `(DB now, DB now+60s]`. GET receipt query resolves an old
request without manufacturing another operation ID. Replay remains subject to
current action authority, so revocation may deny historical results. Preserve
original response bytes/status, including their historical incarnation; return
current activation in `Codevium-Incarnation` and `Codevium-Replayed: true|false`.
Ordinary API restart never rotates DB authority or resource incarnation.

Binary PUT requires `Content-Type: application/octet-stream`, a known
Content-Length 0..33,554,432, and exactly one each of `Codevium-Request-ID`,
`Codevium-Expires-Unix`, `Codevium-Incarnation`. Reject chunked/unknown-length,
duplicate control headers and nonempty query. Bind key, expiry, incarnation,
length and actual recomputed canonical blob ID to the receipt digest. Read/hash
the bounded body even for exact replay; a claimed path digest is not evidence of
actual bytes. Return canonical `wire.Response` with `{id,byte_length}` data;
existing equal content uses no additional project quota. Different bytes under
the same request reject. GET never exposes corrupted/partially verified content.

## Typed Admin payloads and standing authority

All fields below are required (including explicitly nullable fields), strictly
decoded with a 65,536-byte cap. Common fields: `schema`, `request_id` (32-hex),
`expires_unix`, `expected_security_epoch` (positive int64). Admin request digests
also bind method/route/principal. Use the same current-authority exact replay and
ambiguous-operation rules; while recovering, only the matching authorized recovery
controller may reconcile pending security debt. Public agent commands stay denied.
Admin receipt identity is the globally unique operation ID bound to controller
principal/method/route/body in `security_operations` and the signed witness; it cannot be reused by another Admin route/body.

`codevium.admin.project-create/v1` adds `project_id`, `name` (1..128 UTF-8 bytes),
`source_profile` (exactly `codevium.server-source/v1`), `quota_bytes` (positive,
within controller standing ceiling), `charter` and `memberships`. Charter is the exact K02 grant shape
`{actions,budget,deadline,paths}`: sorted known action strings, nonnegative int64
budget, future Unix deadline, and sorted canonical source paths (`.` means all paths; empty means no
source path authority). Actions include the native command action names plus
`heartbeat`, `content:read`, `content:write`, `project:discover`, `project:authority`.
Project discovery requires `project:discover`; raw content access intentionally
covers any blob in that project. Source publication/acceptance still needs its
own action and path authority; uploading bytes grants neither. K03 provider grants
remain separately verified typed infrastructure policy, not an arbitrary Admin
charter field. Unsupported fields/adapter capabilities reject. Membership array
has 1..32 unique entries `{principal_id,expected_credential_epoch,actions}`;
actions are a sorted unique array of known native capabilities (1..32).
References must identify already-bound, current nonrevoked principals. Creation
starts project authority version/policy epoch at 1 and queue active limit at the
admitted installation default (<=16). Queue/global quotas cannot be exceeded by
a project creation body. The controller's charter caps delegated authority;
neither creation nor an agent-authored charter can grant beyond its issuer.

`codevium.admin.project-authority/v1` adds `expected_project_version` (positive),
`charter` (canonical replacement or null), `quota_bytes` (positive or null), and
`memberships` (0..32 explicit patches). Each patch is
`{principal_id,expected_membership_epoch,expected_credential_epoch,revoked,actions}`.
Epoch 0 means absent membership; never overwrite an unknown current grant.
Revoked entries retain identity/epoch/history; an empty patch list never erases
unmentioned members. At least one field changes. Restrictions bump policy and
membership epochs as appropriate and project version; reject quota below current
used+reserved bytes. Credential/key changes project their public key status into
all affected `project_keys` rows in the same authority-activation transaction.

The selected BS-10 project-authority source slice makes the existing patch rules
deterministic. The target is the route's project ID, not an additional body field.
Authorization requires the current controller's target-project membership and
charter to permit `project:authority`, plus recovery capability; authority in
another project or project-creation capability alone is insufficient. The
controller's standing charter separately caps delegated actions, quota and
deadline. These checks do not create a global project-authority capability.

An absent membership with expected epoch 0 starts at epoch 1, including an
explicit revoked tombstone. A changed existing membership advances its epoch
once; an unchanged patch does not rewrite it. Empty action arrays explicitly
grant no rights, while null is invalid. A nonrevoked grant cannot revive a revoked
or expired principal and must fit the resulting project charter and the
controller's delegation ceiling. Revocation may remove access without granting
it. Unmentioned memberships are retained; if charter narrowing would put a
nonrevoked membership outside the resulting charter, reject unless explicit
patches reconcile it. Revoked entries may retain their historical actions;
reactivation must satisfy the fresh grant checks.
Do not silently rewrite unmentioned grants. At least one effective change is
required. Project version advances once; policy epoch advances once for a charter
or quota change. Exhausted counters reject. Quota checks use current locked
used/reserved accounting and a guarded activation update, never a usage value
from an old signed snapshot. None of these transitions resets operational state.

`codevium.admin.principal/v1` adds `principal_id`, `expected_credential_epoch`
(0 only for creation), `class` (`agent|runner|verifier|controller`), `certificate_pem`
(single X.509 leaf), `evidence_public_key` (base64 32-byte Ed25519 key or null),
`revoked`, `global_actions` (sorted unique known controller capabilities, or `[]`),
`controller_charter` (null unless class=controller). A controller charter is exactly
`{schema,delegable_global_actions,project_actions,max_project_quota_bytes,max_total_projects,deadline}`
with schema `codevium.controller-charter/v1`, sorted known action arrays, positive
int64 quota/project ceilings and future Unix deadline. Global actions are only
`server:projects:create`, `server:principals:manage`, `server:trust:manage`,
`server:recover`; delegated actions must be held and delegable by the issuer.
Project actions/ceilings/deadline cannot exceed the issuer's standing charter.
Serialized project creation checks total project count against this standing
ceiling; the body cannot increase it. Current memberships are additionally bounded
by their project charter. No optional arbitrary permission namespace is inferred.
Certificate identity must match the canonical URI; class is bound by the current
signed registry, never inferred from certificate display text. Verify under current trust,
be unexpired and match the supplied public evidence key when applicable.
Revocation increments the credential epoch; rotation preserves principal identity,
uses the new certificate fingerprint, increments epoch and revokes old binding.
No agent private key/certificate minting endpoint is implied. Controller capabilities
are bounded by the issuer; the installer alone bootstraps the first controller.
Never delete the last recovery-capable controller/root set without an independently
verified replacement and retained recovery capability.

`codevium.admin.root/v1` adds `root_id` (canonical certificate fingerprint),
`expected_root_epoch` (0 for creation), `certificate_pem`, `revoked`.
Validate an actual CA certificate, fingerprint and bounded 16-KiB DER size;
root status/epoch changes use the witness before acknowledgment. Rotation/revocation
checks current chains again on requests, including persistent TLS connections;
a connection established before a root change cannot bypass current authority.

The server constructs the next full public registry from current SQL state and
these bounded mutations; it never accepts an arbitrary agent-supplied registry
that could erase unknown rights. Persist pending security operation/body/controller
and planned snapshot before leaving the initial transaction, so a replacement
controller can finish the same operation. The independent witness protocol,
minimum recovery floor, locking and fail-closed activation are normative in
[recovery](recovery.md). A privileged restore command is a documented maintenance
boundary using fresh credentials; it cannot skip current security, full content
verification or unresolved-resource reconciliation. It is not a public agent API.

## Content, overload and errors

Metadata command cap 65,536 bytes; response cap 1 MiB. The separately admitted
server source profile permits 1,024 files, 4,096 entries, 1 MiB/file, 32 MiB/tree,
1 MiB canonical manifest. The trusted 128-file Go/HTTP execution profile is
[specified independently](workload.md); M2's 50-file execution allowlist stays fixed.

Before reading/querying large content, acquire project/request admission and an
aggregate byte reservation: eight times object length against 256 MiB per API.
Only one maximum object fits. Use stored length metadata before a GET allocation;
verify stored length and fresh hash before output. Release counts, reservations,
owned buffers and SQL transactions on every exit/cancellation. Hash once per
transfer; do not JSON/base64 expand binary data, sort full objects, or repeatedly
reload a blob for network chunks. Set request/SQL/write deadlines. Separately gate
observed total API RSS at 512 MiB; BS-T05 must measure actual driver copies.

Queue/pool/byte/quota admission yields classified 413/429/503 with bounded retry
hints and no success receipt. Use safe identity/scope/stale/claim/body/limit/
recovery/unavailable categories; never expose raw SQL, another tenant's IDs,
credentials or stack traces. Do not label an unresolved commit as rejected.
The console renders these same API responses. BS-T01..10 must verify actual
multiple processes and faults; the direct-SQL probe does not pass those gates.
