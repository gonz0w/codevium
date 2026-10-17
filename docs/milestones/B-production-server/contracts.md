# Draft server machine contract

Status: Draft B01 design, October 16, 2026. No endpoint below is implemented or
admitted by this document. It defines the concrete next server contract; the local
M2 endpoint and qualification limits retain their existing behavior.

## Identity, project selection and requests

Every public and Admin request uses mutual TLS 1.3 with a verified current client
certificate. Reuse canonical `security.Identity`/fingerprint/expiry checks; bind
the peer to current database principal, credential epoch and project membership.
Agents receive no database credentials. An authenticated controller capability,
not a routine human approval, authorizes project provisioning and grant changes.
The installer alone bootstraps the first trust/admin binding and schema; later
console/CLI/controller actions use the documented API boundary.

| Route | Contract |
|---|---|
| `POST /v1/projects/{project}/commands` | Execute the existing strictly decoded native command envelope in the selected project. Objective/task/revision/evidence IDs, dependency snapshots and receipts must all belong to that authorized project. Unsupported actions fail explicitly. |
| `GET /v1/projects` | Return a bounded, cursor-based list of currently authorized projects only. Discovery must not require enumerating unauthorized project IDs or setting an unrestricted tenant scope on an ordinary pooled connection. |
| `GET /v1/projects/{project}/content/{digest}` | Return one complete bounded binary object after current authorization and fresh byte/hash verification. No JSON/base64 expansion or per-network-chunk full reload. Integrity failure returns no content. |
| `PUT /v1/projects/{project}/content/{digest}` | Publish bounded raw bytes with a required content length and scoped request key. Compute the existing canonical blob identity, verify it against the path and publish content/receipt atomically. This does not publish/accept a source revision. |
| `POST /v1/admin/projects` | Controller with current `server:projects:create` authority creates a project and its charter/quota/initial memberships with one durable receipt. Request payload selects the intended new project ID; never return arbitrary existing project details on ID collision. |
| `POST /v1/admin/projects/{project}/authority` | Current authorized security controller updates project grants/charter/epochs with expected versions. Restriction/revocation waits for in-flight shared locks and fences subsequent requests. Preserve durable security-change/export debt until independently recoverable. |

Project IDs use the existing opaque ID format; content/revision IDs preserve the
existing canonical source hashing and object format. Server paths add an access
boundary without rewriting immutable identities. The exact typed Admin payloads,
SQL grants/discovery policy and independently recoverable trust protocol are
remaining admission inputs; these routes cannot ship as permissive placeholders.
No cross-project composition is inferred from possession of an object digest.

The command body retains `wire.Command`'s bounded schema/field validation and
explicit nulls; select the project in the URL, never from an agent-controlled SQL
scope. Include method, normalized route/project, principal and canonical command
body in the receipt digest. The same request ID in another project is a distinct
scope, never a way to retrieve a foreign response. Body changes under the same
project/principal/request key conflict. Revalidate current security before replay.
No successful response precedes durable COMMIT; a lost acknowledgement is an
unresolved request to query/replay with its original key.

The server incarnation lives in durable server authority state. Ordinary API
process restart does not rotate it or invalidate every other process's claims.
Independent restore/recovery activation advances the recovery generation and
reconciles current trust/resource fences before agents can mutate again. Lease
expiry and claim replacement use database time and owner/attempt epochs. A local
API clock or hostname never identifies authority.

## Content and overload boundaries

Keep the metadata command cap at 65,536 bytes and response cap at 1 MiB; binary
content uses the separate route and a 32-MiB object cap. The server profile's
128-file capacity fixture needs its own explicit validation and execution profile;
M2's fixed 50-file verifier is not automatically widened. Canonical identities,
causal references and independent HTTP oracle expectations remain test contracts.

Require known length before allocating an upload. Acquire both project/request
admission and an aggregate per-API byte reservation before reading or querying
large content. The candidate reservation is eight times uncompressed object size,
with a 256-MiB aggregate reservation per API; only one maximum-size object fits
at a time. This includes allowance for driver/decoder/hash/transient copies observed
in the lab, rather than pretending a 32-MiB object consumes only 32 MiB of RSS.
Keep a separate 512-MiB observed total API RSS budget. Measure actual concurrent
transfers in BS-T05 and revise an unproved copy factor through a recorded decision,
not by silently admitting more memory. Release reservations on every exit path.

Use database metadata for content length before reserving a read. Reject inconsistent
stored lengths/digests before exposure; the database must constrain length to the
admitted maximum. Quota exhaustion and count/byte/pool admission failures are
classified 413/429/503 outcomes with bounded retry hints and no success receipt.
A canceled client cannot leave unbounded body readers, held SQL transactions or
per-project reservations. Stream verified output with deadlines and release the
owned buffer even if the peer disconnects. A future range/chunk protocol requires
its own integrity and memory contract rather than repeating the local fixture's
full-blob load for every chunk.

## Response and error ownership

Reuse canonical machine response categories and durable response serialization.
Return only safe categories for identity/scope/stale-base/claim/body conflicts,
limits, recovery and transient availability; keep SQL, credentials, unrelated IDs
and stack traces out of public errors. An internal commit error cannot assert a
negative effect outcome. A read with no scope must not become a global catalog.
The console renders these same outcomes through the control API.

The TDD must execute these routes across multiple real API processes, including
current certificate changes, authorized discovery, foreign IDs, pool reuse,
ambiguous commit, streamed content cancellation and overload. The direct-SQL lab
has not passed those tests. This document narrows the remaining design work and
does not substitute a proposed wire contract for an admitted implementation.
