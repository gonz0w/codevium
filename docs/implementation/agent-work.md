# K02: authenticated agents and durable work

K02 adds the first protected control authority and machine client to the
[K01 source store](source-store.md), within the admitted
[M2 scope](../milestones/M2-local-kernel/README.md). The current
[work qualification record](work-results.json) binds exact executable inputs;
[the advisory review](security-review.json) covers the actual linked CLI.
K01's source record is historical evidence for its own earlier candidate.

This proof has one authority, one objective, three deterministic agent roles,
eight active work slots, and no source execution or provider dispatch. It uses
the same pinned native macOS ARM64 / Go / Clang / SQLite profile as K01. The
format-1 DDL and admission record are unchanged. Private package boundaries now
separate source/state, security, wire, transport and the deterministic client.

This is the K02 slice description. The current component record also includes
[K03 infrastructure](infrastructure.md): configured synthetic providers can now
recover/fence/reconcile through the broker. Unconfigured authorities preserve the
K02 behavior below. [K04 validation](validation.md) adds opt-in governed source execution and
independent acceptance.

## Start and use

```sh
make tools research-tools
make product
.tools/codevium init-authority --root /tmp/codevium-work
.tools/codevium serve --root /tmp/codevium-work --listen 127.0.0.1:0
```

Initialization returns the objective ID and owner-only credential file paths for
controller, agent-a/b/c, runner and verifier. The server returns its actual endpoint,
mode and fresh incarnation. It installs no service. Stop with SIGINT/SIGTERM.
Only literal IPv4/IPv6 loopback listeners are accepted; no public listener, proxy,
system trust roots, default bearer token or browser mutation session is used.

Use the authenticated client in another process:

```sh
.tools/codevium command --endpoint https://127.0.0.1:PORT \
  --credential /tmp/codevium-work/security/controller.json --request request.json
```

`--request -` reads stdin. Credential bundles contain private keys and stay outside
source/DB/backups. Give each client only its own bundle. These disposable proof
certificates expire after one hour; production PKI/key custody is not qualified.

Every command has all fields, with unused references explicitly null. Generate a
random 32-hex request ID and a wall expiry within the next 60 seconds. For example,
this Python fragment writes a discovery request without reading any private key:

```python
import json, time, uuid
command = dict(action="discover", base_revision=None,
               expires_unix=int(time.time()) + 45, expected_version=0,
               incarnation=None, objective_id=None, payload={},
               request_id=uuid.uuid4().hex, schema="codevium.commands/v1",
               task_id=None, worker_epoch=0)
with open("request.json", "w") as output:
    json.dump(command, output)
```

The client uses the selected certificate as identity. JSON/body/header identity
claims provide no authority. Errors use bounded categories and correlation IDs;
SQL/key errors are not returned. Early identity failures may have an empty request
ID because the body is not consumed before authentication.

## Commands and lifecycle

| Action | Required payload and behavior |
|---|---|
| `discover` | `{}`: supported actions, numeric wire bounds, current incarnation, native source/work facility, empty adapter list. |
| `inspect` | `{id,kind,offset}`: kind `objective` with null ID/zero offset; `task`/`revision` with immutable/stable ID; `blob` with an authorized digest and bounded byte offset. |
| `history` | `{after,limit}`: immutable-ID cursor and 1–100 records. |
| `create-objective` | Controller only, `{budget,deadline}`: activate the initialized proof objective with 1–32 shared units and a logical deadline within 120 seconds; create expiration/cache/status tasks. |
| `claim` | `{}`: agent role, ready work or an expired lease; advance owner epoch/version and issue a <=5-logical-second lease. |
| `checkpoint` | `{context}`: save normalized JSON context while preserving controller-owned grant/candidate/read metadata. |
| `put-blob` | K01's contiguous bounded chunk payload; scope the complete command receipt by certificate principal/objective/request ID. |
| `publish-revision` | `{change_id,dependencies_blob,intent,manifest_blob,parent_id,tree_id}`: verify complete scoped metadata/content, expected identities, parent/read/write sets and current/task path grants, then publish atomically. |
| `publish-candidate` | `{revision_id}`: bind the task's durable candidate/read set and mark proposal work complete; never accept source. |
| `compose` | `{base,members}`: structurally compose exact source under current path grants; full independent acceptance remains required. |
| `materialize` | `{revision_id}`: return a newly allocated opaque scratch ID, with no agent-selected host destination. |
| `delegate` | `{actions,budget,deadline,paths}`: narrow the parent grant and share the objective budget; bounded active work only. |
| `cancel` | `{}`: owned task and descendants, or controller objective cancellation; fence owners and retain outstanding-effect debt. |
| `step` | Controller only, `{advance}`: journal logical time, schedule lifecycle progression and persist deadline/budget/validation blocks. No arbitrary process command. |

`inspect` returns current versions, accepted base, task ownership/lease, checkpoints,
read/candidate context, cancellation and pending-effect count. Read/discovery use
zero numeric preconditions and null task/base/incarnation references. Objective ID
is required except discovery. Task/source mutations bind the active incarnation,
current task version, owner epoch, source/base and unexpired grant/lease. Controller
objective actions bind current objective version and base, with null task ID.

After creation, fetch task IDs through objective inspection. A deterministic client
can then execute each role using its own credential and the same machine contract:

```sh
.tools/codevium agent-fixture --endpoint https://127.0.0.1:PORT \
  --credential /tmp/codevium-work/security/agent-a.json \
  --objective OBJECTIVE_ID --task TASK_ID
```

Run the other two roles with agent-b/c. The fixture saves a checkpoint, uploads a
fixed source-only text proposal, publishes an immutable revision and binds its
candidate/read set. It does not compile or run that text. These K02 role fixtures
are distinct from K04's future allowlisted Go service and independent oracle.
Controller steps progress ready→running→validating, then durably block with
`independent-validation-unavailable` until K04 exists. There is no approval event,
acceptance override or successful-delivery claim.

## Authority and replay boundaries

All requests require TLS 1.3/HTTP 1.1, the pinned CA/server fingerprint, exactly one
principal URI SAN and client-auth purpose. Missing, expired, aliased, unregistered,
rotated or revoked identities fail. The server rechecks wall validity, current
journal/registry/charter and transactional ownership even on reused connections.
Unknown, duplicate, case-aliased, missing, trailing, floating-number and invalid
UTF-8 JSON are rejected; payload schemas require exact tagged fields. The body,
headers, response and deadlines retain the admitted bounds.

Current authorization and incarnation are checked before revealing a historical
receipt. A same-ID changed canonical command conflicts; a duplicate committed
command returns the saved response without advancing generation or charging twice.
Task version/owner checks follow receipt lookup. Expiry/current identity/security
are checked again before COMMIT. A failure returns no successful response or
partially saved checkpoint/source/receipt/event. Retain the request identity for
ambiguous retries; after authority replacement, inspect durable work before issuing
new work against fresh preconditions.

Authoritative checkpoint envelopes separate agent context from controller grant,
role, candidate and read set. Context fields named `grant` cannot elevate scope.
Children cannot widen actions/paths/deadline/budget or continue after ancestor
cancellation. Work commands have zero effect-unit cost: K03 must couple actual
operation reservations/attempts/charges to the same shared budget and current
ownership boundary. No real operation accounting is inferred from metadata tests.

## Restart, owner administration and recovery

Every server startup holds the stable exclusive lock, verifies current private
security inputs, synchronizes journal-before-DB changes, generates a fresh random
incarnation, clears owners and advances epochs/versions. Lease, attempt, spend,
reservation and deadline state do not reset. Clients recover candidates and context
from the store rather than a private transcript. A stale owner/incarnation cannot
publish. Legacy local source commands refuse protected roots; ordinary work and
source operations use the authenticated client. K01 remains usable on unprotected
source-only roots.

Owner administration runs while the server is stopped, using the same lock:

```sh
.tools/codevium rotate --root /tmp/codevium-work --principal PRINCIPAL_ID
.tools/codevium revoke --root /tmp/codevium-work --principal PRINCIPAL_ID
.tools/codevium backup-authority --root /tmp/codevium-work
.tools/codevium restore-authority --root /tmp/codevium-restored \
  --backup BACKUP_DIRECTORY --current-security INDEPENDENT_CURRENT_SECURITY_DIRECTORY
```

Rotation registers a new fingerprint/credential epoch and fences previous work;
the new credential must explicitly claim it. The journal is published by private
write/fsync/rename/parent-fsync before synchronization. A killed synchronization,
missing/corrupt/permissive journal or missing current key blocks mutation/activation.
A lower generation/epoch/logical high-water cannot replace a newer DB mirror.
Charter/contract inputs are controller-governed files/policies, outside candidate
source. Dynamic enrollment and richer policy administration remain later work;
the six initialized proof identities and their rotation/revocation are supported.

Authority backup uses the real driver backup API and an object/snapshot manifest;
source, checkpoints, receipts and accounting are retained. Restore requires a new
private root and independently supplied current security, preserves newer
revocations/time, advances all fences, and returns recovering. Neither secret keys
nor provider state are recovered from a DB snapshot. An unsupported/corrupt snapshot
fails closed. Existing operation/plan/binding rows, nonzero effect accounting or
provider files retain `provider-recovery-unavailable`; K02 cannot activate them or
invent a provider fence/inventory. K03/K05 must qualify that recovery before dispatch.
Hostile same-UID rollback and hardware power loss remain outside the admitted proof.

## Implemented traceability

| Gate | Actual product tests/evidence |
|---|---|
| CV-T04 ownership, checkpoints, replacement | `TestAtomicDuplicateRequestsAndCheckpointCommitFailure`, `TestLeaseReplacementAndRestartPreserveDurableContext`, killed checkpoint helper; compiled server SIGKILL/restart with preserved candidate. |
| CV-T07 bounds, cancellation, no approval transition | `TestDelegationNarrowingCancellationAndSharedLimits`, `TestDeadlineBudgetAndProviderRecoveryAreExplicitBlocks`, three native agent proposals followed by an honest validation block. |
| CV-T11 current security/source/work restore | `TestAuthorityBackupRetainsCurrentRevocationsTimeAndWork`, `TestCurrentSecurityRecheckRevocationGapAndRollback`, killed journal helper, unsafe-security rejection. Provider reconciliation remains K03/K05. |
| CV-T12/CV-T14 discovery and identical machine contract | `TestThreeAgentsUseOneNativeProtocolWithoutPromotion`, `TestEnvelopeLimitsAndForgedIdentityCannotAllocate`, `TestStrictEnvelopeAndPayload`, compiled server/client/agents. |
| CV-011 current credentials and scope | Native TLS identity/CA/alias/expiry/version cases, reused-connection revocation/expiry, rotation/fresh claim, current charter receipt rejection and cancelled/expired COMMIT cases. |
| Parser boundary | `FuzzCanonicalTree`, `FuzzSymlinkBoundary`, `FuzzCommandEnvelope`: bounded smoke runs, not exhaustive proofs. |

`make verify` now checks the current work record while retaining the earlier source
record. Run `python3 tools/product-check.py --explore` for development. Commit
executable inputs, explicitly run `python3 tools/scan-product.py`, then record with
`umask 077; python3 tools/product-check.py --record` and commit evidence separately.
The product lane builds the actual binary, starts real TLS processes, drives three
agent clients, kills/restarts the authority, verifies structural composition and
blocked acceptance, and proves owned process cleanup. K05's full scenario, service
build/oracle, synthetic infrastructure and numerical performance gates are pending.

[ADR 0015](../adr/0015-fresh-byte-credential-derivations.md) permits at most 32
exact-full-byte credential fingerprint derivations per Store. Every access still
reads and hashes current owner-private bytes; journal/registry/epoch/grant/time
and transaction COMMIT checks remain fresh. The map retains only digests and
public fingerprints and starts empty on restart. Warm-tamper and COMMIT rollback
contracts, bounded/concurrent derivations and existing rotation/revocation tests
are included in K05's reviewed matrix. Canonical profile bytes stay unchanged.
