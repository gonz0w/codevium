# Suite conventions and real delivery capability inventory

R11 findings, October 14, 2026. All sibling inspection is read-only. No endpoint
was contacted, credential read, sibling program executed or infrastructure changed.

## Pinned evidence

[The source inventory](suite-sources.json) records six exact commits and SHA-256
for every selected source/document. Reproduce with `python3 tools/inventory-suite.py`
when those checkouts are available, or provide another home/reference root with
`--reference-root`. This is a research convenience, never a product requirement.
It reads `git show <pinned-revision>:<path>` so uncommitted sibling documentation
cannot silently become evidence. The report notes excluded local edits. CI binds
the committed inventory and generator hashes without needing sibling checkouts.

| Input | Pinned revision | Inspected capability and limit |
|---|---|---|
| FWS / Aervium Core | `46713e661fcd7c0588d4be3c6f7b869cfc7c38f3` | IAM/STS Query implementation and developer health endpoints. Durable identity M2 components are in progress; product persistence is not assembled. |
| FWS Console | `fdb5bfd84bc1ec24d04aab00bd37617b234ea396` | M0 foundation and BSD Classic Go/HTML/HTMX/CSS direction; no production console UI. |
| DNS / Nomvium | `33c95c1609e38ea69e75ba3b2e347e8e604176e5` | Located at `~/DNS`, outside `~/DEV`. Isolated native DNS research and tool programs; no DNS management product or admitted apply API. |
| NAS / Horvium | `97d2781f37325938003ca63206ae46409ea8f0b3` | Read-only management/runtime baseline plus bounded component research. Storage mutation/runtime writer admission remains open. |
| WAF / Aegvium | `7e34dd5fd243a96c5ecd69bba9f31cd5f6ff24d0` | Runnable scoped relayd/Coraza lab companion; appliance/runtime adoption and generic managed configuration API remain unqualified. |
| EdgeWall / Arxwall Core | `9cb27d09159c24e9177de93d9acbe9642e3e7b96` | Authenticated observation/cache API and refresh, native observation components; no general network/firewall configuration mutation API qualified here. |

These statements describe committed source/docs, not a rerun of sibling native
qualification. Historical evidence belongs to its own source, OS and test scope.
No Azure/AWS support or provider endpoint is inferred from a product name.

## Standards reconciliation

FWS and DNS agree on Go, server-rendered semantic HTML, HTMX progressive updates,
project-owned CSS, BSD-3-Clause, local pinned tool installation, signatures/DCO,
explicit design/test admission and independent native evidence. Both describe
BSD Classic: warm red brand, neutral surfaces, system sans-serif, monospace IDs,
compact tables, fine rules, visible focus, light/dark appearance and stable rows.
No UI kit, SPA or animation engine is needed. DNS has no production UI to copy.

At the pinned sources FWS uses Go 1.27.2; DNS uses 1.27.1. Codevium retains its
reviewed 1.27.2 pin rather than downgrading merely to equal a sibling. Python
3.14.7 is shared. DNS and WAF emphasize explicit local/native lanes and have no
GitHub workflow directory at these checkouts; FWS/Core uses self-hosted foundation
CI. Codevium keeps its existing trusted GitHub bootstrap lane and explicit native
gates. Matching suite engineering rules does not require copying every repository's
runner topology or transferring its support claims.

## FWS operation and authentication boundary

The pinned `internal/queryapi/handler.go` admits configured service `iam` or `sts`,
root-path Query GET/form POST, version checks and SigV4 verified principal. The
`internal/identity/store.go` implemented subset and
`docs/milestones/M1-compatibility-identity/operation-scope.md` list 23 operations:

- Users: CreateUser, GetUser, ListUsers, DeleteUser.
- Keys: CreateAccessKey, ListAccessKeys, UpdateAccessKey, DeleteAccessKey.
- User policies: PutUserPolicy, GetUserPolicy, ListUserPolicies, DeleteUserPolicy.
- Roles: CreateRole, GetRole, ListRoles, DeleteRole, UpdateAssumeRolePolicy.
- Role policies: PutRolePolicy, GetRolePolicy, ListRolePolicies, DeleteRolePolicy.
- STS: GetCallerIdentity and AssumeRole.

The developer server has separate literal loopback TLS IAM/STS endpoints and
`/health`, configured identity, audit and bounded request handling. This is not a
public cloud endpoint or ready-to-use Codevium deployment API. An arbitrary ARN,
agent identity or client location grants no FWS permission. Unknown actions fail
explicitly; EC2/S3/Route53/Admin deployment routes are not implemented by this
handler. Planned bhyve instances, object storage, networks and controllers in
architecture documents are not existing service-delivery capabilities.

CreateUser/CreateAccessKey/AssumeRole are not blindly retryable idempotent creates.
The scoped public contract does not invent ClientToken for them. Any future identity
adapter must distinguish lookup, safe retry, fresh allocation and ambiguous outcome.
Never create a new key merely because a previous response was lost.

## Simulator-to-provider contract matrix

| Native lifecycle obligation | Synthetic research evidence | Real integration status / blocker |
|---|---|---|
| Authenticate identity / inspect scope | Signed fixture principals, grants and epochs. | FWS implements bounded SigV4 IAM/STS; Codevium transport, credential lifecycle and adapter are not implemented. |
| Create/observe/update/replace/retire service | Native-plan model and two-adapter dependency fixture. | No qualified FWS compute/service create/update/delete API at the pinned slice. First real service delivery is blocked. |
| Dependency output and readiness | Downstream input binds upstream endpoint; unready upstream blocks effects. | Per-service readiness, endpoint identity, authority scope and generation contracts must exist on real adapters. |
| Storage allocation / attachment | Generic typed synthetic resources; no actual NAS effect. | NAS runtime writes remain denied; no supported dataset/volume mutation is assumed. |
| Network / firewall change | Generic synthetic dependency/preflight checks. | EdgeWall observation/refresh is not network policy apply; mutation and rollback/reconciliation contracts remain future work. |
| WAF route / TLS publication | No real WAF mutation in Codevium; synthetic downstream only. | Scoped lab proxy != generic configuration API; sender trust, TLS, lifecycle and readiness need admitted operations. |
| DNS publication / verification | No real DNS effect; synthetic endpoint binding only. | Nomvium is native qualification research. No supported zone/apply/rollback API is available for Codevium. |
| Drift / import / unknown create | First-batch model and stable-ID recovery fixtures. | Each real operation needs discoverable ownership, idempotency or reconciliation, observed generation and capability evidence. |
| Cleanup / partial failure | Retained failed intent, reverse retirement, preserved foreign resource. | Multi-service compensation, credential revocation, resource absence and native descendant cleanup need real evidence. |

Keep the core lifecycle runnable with only synthetic adapters and no lab names,
checkout paths, external Git/IaC/CI tool or network. The two-adapter fixture meets
CV-T15's bounded research contract; this inventory informs CV-T12/CV-014/CV-015.
Adapter substitution with arbitrary names tests core separation, not real provider
compatibility or a complete distributed transaction. Upstream success stays
visible when downstream fails. Repair/retry or explicitly authorized compensation
is policy, not an automatic claim that the overall deployment rolled back.

## Smallest future real lab qualification

Start with read-only FWS health/GetCallerIdentity inspection against an explicitly
admitted disposable developer endpoint. That could qualify identity/transport only;
it cannot satisfy D01 service delivery. Actual delivery must wait for a pinned,
implemented service resource API and its ownership/readiness/delete contracts.
Keep NAS, WAF, DNS and EdgeWall optional. Do not require a multi-appliance topology
before proving a single supported provider service.

Before running any real integration, record adapter/source versions, endpoint/TLS
identity, scoped disposable principal and secret reference, operation allowlist,
resource namespace, maximum live resources, deadline, attempts, effect/cost budget,
independent health checks and teardown queries. A suggested first identity probe
budget is <= 20 read calls / 60 seconds / zero writes. A future service fixture
must set its own numeric allocation budget before authorization, preserve unknown
outcomes and prove absence of owned resources on cleanup. No real integration or
provisioning is authorized by this inventory alone.
