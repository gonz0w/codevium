# Updating project authority through Admin

The selected B02/#51 source capability implements
`POST /v1/admin/projects/{project}/authority` under the existing
[typed Admin contract](../milestones/B-production-server/contracts.md#typed-admin-payloads-and-standing-authority).
It uses the same separate maintenance server, saved exact requests, externally
signed witness, durable pending operation and original receipt as
[project creation](project-admin.md). This is source capability, with inert test
evidence only. Actual PostgreSQL/RLS, mTLS, independently protected witness,
signed-successor activation, restart and resource qualification remain required.
No live authority or service is activated by this increment.

A saved `codevium.admin.project-authority/v1` body has exactly these fields:

| Field | Value |
| --- | --- |
| `schema` | `codevium.admin.project-authority/v1` |
| `request_id` | Original globally unique 32-hex operation ID |
| `expected_security_epoch` | Exact positive current security epoch |
| `expires_unix` | Future Unix staging deadline |
| `expected_project_version` | Exact positive current project version |
| `charter` | Exact canonical `{actions,budget,deadline,paths}` replacement, or `null` |
| `quota_bytes` | Positive replacement limit, or `null` |
| `memberships` | 0..32 explicit patches, including `[]` |

Each membership patch is exactly
`{actions,expected_credential_epoch,expected_membership_epoch,principal_id,revoked}`.
Every field, including nullable fields, must appear. Arrays cannot be `null`.
Actions are sorted unique known capabilities; paths are sorted unique canonical
source paths. Unknown fields, arbitrary registries, alternate encodings and bodies
above 65,536 bytes reject. **The project ID is route-only:** it is not an extra
body field, and changing the target changes the immutable operation digest.

Submit with an existing controller profile, explicit target and fresh private
result path:

```sh
codevium-admin --mode submit --project EXPLICIT_32_HEX_PROJECT --config EXISTING_CONTROLLER_PROFILE --request SAVED_AUTHORITY_BODY --out FRESH_PRIVATE_RESULT
```

`--project` is accepted only for an authority submission. Principal and creation
requests retain their target-free commands; serve/publish reject this flag.
The CLI checks saved shape and result-retention prerequisites before opening the
profile. It does not generate credentials, IDs, deadlines or retries. Existing
output is retained and aliased output-parent paths reject before dispatch.
The SDK provides `ProjectAuthorityRequest`, `ProjectAuthorityMembership`,
`ValidateProjectAuthorityRequest(target, body)` and
`SubmitProjectAuthority(ctx, target, body)`. `ValidateAdminTargetRequest` and
`SubmitAdminTarget` select this schema only for a nonempty validated target;
existing `ValidateAdminRequest`/`SubmitAdmin` APIs preserve principal/create use.
No arbitrary route parameter is exposed.

The current controller must hold `server:recover`, have a current matching trusted
certificate and standing controller charter, and have `project:authority` in
**both** the target project's current membership and current charter. A global
creation/management action or another project's grant cannot authorize this
request. TLS admission accepts recovery plus a supported global maintenance action
or an actual current scoped authority grant; HTTP always checks the exact target.
Standing delegation ceilings separately bound new project actions, quota and
deadlines. Current scoped authority alone cannot increase those ceilings.

Patch behavior is explicit:

- `null` charter/quota retain the current values; `[]` memberships retains all
  unmentioned memberships. At least one effective change is required.
- Existing membership patches require the exact membership epoch; absence requires
  epoch 0 and starts at 1, including a revoked tombstone. Effective membership
  changes increment once; unchanged patches retain their epoch and SQL rows.
- Credential epochs always match the current signed principal record. A nonrevoked
  grant requires a current nonrevoked trusted principal and fits the resulting
  project charter and controller delegation ceiling. Revocation can remove access
  without granting the removed action; it retains identity and public history.
- Narrowing a charter rejects if any retained nonrevoked membership would lie
  outside it. Include explicit patches to narrow or revoke those memberships;
  the server never silently changes unmentioned grants.
- Project version increments once per effective operation. Policy epoch increments
  once for an effective charter or quota change. Counters that would overflow
  reject; unrelated unchanged counters do not advance.

Before staging and activation, the transaction locks and reads **current**
`project_usage` limit, used bytes and reserved bytes. A proposed limit below
used+reserved rejects, including reservations accumulated since the signed snapshot.
The final limit update guards the original limit and current used/reserved values;
it never resets either counter. Charter policy bytes are immutable: an identical
previously retained policy may be reused only after exact readback. Conditional
project version/policy/charter and membership/credential fences precede the exact
signed SQL authority projection and conditional anchor/meta/receipt COMMIT.
Queues, tasks, claims, allocations, global capacity and resource incarnation remain
untouched.

The first successful submission commits `recovering` state and the exact full
unsigned successor before returning `202 pending-signature`. Arrange signing and
publication outside the API through the existing
[witness handoff](principal-admin-handoff.md), then replay the same target and
saved body. Missing signatures/publication remain pending; mismatched witnesses
reject. The original staging deadline does not prevent exact pending recovery,
but fresh current controller/scoped authority, principal records and quota usage
must still permit the same plan. DB time is refreshed after waits and filesystem
IO. A completed operation returns its original `200 complete` receipt without
performing another authority update only while current target authority remains.
A caller whose own scoped grant was removed is denied on a later replay.

Transport, COMMIT and result-retention ambiguity remain unresolved. Retain the
original request, target, operation ID and partial results; reconcile that exact
operation to a fresh output path. Do not substitute a new ID or operation for an
unknown outcome. Existing historical receipts and failed evidence remain intact.
Root/controller management, new capability/schema/policy architecture, signing-key
custody, live grant/project/service effects and production acceptance are outside
this source batch. Separate review and full integration gates remain open until
actually completed.
