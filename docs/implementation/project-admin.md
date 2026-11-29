# Project creation through the separate Admin path

This B02/#51 source capability connects the admitted
[typed project-create contract](../milestones/B-production-server/contracts.md#typed-admin-payloads-and-standing-authority)
to the existing separate Admin server, SDK and CLI. A controller can submit one
saved canonical request, retain the unsigned successor snapshot, arrange external
signing and publication, and replay the original body to activate the original
project and receipt. Actual PostgreSQL/RLS, mTLS, signed-successor activation,
restart, protected recovery storage and resource qualification remain required.
Focused inert tests establish source behavior only. This guide grants no runtime
activation or provisioning authority.

Use the already explicit maintenance executable and existing controller profile:

```sh
codevium-admin --mode submit --config EXISTING_CONTROLLER_CLIENT_PROFILE --request SAVED_PROJECT_CREATE_BODY --out FRESH_PRIVATE_RESULT
codevium-admin --mode publish --config PRIVATE_SIGNED_PUBLICATION
```

The separately selected [project authority update](project-authority-admin.md)
uses `--project` with its own route-only target and typed request; creation keeps
the command above without that flag.

The existing [Admin configuration and witness handoff](principal-admin-handoff.md)
describes the separate server, private files, pinned public issuer, publication
configuration and external signer custody. `submit` selects the principal or
project-create schema from the saved body. It creates no ID, deadline, key,
certificate, profile or automatic retry. The ordinary API and local POC routes
remain unchanged. The separate endpoint is exactly `POST /v1/admin/projects`,
with no query, JSON content type, known content length and a 65,536-byte cap.

The project controller must hold **both** `server:projects:create` and
`server:recover` in the current signed registry, with a matching current trusted
client certificate and unexpired standing controller charter. It does not need
`server:principals:manage`; the principal endpoint still requires that capability
and recovery authority. A TLS handshake requires recovery authority plus at
least one supported global maintenance action or an actual current scoped
authority grant, while each HTTP request enforces its own exact capability. The API
cannot upgrade a controller's standing grants or supply recovery signing keys.

The canonical `codevium.admin.project-create/v1` request contains exactly:

| Field | Required value |
| --- | --- |
| `schema` | `codevium.admin.project-create/v1` |
| `request_id` | Saved globally unique 32-hex operation ID |
| `expected_security_epoch` | Exact positive current epoch |
| `expires_unix` | Future Unix deadline for staging a new operation |
| `project_id` | Explicit absent 32-hex project ID |
| `name` | 1..128 UTF-8 bytes without NUL |
| `source_profile` | Exactly `codevium.server-source/v1` |
| `quota_bytes` | Positive int64 within current controller ceiling |
| `charter` | Exact `{actions,budget,deadline,paths}` grant |
| `memberships` | 1..32 unique `{principal_id,expected_credential_epoch,actions}` entries |

All fields must appear. Unknown fields, null replacements, alternate encodings,
trailing input and oversized bodies reject. Charter actions and membership actions
must be sorted unique known capabilities; memberships grant 1..32 actions within
the project charter. Charter budget is a nonnegative int64, deadline is future and
within the controller's standing deadline, and paths are sorted unique canonical
source paths (`.` permits all paths; `[]` grants no source path authority).
No provider policy, arbitrary registry or caller-selected queue limit is accepted.
Membership order is retained in the request identity; the signed registry is
sorted by project and principal identity.

A new project cannot exceed the controller's current `max_total_projects`,
`max_project_quota_bytes`, `project_actions` or deadline. Creation holds the
existing exclusive anchor/meta locks, so concurrent creation cannot independently
spend the same total-project ceiling. The complete signed envelope retains its
16-MiB cap. The installer's initial-registry bounds are not new runtime creation
ceilings. A colliding ID receives the same generic authority rejection without
existing project details. Each referenced principal must already exist, have the
exact expected credential epoch, remain nonrevoked, and carry a current trusted
certificate. Creation cannot enroll a principal or grant actions outside its
issuer's standing authority.

The server records controller/method/route/body digest, original body, expected
epoch and exact full successor snapshot in `security_operations`. It commits
recovering/pending state before returning `202 pending-signature`. While pending,
ordinary public requests remain denied; only the matching authorized controller
and unchanged operation can reconcile this security debt. Retain the original
request and result privately. The result contains the original operation ID,
planned snapshot digest, next security epoch, unsigned snapshot and state.

The operator signs the exact snapshot outside the API and publishes that signed
successor through the existing immutable witness protocol. Replay returns
`pending-signature` if the successor is absent and `pending-publication` if it
exists without a synchronized current pointer. Invalid signatures, mismatched
plans, changed bodies/routes/controllers and other pending operations reject.
Exact pending recovery ignores the original request's staging deadline, while
current controller, principal certificates, membership epochs, delegated charter
and ceilings must still permit the same plan. Fresh DB time is checked after
waits/filesystem IO and before project pending acknowledgements or activation.

Once the exact signed successor is independently published and synchronized,
one transaction inserts the project, immutable charter policy, authority version
and policy epoch 1, quota accounting with zero initial usage/reservations, queue
with installation default active limit **1**, initial epoch-1 memberships, and
current public project keys. Conditional principal epoch/certificate checks and
an exact signed security projection precede conditional anchor/meta/receipt
updates and COMMIT. Existing projects' usage, queues, tasks, claims and resource
incarnation are never reset. No schema or global capacity change is made.

A complete result is a small `200 complete` receipt without the snapshot. Replaying
the same completed operation returns its original receipt under current controller
authority. Any transport or COMMIT ambiguity remains unresolved; retain and replay
only the original operation and body to a fresh output path. Never generate a new
operation/project ID to interpret an unknown outcome as absence. Existing output
files are preserved, and result-retention failures report the dispatched original
operation for recovery.

The SDK exposes `ProjectAdminRequest`, `ProjectAdminCharter`,
`ProjectAdminMembership`, `ValidateProjectAdminRequest` and `SubmitProjectAdmin`.
`ValidateAdminRequest` and `SubmitAdmin` dispatch the two supported saved schemas.
Results share the existing Admin receipt representation. An unresolved project
submission returns `ProjectAdminUnresolved` (the shared unresolved error type)
with the original operation ID and sends the request at most once.

Project authority updates are described in their separately selected guide.
Root mutations, controller provisioning, arbitrary body or registry injection,
runtime activation, workers and production acceptance remain outside this
creation increment. Separate review, admitted integration gates and
full required verification remain open until actually completed.
