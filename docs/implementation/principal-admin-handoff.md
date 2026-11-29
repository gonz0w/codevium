# Principal enrollment and rotation handoff

This guide describes the principal-management subset. The separately selected
[project-creation source path](project-admin.md) reuses the same witness handoff;
project-authority updates and root mutations remain unsupported.

This B02/#51 BS-10 source increment implements the non-controller principal
subset of the admitted [Admin contract](../milestones/B-production-server/contracts.md#typed-admin-payloads-and-standing-authority)
and [security witness protocol](../milestones/B-production-server/recovery.md).
It connects an explicit maintenance listener, a saved-request client, durable
PostgreSQL pending work and externally signed witness publication. Actual signed
successor/DB/TLS/restart, independent recovery storage and platform qualification
remain **NOT RUN**. Full BS-10, required verification, separate review and assembled
design admission remain open. This source does not enable a service or provision
any login, role, credential, certificate or signing key.

The executable has three explicit operations:

```sh
codevium-admin --mode serve --config PRIVATE_ADMIN_SERVER
codevium-admin --mode submit --config EXISTING_CONTROLLER_CLIENT_PROFILE --request SAVED_ADMIN_BODY --out FRESH_PRIVATE_RESULT
codevium-admin --mode publish --config PRIVATE_SIGNED_PUBLICATION
```

`serve` is a separate optional maintenance server. The ordinary production API,
its DB pool, public routes and local POC remain unchanged. Its configuration has
exact fields `activation_nonce`, `admin`, `listen`, `schema`,
`server_certificate`, `server_key`; schema is `codevium.admin-server/v1`. `admin`
has `database` (the existing explicit verified-TLS/SCRAM configuration),
`issuer_public_key` (base64 Ed25519 public pin), `minimum_epoch` (positive int64)
and `witness_directory` (clean absolute existing protected recovery directory).
The TLS pair is an existing server identity. The independent recovery signer
never enters the API process or its configuration.

The separately provisioned `codevium_admin_login` must be NOINHERIT, with only
SET membership in the existing NOLOGIN/NOINHERIT `codevium_admin` capability,
without ADMIN/INHERIT membership options, elevated flags, schema/database CREATE
or application table ownership. The Admin role cannot itself be a member of
another role. The implementation supplies no provisioning/grant command. Its
pool has at most two connections and its request/handshake admission has two
slots. Revalidate role safety at connection and transaction entry. DB statements
are bounded, HTTP requests have a 30-second context, publication/lock acquisition
has a 30-second CLI context; a blocked kernel fsync is still an operational
containment concern requiring native qualification.

The current controller must possess both `server:principals:manage` and
`server:recover`. This is a deliberately narrower source subset than the full
Admin suite: every selected operation can also reconcile its own recovery debt.
An initial recovery-only controller is insufficient. The installer can admit
the required standing controller capabilities through its existing signed public
registry contract; this increment cannot upgrade its issuer or capabilities.
Every handshake and request verifies the pinned signed current snapshot,
nonce/epoch/digest, exact SQL authority projections, current trust, public
certificate binding, controller class and standing charter against fresh DB
time. Only this maintenance path can authenticate while pending. Ordinary API
requests continue to reject recovering state on every replica and connection.

`submit` consumes the existing private mTLS client profile and a retained canonical
`codevium.admin.principal/v1` body, with exactly the fields already specified in
the contract. It neither generates a request ID/deadline nor prepares or mints a
credential. The selected classes are `agent`, `runner`, `verifier`; controller,
root, project and membership mutations are unsupported. The new public leaf
must have the same principal identity, current trusted client-auth chain and
matching optional evidence key. Enrollment requires expected credential epoch 0
and an absent ID; replacement requires the exact current epoch and unchanged
class. Non-controller global actions are `[]`, controller charter is `null`.
Rotation/revocation increments credential epoch; new enrollment starts at 1.
Unmentioned principal and membership records are preserved. Enrollment alone
grants no project access; membership editing remains separate unimplemented Admin
work. Unrelated expired agent certificates do not prevent renewal of a selected
principal with a new current public leaf. Current controller/root authority and
the requested new leaf are always rechecked.

`POST /v1/admin/principals` accepts only the exact route, no query, JSON content
type, known length and at most 65,536 bytes. It takes exclusive anchor then meta
authority locks before constructing the next full registry from the exact signed
current registry, checked against current SQL roots/principals/projects,
memberships, current charters/quota and derived public keys. It stores the global
operation ID, controller, POST/route/body digest, exact request and complete
planned snapshot, and commits recovering/pending state **before** returning it.
The digest hashes canonical `{body,method,principal,route}`, with body encoded as
base64 exact canonical request bytes. No caller-supplied registry is accepted.

The canonical response fields are `operation_id`, `planned_snapshot_digest`
(SHA-256 of the unsigned canonical snapshot), `security_epoch`, `snapshot`
(base64 public bytes or explicit null) and `state`. HTTP 202 reports
`pending-signature` or `pending-publication`; both are durable pending debt, not
an acknowledged security change. The unsigned snapshot uses the existing witness
snapshot schema, exact operation/body/controller binding, epoch +1 and the digest
of the complete previous signed envelope. Its aggregate bound remains 16 MiB;
the result framing bound is 24 MiB to accommodate base64. A completed HTTP 200
receipt has `state=complete`, `snapshot=null` and the same plan identity/epoch,
remaining below the existing SQL receipt's 1-MiB bound. Client framing, operation,
epoch, planned digest and pending body/controller binding are checked. Pending
snapshot bytes are retained in a fresh private, exclusive, fsynced output file;
only a brief path/status is printed. Existing/partial files are retained. If
dispatch or output retention is uncertain, retain the original request and
inspect/replay only that operation into a fresh result path. No redirect,
transport body replay, ID change or automatic publish follows.

The operator's existing external signing process reviews and signs those exact
canonical snapshot bytes using the separately held recovery private key and
constructs the existing `{schema,signature,snapshot}` envelope. This executable
accepts only the resulting public envelope. `publish` configuration is canonical
JSON with exact fields `issuer_public_key`, `minimum_epoch`, `previous` (base64
complete previous envelope), `schema` (`codevium.admin-publication/v1`), `witness`
(base64 complete externally signed successor) and `witness_directory`. It is
bounded to 48 MiB for two base64 public envelopes. No signer/private-key option
exists. Retain the original public publication input and exact recovery
destination across failures.

Publication verifies both signatures, configured floor, consecutive epochs and
digest chain, then takes the existing never-unlinked witness flock. It requires
the exact previous immutable envelope and current pointer, rejects unexpected or
newer retained artifacts and conflicts/partial files, exclusively creates and
fsyncs the next immutable `epoch-N.json`, fsyncs its same-operation pointer
candidate, renames `current.json`, fsyncs the parent and verifies readback. Exact
replay re-establishes synchronization. Historical epochs are retained; no cleanup,
replacement lock, truncation or rollback exists. The bounded POSIX inventory
supports at most 65,536 directory entries; reaching it fails closed and requires
a separately admitted retention decision. This does not establish independent
storage protection, retention or shared-filesystem/HA support.

Repeat `submit` with the **same saved body and controller profile**, selecting a
fresh output result. A current authorized same-operation replay can continue
after the original request deadline; fresh expired requests reject. It re-plans
against current authority, requires exact planned bytes, verifies the signed
successor and current witness pointer, then independently re-syncs exact witness
files/directory under the same exclusive flock. A signature or a callback is
never substituted for witness durability. Missing/unpublished witness returns
pending; conflict or unknown newer witness fails closed and retains debt.

After filesystem waits and again after SQL projection waits, fresh DB time,
controller standing authority, chains and requested leaf are rechecked. One
transaction appends the immutable snapshot, conditionally updates the selected
principal, updates **every** affected `project_keys` row from current memberships,
checks complete signed projections, advances anchor/meta epoch/digest and writes
the complete receipt. Revocation is projected as principal OR membership
revocation. Memberships, work, usage, queues, nonce and resource incarnation are
not rewritten. A stale conditional update rolls back the entire activation.
An unknown COMMIT is `commit-unknown`, never a success or proof of rollback;
replay the exact operation to observe its stored receipt or retained pending debt.
Changing body, actor, route or expected epoch under an existing ID rejects.
While another operation is pending, no new mutation or unrelated receipt proceeds.

The focused tests use static public historical epoch-1 bytes and a fixed
historical clock, pure registry transformations, intercepted HTTP and scripted
pgx phase boundaries. The historical controller has recovery authority only:
the real signed-parent path correctly rejects its missing management capability.
Constructed authorized state tests isolate pending/activation SQL phases without
claiming a valid successor signature. No private key, key generation, signer,
live TLS, DB, listener or worker is used. A valid externally signed successor and
real DB/TLS/restart/lost-ack/independent storage qualification remain mandatory.
