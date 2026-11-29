# N02 worker task creation and dispatch — source contract

Admitted for bounded source implementation by the authorized Codevium project
agent, 2026-10-23, within N02 #60 and existing N01/B02 authority. This extends the
staged private workflow; it activates no public route, host, account or credential.

`worker:enqueue` is controller-only and requires current project/objective
capability. Reuse the exact command envelope: required objective/new task/base
revision, expected objective version >=1, worker epoch 0. Payload is exactly
`{kind,checkpoint}`, where kind is build/validate and checkpoint role matches.
Checkpoint candidate is null and reads empty; its canonical context is non-null,
and its grant narrows the current objective and controller grants. The target
revision is a verified published proposal belonging to this objective; it need
not be accepted. Every source path must fit the narrowed grant. No candidate
profile, oracle, host command or runtime authority is accepted in the payload.

Atomically insert a ready root task with that immutable source/checkpoint, reserve
the existing bounded project/global ready slot, charge new checkpoint bytes and
increment the objective version with the original request receipt. Different
requests cannot adopt a colliding task. Current DB time is checked after queue
and quota waits; grant/certificate/deadline expiry rolls back all changes.
Replay reads the original receipt under current authority without creating work.

Named dispatch preparation consumes an explicit original runner claim request and
saved Job ID, not a second scheduler. It prepares the exact job/source packet
under current worker authority and protected Profile, with bounded verified
immutable blobs. Ambiguous claim/source preparation never auto-reclaims or picks
a new identity. A prepared packet is not a start permit: the existing admitted
Boundary must still reserve durable capacity and enforce host effects.

Interrupted-job inspection is read-only, project/actor/original-Job-bound, under
current authority even after the original lease expires. It reads retained
allocation/result and bounded immutable history, checking phase-appropriate proof,
exact retirement observation and preservation of previously observed artifact/retirement
fields. Unknown/mismatched/incomplete
state remains unresolved; a starting record never creates a launch permit.
No inspection frees capacity, retries a phase or changes historical custody.

The worker connection source path uses a dedicated `codevium_worker_login` with
only worker-role membership, NOINHERIT and no Admin/API/installer membership or
ownership/DDL/privileged attributes. Keep `codevium_worker NOLOGIN`. A separate
max-four pool retains existing explicit TLS/SCRAM transport and validates exact
login/session membership at connect and each transaction. `SET LOCAL ROLE
codevium_worker` precedes all authentication/data queries; role/project/actor
checks remain mandatory. No API or installer connection is reused. This is
ordinary source admission within the adopted separate worker trust boundary;
the installer does not create or grant this login. Source work does not create
a login, grant membership or alter any live security setting. Actual DB/RLS/mTLS,
restart, native host and source-equality gates remain mandatory and NOT RUN.
Keep every historical OPEN/UNKNOWN hold, artifact limit and publication freeze.

Source verification uses the existing intercepted production pgx boundary,
strict envelope/receipt tests and affected Go/vet checks. No repeat of the known
native-equality failure is required to record this source increment.
