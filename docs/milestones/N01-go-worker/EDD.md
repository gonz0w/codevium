# N01 Go-service worker design

`internal/worker.Run` connects existing source preparation to bounded guest input,
actual artifact export/hash, mandatory external durable artifact custody, sequential
build/test retirement and an external HTTP oracle. `cmd/codevium-job-guest` is the
fixed image entry. There is deliberately no registered host launcher or active
production route: an absent admitted `Boundary` returns unavailable before effects.

## Versioned data

`codevium.worker-job/v1` binds project/objective/task/owner/job, epoch, lease,
policy/profile, revision/tree and the independently specified oracle. Job shape
validation is not authentication. `Boundary.Reserve/Check` must verify the exact
revision/tree relationship, current claim/charter and fresh authoritative DB time,
including effect-time/revocation checks; trusting a caller's lease timestamp is invalid.

`codevium.worker-profile/v1` binds FreeBSD/amd64 plus exact raw SHA-256 identities
of monitor, firmware, build image, test image, guest agent and compiler. It includes
an exact isolated private IPv4 oracle target at port 8080 and positive resource
limits with no defaults. Shape validity is not facility admission. Exact OS/kernel,
image configuration, host topology, device/network policy and all limits must be
pinned by separate native admission before any production Boundary registration.

The framed `codevium.worker-input/v1` and `worker-output/v1` use a four-byte
big-endian canonical-JSON header length (maximum 1 MiB), followed by bounded raw
source or artifact bytes. Build input binds the canonical tree and sorted unique
blob lengths/hashes; test input contains only the artifact and job. Output binds
job and phase plus artifact length; no guest `passed` or signing field exists.
The external channel must bound time/IO/logs before buffering, not read unbounded
serial output. Test response means process-start acknowledgment, not readiness.

`codevium.worker-result/v1` is unsigned: job/profile/oracle identities, artifact
blob/raw SHA-256, durable artifact receipt, retirement observations and an outcome.
Before test start, `StoreArtifact` receives actual bounded bytes and must durably
store/read back outside the guests under project authorization. Its receipt binds
job/epoch digest, profile, blob and raw hash. Lost/mismatched acknowledgment leaves
the original job UNKNOWN without a second store/test attempt. The backend must
retain the original receipt and bytes for exact read-only reconciliation, retention
and later authorized retrieval; no production custody backend is registered here.

## Execution and trust

A mandatory external `Boundary`/`Reservation` owns one durable allocation including
historical unknown debt. It supplies only admitted fresh disks/monitor/firmware
and an isolated test tap. It must verify exact file identities/inodes, disjoint
fresh build/test disks, enforce no host-home shares, no ambient network/host-service
access, aggregate CPU/memory/disk/descendant/monitor limits and bounded attributable
shutdown. Constructed bhyve flags are launch data, not proof of those controls.
Build has no NIC; test permits only admitted service/oracle communication, with no
Internet, host service, provider, signer or control database reachability. Guest
stdin/serial receives no credentials, host path mounts or authority to sign.

The unprivileged FreeBSD/amd64 image entry verifies installed agent/compiler hashes,
materializes exact source into a fresh private directory, runs fixed offline Go
argv with private HOME/TMP/cache/modules and cleared environment, and exports the
artifact. Go uses module readonly, no work file, proxy/sum/VCS off and local pinned
toolchain. Candidate-controlled service execution occurs only in the separate guest.
CPU/file/descriptor/log limits inside the guest are defense in depth. Guest OS/hash
checks are image-entry preconditions, never independent containment proof.

The external HTTP oracle uses only the profile's fixed private target, no proxy,
redirect or credential. It retries initial read-only health transport unavailability
at most ten times, 100 ms apart, within the original test deadline. HTTP responses
are evaluated without retry. GET /healthz must be 200 with exactly `healthy\n`,
GET /missing 404 and POST /healthz 405; POST is never retried. Responses are capped
at 4 KiB with 8 KiB headers and one-second request timeouts. A guest cannot certify
itself. Independent governing acceptance and protected signing remain unavailable
until separately admitted issuer authority exists; a passed result is an observation.

## Bounds, recovery and capacity

Existing B02 ceilings are unchanged: source download <=1 MiB,
build <=10 wall/12 CPU seconds, facility <=16 CPUs/16 GiB/64 GiB storage and total
qualification <=2400 seconds. N01's artifact protocol maximum is the existing
16-MiB governed validation ceiling (`internal/validation/runner.go`), with an
explicit positive per-profile cap; it is not a runtime-profile adoption. B02's
unchanged planning workload assumes 4-MiB artifacts. The actual stripped first
FreeBSD service compiled to 5,779,626 bytes: it currently does not fit that B02
planning assumption. A later N01 profile admitting a larger artifact cannot count
as passing the unchanged B02/CV-T17 workload. Workload-fit resolution requires its
own truthful admission/evidence, never a silent budget adjustment. Protocol
log/header caps are each <=1 MiB. Positive
boot, build, test, artifact-transfer and cleanup limits must be supplied explicitly.
The outer bound is `2*boot + build + test + transfer + 3*cleanup <=2400`; two
retirements plus a possible final Hold share the original absolute deadline.
No numeric runtime profile is adopted by these ceilings or the synthetic tests;
monitor/boot/storage/retention reserves must fit an exact reviewed execution packet.

Attributable build retirement precedes test allocation/start. Both independent
retirement proofs bind guest name, phase, job digest and profile. Unknown start,
transfer, authority, custody or retirement holds the original reservation and
artifacts; it never releases capacity or starts a replacement under a new name.
Finish durably records both retirements and custody before releasing capacity.
A lost Finish acknowledgment returns UNKNOWN without another Finish/Hold mutation.
Guardian cleanup is bounded containment work only; no destructive disposal is
implied. Controller restart cannot erase historical OPEN/UNKNOWN debt. Actual
B02 database authority, native enforcement, durable custody and issuer adapters are
remaining indispensable integration work, not replaced by the intercepted tests.

## N02 concrete B02 custody mapping — source increment

The acceptance subset was recorded before implementation in the owning N02 #60
work packet. `internal/server/worker_artifact.go` now supplies the concrete
PostgreSQL transaction and a private application entry; no public dispatcher or
host Boundary registration calls it yet. It is not native evidence.

Protected coordination supplies the admitted Profile. The original retained
request binds the full Job, resource incarnation, request ID/deadline, artifact
blob and raw SHA-256. Only the explicit project action `worker:artifact` and
runner class may mutate. The signed fresh initializer can express this narrow
project action; it is never a global/wildcard action. Defining it in source does
not register a credential, membership, issuer or actual live grant.

For the first mapping only root build/validate tasks are supported. Descendants
are rejected by the SQL predicate; later lineage support must preserve every
ancestor grant and remains missing source work. The transaction locks the current
objective/task and verifies owner/epoch/lease, cancellation, source revision/tree,
objective policy and a valid narrowed role-specific checkpoint grant. Fresh DB
time is checked after quota waits and in final receipt SQL. Mutation expiry is
bounded by the request, lease, immutable grants, objective and the currently
verified certificate chain. No client wall clock or manifest grants authority.

The existing PostgreSQL blobs, project_usage and requests tables atomically store
actual bytes, exact-byte readback, storage charge and the immutable original
receipt. No schema, second object store or acceptance/evidence table is added.
The private application entry commits, then reads committed bytes through the
existing authenticated content path before returning custody acknowledgment;
readback failure remains unresolved. The caller must already have explicit
content-read authorization; no permission is added implicitly. Its body-derived
receipt ID binds job/profile/blob/raw SHA and length without a signing key.

Exact duplicate replay checks the original request digest/receipt and current
chain/charter, but does not require the old lease/request to remain live. A lost
COMMIT acknowledgment never causes a second mutation. Existing actor/action-scoped
receipt GET can recover the original response and existing content GET retrieves
verified bytes; worker receipt lookup now rejects current chain expiry after waits.
These reads neither authorize a new job nor establish governing acceptance.

Meaningful source tests use the existing intercepted pgx boundary and actual signed
synthetic registry validation. Actual PostgreSQL/RLS/mTLS/concurrency/COMMIT-loss,
protected storage, concrete host allocation/enforcement, task creation/claim,
result/retirement integration and native qualification remain NOT RUN/incomplete.
The first-service/B02 planning-artifact mismatch and every publication/main hold
remain unchanged. No source-only stage closes N02, N01, G02 or B03.

The production SDK now supplies `Client.WorkerArtifact` using the existing receipt
and content GETs. It requires the persisted expected job/profile, shares the typed
custody record with the producer, bounds download to the recorded artifact length,
and verifies blob/raw hashes, length and stable current incarnation before exposing
bytes. Historical receipt incarnation remains separate. Unknown receipt returns
unresolved with no mutation/retry. This is concrete read-side application source;
the mutation entry and actual host remain unactivated.

## N02 runner claim and renewal — source continuation

The existing private workflow now maps root `build`/`validate` tasks to runner
principals, and root `agent` tasks to agent principals. Writes reject a class/kind
mismatch; worker checkpoints must have the exact task role and a non-null assigned
immutable revision belonging to that objective. That candidate revision need not
already be accepted. Agent accepted-base and publication checks stay unchanged.
The existing queue, attempt cap, task version/owner epoch, narrowed grants,
original receipt and 30-second database-time lease remain authoritative. No new
build-task creation API or automatic scheduler is introduced here.

Runner heartbeat renews only an unexpired owned root worker task, bounded by the
immutable objective/checkpoint/current charter and verified certificate chain.
It changes neither causal task version, checkpoint nor owner epoch. The Job keeps
its original claim lease snapshot and digest: artifact custody checks that the
current same-epoch lease has not regressed and is still live, rather than demanding
equality with the historical snapshot. Original claim/checkpoint/heartbeat receipt
replay needs current authority/chain but does not require the historical request or
lease to remain live. No replay starts a guest or changes allocation debt.

This supplies real staged claim/checkpoint/renewal transactions, not host
enforcement. A SQL claim or expired lease never retires a monitor or releases a
facility slot. The concrete host allocation/result/retirement mapping now uses the
[admitted same-PostgreSQL allocation contract](allocation.md); concrete host
process/device/resource enforcement is still missing source.
Existing project scheduler rows remain work scheduling; the separate same-PG
allocation records now retain the facility authority without a second store.


## N02 allocation backend — staged source

`worker_allocation.go` implements the admitted PostgreSQL reservation/phase/result
transactions; `worker_authority.go` shares the actual current root-task check
with artifact custody. `worker_facilities` has no default rows and its primary key
is the canonical physical host, never a profile alias. Worker column privileges
cannot reconfigure it. Project allocation identity and transition history remain
immutable; UNKNOWN retains the original slot. The public API role has no new
allocation-table access, and no worker connection or host adapter is registered.

Before test start the backend resolves the exact original artifact request key,
checks the durable response against Job/Profile/blob/raw hash/length, and compares
the actual bounded bytes to the immutable SQL blob. Completion binds those same
fields and both attributable phase retirements. A fresh acknowledged start intent
has a single-use token; the actual host still needs fresh effect-time authority,
resource/network enforcement and attributable monitor controls. The token is
anti-duplication state, not containment or governing acceptance.

The existing protected Admin maintenance transaction can record original phase
containment after revocation using current role/project and allocation/version
fences. It verifies the original starting intent and refuses conflicting retirement
observations. It only retains UNKNOWN; no start, automatic capacity release or
destructive cleanup follows. Format-1 runtime/witness completion refuses format 2;
no automatic/live migration or fresh facility registration is added.


Normal completion takes the task write lock before facility/usage locks, atomically
marks that same task/epoch complete, decrements its active counter once, publishes
an immutable typed result receipt under original Job ID, and releases the original
slot. The existing actor-scoped receipt GET resolves it under current authority
without rechecking the old lease. Its typed record includes the persisted artifact
request key, so `Client.WorkerResult` can recover the saved Job/Profile observation
and then use `Client.WorkerArtifact` for independently verified bytes. No new
endpoint is introduced. Unknown result receipt is not permission to retry.
Admin containment cannot publish a completed result or change task/queue state.
The continuation below supplies controller creation, dispatch preparation and the
separate worker connection source. The native host adapter remains missing; this
source assembly does not yet supply a runnable guest job path.

## N02 task creation, dispatch and restart inspection

The [dispatch contract](dispatch.md) extends the same staged application entry.
Controller-only `worker:enqueue` creates an explicit root build/validate task for
the exact published objective revision. It uses existing queue/quota bounds,
narrowed immutable checkpoint, objective write/version fence, fresh DB deadlines
and the original mutation receipt in one transaction. It accepts no host/profile
or candidate command and changes no public activation path.

`prepareWorkerDispatch` uses a saved named runner claim and Job ID. Fresh claim
acknowledgment, current task version/epoch/checkpoint, objective policy and every
source path are checked before returning verified bounded source and protected
Profile-bound Job data. A replayed/uncertain claim cannot dispatch again. This
packet is not a start permit or durable host allocation. The concrete admitted
host Boundary must still connect `worker.Run` to the existing reservation/phase
transactions and enforce physical process/device/network/resource custody.

`OpenWorker` describes a distinct max-four pool using the restricted dedicated
LOGIN wrapper and unchanged NOLOGIN worker capability. Explicit TLS/SCRAM and
before/after transaction-local role checks precede authentication/data access;
the API and installer pools are not reused. No executable/flag registers this
pool, creates credentials/roles/memberships or enables a host/public route.

`observeWorker` reads the saved original allocation and at most sixteen bounded
immutable transitions under current project/runner/chain authority. Expired
historical leases do not hide custody. The reader verifies the original Job,
state sequence, phase-specific proof and preserved result/artifact identities.
Missing/mismatched history remains unresolved. Completed observations can be
read after the original facility was released; UNKNOWN never releases debt or
returns a new launch permit. Native database/host/restart qualification is open.

## N02 retained host inputs

The [retained-input contract](host-inputs.md) is implemented directly in
`Reservation.Files -> BhyveLaunch -> Run/Start` preflight. A private owner-bound
root, descriptor-relative no-follow/nonblocking file handles and advisory lock
retain exact monitor/firmware/fresh build/test disk identities. Profile hashes,
private modes/link counts and the aggregate pinned-input logical size are
verified under unchanged DiskBytes. Launch preflight rechecks identities, current
phase bytes and exact argv/environment/profile; both phases retain the same
custody object. Retired build disk writes remain permitted and counted.

This is a necessary source enforcement step, not an activated native host
adapter or descriptor-bound exec. Physical disk allocation/retention, process/
device/network/aggregate resource supervision, effect-time identity binding and
attributable retirement remain missing concrete host integration. The original
SQL/start-intent mapping is supplied by the continuation below. These retained-
input and SQL mapping details introduce no new privilege architecture or required
human decision under the adopted boundary. Introducing
a persistent privileged helper or changing live security would be separate
authority; neither is introduced here. Actual native qualification remains open.

## N02 SQL-to-Run execution integration

The [supervisor boundary contract](supervisor.md) joins the actual private named
dispatch to `worker.Run` and the same PostgreSQL reservation, current-authority,
phase-intent, artifact and completion transactions. Fresh acknowledged intent is
consumed once only after current locks/input checks and a DB-relative monotonic
effect deadline. The same deadline bounds guest IO. Original request/proof/intent
metadata survives uncertain commits; no readback becomes another start permit.
Physical retirement is attributable and attempted once, including after runner
revocation; normal SQL cannot borrow Admin authority to record it. Completion
requires both proofs and artifact custody. Unknown completion is never overwritten.
Preflight-only handles close deterministically without deleting data or releasing
capacity; physical supervision must own its own effect handles/observations.

No production native capability is registered or qualified. Existing contracts
specify isolation outcomes but do not select UID/device policy, kernel VM lifetime,
aggregate CPU/memory/physical-and-retained-storage enforcement or test/oracle
The [adopted supervisor contract](supervisor.md) now supplies the supported
FreeBSD/root fixed-operation source implementation. The database worker stays
unprivileged; root-owned input custody, fixed kernel-authenticated IPC, retained
start intent and explicit attributable process/VM retirement join this actual
application path. A terminal root record is requested only after acknowledged
SQL completion. No active registration, installed policy, numeric aggregate
capacity or native acceptance follows. The first prepared input set/journal is
retained, with no automatic reusable-facility handoff. Exact qualification,
credentials, host configuration, issuer, activation and publication remain held.

## N02 original result/artifact CLI retrieval — source continuation

Expose the existing `Client.WorkerResult` and `Client.WorkerArtifact` reads through
`codevium-client worker-result` and `worker-artifact`. Require explicit saved
project, JobID, Job digest and profile inputs. No new API, schema, mutation,
principal/role, execution authority or retry mechanism is introduced.

Result output retains the unsigned observation, artifact request key and separate
historical/current incarnations. Artifact retrieval first resolves that original
result, then its exact custody receipt/content. Before binary stdout, compare
artifact receipt identity, blob/raw hash, job/profile and current incarnation
across both reads. Unknown or mismatched state exposes no bytes and is never
resubmitted. Failed test observations remain observations; downloading their
artifact neither accepts nor executes it. Existing SDK bounds/digest checks stay
authoritative. Output write failures propagate without further API calls.

This is ordinary source completion of N02 #60's existing retrieval acceptance.
FreeBSD setup and all native, capacity, credential, issuer, activation and
publication holds remain unchanged. No Mac/Linux validation or CI follows.
