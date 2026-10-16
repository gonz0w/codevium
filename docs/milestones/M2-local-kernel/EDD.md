# M2 local kernel engineering design

Status: Admitted for bounded implementation; [admission record](admission.md).
Inputs: [PRD](PRD.md), [TDD](TDD.md), ADRs 0003–0010 and R01–R12 evidence.
Canonical format-1 DDL: [schema.sql](schema.sql). Limits: [budgets.json](budgets.json).
This is the complete bounded design; it is not a claim of implemented behavior.

## Process and package boundaries

Use one `codevium` Go binary/module (`github.com/gonz0w/codevium`) with CLI and
control-server subcommands. Private packages separate source/state, work/authority,
validation, planner, synthetic providers and transport; use standard library APIs
except the admitted SQLite driver. No broker, external workflow engine, plugin
runtime, DSL, Elixir process or mandatory Git adapter. A single authority serializes
mutations; independent agents can prepare proposals concurrently. `database/sql`
uses one writer connection; bounded reads use separate read-only connections.

The CLI init command creates a private project root with `state/`, `security/`,
`scratch/`, `artifacts/` and `providers/`. It refuses an existing root, symlink root
or permissive credential/state directories. No automatic privileged installation.
Acquire an exclusive nonblocking `flock` on an owner-only stable lock file before
opening writer state, activation, migration or restore. Keep the descriptor open
for the whole authority lifetime. Refuse a second writer. Never replace the lock
file during restore. Same-UID hostile host code is outside this local proof.

The synthetic provider subprocesses own separate persistent state and survive a
control-worker crash in the fixture. Fixed JSON messages over private inherited
pipes carry operation/parameter/activation/epoch identities; no arbitrary process
command or external provider endpoint is accepted. The control broker serializes
effect dispatch and checks charter/epochs/attempts before every message. Each
provider serializes its fence update and effect under its own lock. Stable request
identity plus parameter digest permits observation/retry without duplicate create.
Fencing prevents post-fence acceptance; it does not undo an already completed write.

## Source identity and materialization

Blob IDs are SHA-256 over `codevium/blob/v1` + NUL + exact raw bytes. Artifact
subjects additionally use SHA-256 of raw artifact bytes for external verification;
the artifact's storage blob ID and raw subject digest are distinct typed fields.
Tree, revision, composition, policy and plan IDs hash their own `codevium/<type>/v1`
NUL prefix followed by canonical UTF-8 JSON. Stable change/task/objective/operation
IDs are 128 random bits encoded as 32 lowercase hex characters; they grant no
permission. Seeded test schedules do not replace credential randomness.

Canonical object JSON uses fixed tagged structs with fields in lexicographic
order, no omitted fields, integer values only, arrays rather than sets, explicit
empty arrays, and map keys sorted by Go's encoder. Disable HTML escaping and omit
the encoder's trailing newline. Sort entries by path, unique dependency/member
IDs lexicographically, and properties by name. Verify IDs on every import/read
before materialization or acceptance; reject a noncanonical encoded object rather
than hash a second interpretation. Request JSON may differ in harmless whitespace
or field order; derive its payload digest from the decoded canonical command.
Reject duplicate keys, unknown/case-aliased keys, invalid UTF-8 and trailing data.

A tree manifest is a path-sorted array of `{path,kind,mode,blob}` entries; a
directory has null blob. Every non-root parent directory has an explicit entry;
root permissions belong to the private scratch environment, not an implicit source
entry. Limit total entries to 1,000 and the canonical manifest to 1 MiB.
Initial paths use ASCII letters/digits, `.`, `_`, `-` and `/`, maximum 255 bytes,
with no absolute/empty/dot/dot-dot components or case-fold collisions. A parent
cannot be both a file/symlink and another entry's directory. File modes are 0644
or 0755; directories 0755; symlink mode is 0777 and target bytes are stored as a
blob. Reject absolute targets or relative resolution outside the new root. Record
empty directories, renames as old/new paths, and exact bytes/modes. Never normalize
file content. Broader Unicode/path semantics require a later format design.

Materialize only into a newly created private scratch child. Use `os.OpenRoot`
and descriptor-relative operations; create directories and regular files before
validated symlinks. Write file permissions on newly created descriptors, not via
race-prone path chmod. Refuse existing targets, source-governing path overlap,
symlink ancestors and traversal. Verify blob lengths/digests and total limits before
publication. Failed output is quarantined/removed and never becomes accepted state.
This prevents source path mistakes within trusted fixture work; it is not an OS
isolation claim or authority to execute those bytes.

A revision's canonical record is `{change_id,dependencies,parent_id,tree_id}`.
Its dependency envelope (stored in `revisions.dependencies`) has sorted `reads`,
`revisions` and `writes`: reads are `{path,version}`, revisions are immutable IDs,
writes are changed paths derived/verified against the parent tree. Read versions
hash `codevium/read/v1` + NUL + canonical `{blob,exists,kind,members,mode,path}`;
absence uses null blob/kind/mode and empty members, while directory members list
sorted immediate child names/kinds. Record preimages for every changed path and
explicit relevant reads; candidate completeness claims cannot reduce full validation.
Revisions bind change ID, parent revision, tree and immutable dependencies.
Compositions bind objective, accepted base, resulting tree and sorted member
revision IDs. Explicit read versions include absence and directory membership.
Apply whole-path edits to a fresh view, reject stale reads/conflicting writers,
and require a new revision for explicit repair. Unknown impact always runs full
independent acceptance in M2; there is no selective-test soundness claim. Identical
source bytes with different causal members remain different compositions.

## Database and transaction semantics

Use `github.com/mattn/go-sqlite3 v1.14.52` with bundled SQLite 3.53.4, cgo enabled,
`sqlite_omit_load_extension`, and no `libsqlite3`/system-library tag. Native profile
and module/source hashes are pinned in the admission fixture. Open local DBs with
foreign keys ON, WAL, synchronous FULL, busy timeout 1,000 ms and immediate write
transactions. Inspect effective pragmas and both `user_version`/metadata schema
before activation. Reject an unsupported or inconsistent format, not best-effort
migration. Fixed parameterized SQL only; agents cannot submit SQL or load extensions.

The DDL defines authoritative source objects, objectives/charters, principals,
tasks/checkpoints, compositions/evidence, plans/operations, bindings, request
receipts and redacted events. Immutable-object update triggers are defense in depth.
Application transactions additionally enforce canonical hashes, referenced-object
ownership, membership/dependency existence, charter scope, policy/trust versions
and all byte/count budgets. SQL foreign keys alone do not enforce those semantics.

A command transaction: authenticate current principal; check current security
journal/DB epochs and active incarnation; authorize scope/action; look up namespaced
request receipt; reject changed canonical payload under the same identity; verify
expected versions, owner/lease and current accepted base; reserve authoritative
operation costs; insert source/checkpoint/plan/intent, accepted pointer/accounting,
request receipt and audit event; COMMIT. A repeated receipt is historical, and
current authentication/scope is still required before revealing it. Failed COMMIT
publishes neither authoritative memory nor successful response. Retry a BUSY error
only within the request deadline; never retry a possibly committed mutation under
a new request ID. A read-only inspection does not require stale mutation versions.

Full evidence verification may occur outside the writer transaction, but returns
exact input/policy/trust epochs. Acceptance rechecks them and the accepted base
inside the transaction. External provider/build calls never run inside a database
transaction. Accepted source, receipt and operation intent share one local COMMIT;
that COMMIT does not mean a deployment finished. Reads/events expose all partial
outcomes and cleanup debt rather than implying global atomicity.

## Machine transport and credential lifecycle

`serve` binds an explicitly configured literal loopback address only, TLS 1.3 and
HTTP/1.1, mutual certificate verification, session tickets disabled. Pin the local
CA roots and server identity; do not accept host defaults, proxy identity headers,
bearer secrets from source or `InsecureSkipVerify`. Client certificates have one
URI SAN `urn:codevium:principal:<id>` and client-auth usage. Registry entries bind
exact certificate SHA-256, principal/class, credential epoch, expiry, scope and
revocation. A CA-valid but unregistered or aliased certificate is rejected.

Verify chains at the handshake and recheck current certificate validity, registry,
revocation and charter on every request, including reused connections, then again
at the mutation/dispatch boundary. Principal identity is never read from the JSON
body or agent-location metadata. Normal TLS time uses wall UTC; the fixture injects
a separate wall clock to reproduce expiry. Logical scheduler time cannot extend a
real credential. Local/cloud profiles differ in client metadata only.

Initialization creates ephemeral synthetic Ed25519 CA/server/client/evidence keys
for the disposable proof in `security/`, owner-only 0600 under 0700 directories.
No private keys enter the source DB, backup, events or evidence exports. Controller
administration alone can enroll/rotate/revoke identities and replace charters or
oracle/fixture manifests. Rotation registers a new fingerprint/epoch and revokes
the old; replacement work still requires an explicit claim, not merely a new key.
Expiry/revocation denies new work without erasing outstanding recovery records.
Public remote listeners, production PKI/key custody and real cloud hosting remain
outside M2. CLI fixture bootstrap is initialization, not a normal approval state.

Only `POST /v1/commands`, `Content-Type: application/json`, accepts commands:
`schema="codevium.commands/v1"`, `request_id`, `objective_id`, `task_id`, `action`,
`incarnation`, `expected_version`, `worker_epoch`, `base_revision`, `expires_unix`,
`payload`. Unused reference fields are explicit null, numeric preconditions zero
for read/discovery. Expiry is current wall time < expiry <= now + 60 seconds.
Maximum body 64 KiB, headers 16 KiB, response 1 MiB, request deadline five seconds;
read-header timeout one second, idle timeout 30 seconds. No cookies/CORS/browser
mutation interface in M2. Console sessions/CSRF follow a separately admitted UI.

Actions: `discover`, `inspect`, `put-blob`, `publish-revision`, `compose`,
`materialize`, `history`, `create-objective`, `claim`, `checkpoint`,
`publish-candidate`, `publish-evidence`, `delegate`, `cancel`, `step`.
Discovery exposes supported schema/limits/current incarnation, facility trust and
adapter capability-content identities. Inspection returns versions, checkpoints,
reason/next-action codes, pending operations, evidence eligibility and observed
freshness. Mutations require relevant task/objective/source preconditions. `step`
is controller-only scheduling, not arbitrary command execution. Client proposals
never directly accept evidence, promote, grant authority or dispatch a provider.
`put-blob` uses `{blob_id,offset,total_bytes,bytes_b64,final}` with <= 32-KiB raw
chunks. Upload/chunk rows and receipt commit together, scoped by principal/objective;
only the next contiguous offset is accepted. Finalization verifies total length and
typed blob digest, inserts the immutable blob and deletes staging rows atomically.
An existing complete blob is verified/reused; an empty blob has a special final
zero-byte command with no chunk row. Incomplete uploads cannot be source references.
Uploads count against state/budget limits and expire through authorized cleanup.
`publish-revision` takes change ID, parent ID, expected tree ID, a manifest blob
reference and a dependency-envelope blob reference. Verify canonical metadata,
complete referenced blobs, computed tree/revision identities and parent-derived
write paths, then insert tree/entries/revision together. Metadata blobs use the same
bounded upload protocol; there is no unreachable separate tree-creation API.
`compose` takes accepted-base and member IDs; `materialize` takes revision/tree
and an opaque controller-allocated scratch ID, never an agent-selected host path.
`history`/`inspect` use stable cursors and <= 100 entries, and return blob bytes in
bounded chunks. Source commands are charter-scoped proposals/reads; they cannot
promote, select an executable, grant a credential or change a governed artifact.
Request retries keep the same identity.

Responses contain schema, request ID, category, current incarnation, resulting
versions, typed data and optional reason/next-action. Categories/statuses:
200 `ok`; 400 `invalid-envelope`/`unsupported-schema`/`unsupported-action`;
401 `identity-rejected`; 403 `scope-rejected`/`revoked`;
404 `unknown-object`; 409 `stale-version`/`stale-owner`/`stale-base`/
`request-reused`/`authority-changed`; 413 `limit-exceeded`;
429 `budget-exhausted`; 503 `recovering`/`store-busy`/`unavailable`.
Return bounded redacted detail and correlation IDs, never raw SQL/credential errors.
Errors that create durable blocked work have a saved state/event; invalid requests
cannot allocate work or charge budget. No public API stability beyond this
experimental v1 proof is promised; unsupported schemas fail explicitly.

## Scheduler, clock, delegation and operations

One serialized scheduler selects ready tasks by stable task ID and drives explicit
transitions; at most eight tasks active, four logical Go workers, one ordered effect
broker. All ready/blocked/retry/checkpoint state lives in the store. Deterministic
agent roles prepare expiration/cache/status proposals; seeded schedules select
interleavings and fault points, not authority. No external workflow dependency.

Persist logical time and mirror its nondecreasing high-water in the security journal
before publishing a tick. Use injected logical time for leases/retry/evidence TTL;
use monotonic wall durations for latency/watchdogs. On restart recover the maximum
journal/DB logical time; do not reset attempts, spend or deadlines. Claim requires
an expired lease and advances task epoch/version; checkpoints/candidate publication
bind owner, epoch, source/base and current incarnation. Delegated scope, deadline
and shared budget can only narrow; parent cancellation denies descendants' new work.

Objective transitions are proposed→ready→running→validating→deploying→observing→complete.
Failed independent acceptance returns to running with a repair task bound to the
failed composition/rules. Unknown effects enter reconciling, then resume the saved
phase only after observation. Blocked retains a reason and resumable phase; a new
authorized fact/observation can unblock without a human approval. Cancellation
enters cancelling, fences dispatch and reconciles outstanding effects/cleanup
before cancelled. Complete/cancelled are terminal. Task states are defined by DDL.

Desired resource format `codevium.resources/v1` is an ordered list of
`{logical_id,adapter_id,kind,owner,scope,properties,inputs,depends_on}`. IDs are
unique within objective/adapter; dependency/output references name declared IDs.
M2's admitted kind is `synthetic.service/v1`: size is integer 1–16 (mutable), zone
is a nonempty bounded fixture label (immutable, replacement), artifact is the exact
raw artifact SHA-256, and optional upstream endpoint is a declared input reference.
Providers expose identity, owner, generation, ready, endpoint, artifact and size.
Properties are name-sorted tagged values with type string/integer/boolean and state
known/unknown/secret-reference; an unknown required value blocks planning and a
secret reference stays opaque. M2 uses synthetic references only, not a secret vault.
Inputs are explicit `{resource_id,field}` output references, never expressions or
executable code. Capability schema declares supported fields/actions, mutability,
fencing/idempotency scope, observation freshness and integer operation-unit cost.

An immutable plan binds desired/observed/capability/policy identities and ordered
effects. Preflight the whole dependency DAG for supported actions, grants, ownership,
known required values and limits. Output-reference edges use staged plans:
first plan the ready frontier; after predecessor readiness/outputs commit, produce
a fresh downstream plan with exact resolved parameters and observation generations.
No downstream intent may contain an unresolved value. A failed downstream plan
retains the succeeded upstream state; the objective is not complete. Arbitrary
unknown properties defer the objective before effects. Revalidate current
preconditions before each effect. Resource replacement records old/new/binding/
readiness/retirement phase; keep the old resource until the new one is ready and
preserve retirement debt until observed absence. Import is a separate capability
and requires exact owner/scope/provider identity; matching names do not authorize it.

Operation states: intent→dispatched→observed→receipted→reconciled. A crash/timeout
from dispatched becomes unknown, which may only observe/reconcile or use the same
admitted idempotent identity/parameter digest. Never infer absence from timeout.
Unsupported ambiguity becomes blocked. Persist attempts/reservation before dispatch;
charge the declared operation cost exactly once when reconciled. Refund only an
unstarted reservation or an independently reconciled admitted no-effect outcome.
Retry limits/backoff and cancellation survive replacement; do not silently release
unknown-effect reservations. Synthetic providers reject old incarnation/task epochs
under their mutation lock and persist request/parameter/resource/receipt identity
before replying. Real providers without these capabilities are not admitted here.

## Independent build, evidence and acceptance

The governed fixture manifest contains hashes of the fixed source variants,
compiler/tool configuration, independent oracle program and allowed execution argv.
Publish it under controller administration; ordinary agent writes cannot modify
it. Every proposed tree must match the allowlisted fixture input before build.
Build the sample service using pinned Go, stdlib-only fixture module, fixed argv,
GOTOOLCHAIN=local/GOENV=off/GOWORK=off/GOPROXY=off/GOSUMDB=off/CGO_ENABLED=0,
private scratch and bounded output/time. No source-provided build script, module
fetch, environment expansion or arbitrary command. Hash the actual output bytes.
Trusted subprocess groups are cancelled/killed/waited and independently inspected;
failure to prove owned process absence retains cleanup debt. This is controlled
fixture execution, not permission to run arbitrary generated programs.

The independent Go HTTP oracle uses controlled requests/time to require expired
session rejection on cache hits, valid unexpired behavior and factual escaped
status HTML. Candidate tests supplement it. Keep its source, requirement IDs and
issuer key outside the candidate tree. It signs a versioned validation predicate
with Ed25519 using DSSE 1.0.2 pre-authentication framing. No SLSA certification claim.

Predicate fields: schema/purpose, issuer/epoch/class, issued/expires logical time,
pass/fail, ordered required IDs, source/tree/member composition, raw artifact hash
and storage blob reference, oracle/policy/tool/environment/capability/trust-scope
identities. Verify canonical bytes/signature, current issuer class/scope/epoch,
coverage/freshness, exact inputs and actual artifact bytes; recheck current epochs
at acceptance. Synthetic evidence cannot become native/provider evidence by label.
Promotion requires passing governing evidence and current charter, then creates
native plan/operation intent. Observations bind the released artifact and plan;
a green process or source acceptance alone is not successful delivery.

## Backup, activation, migration and retention

Use the driver's bounded online backup API, not a raw copy of an active WAL file.
Backup includes all schema/source/checkpoint/evidence/accounting/request/operation
rows and blobs. Export a manifest with authority ID, schema, generation, logical
time, object digests, snapshot digest and declared boundary. No private credential
files or synthetic provider state is rolled back with the controller database.

The current owner-only `security/current.json` is an independently retained local
security journal, outside DB backups. Format 1 contains journal generation,
current policy/trust epochs, principal fingerprints/revocations, governed manifest
identities and logical-time high-water. Publish by write+file fsync+rename+parent
fsync while holding authority ownership. Publish security changes there before the
DB mirror; a journal/DB epoch mismatch immediately denies mutation/dispatch and
enters recovery. Only controller administration can change it. If absent, corrupt,
permissive or rolled back relative to known live security inputs, do not activate.
This handles process loss; hostile owner/host rollback and hardware power loss
are not qualified security guarantees. The journal is not a second multi-host writer.

Restore under the exclusive lock into a new private file. Validate snapshot digest,
format, SQLite integrity/foreign keys, canonical objects/reachable blobs, accounting
and pending intent/request records. Read current security input, set recovering,
copy current principal/policy epochs and logical high-water, generate a fresh
256-bit random incarnation and clear/advance all task owners/epochs atomically.
Treat dispatched operations as unknown. Register the new fence on every synthetic
provider before any dispatch; verify its complete owned inventory against restored
intent/receipts and reserve/charge context. A provider success after the backup is
reconciled, not blindly replayed. An owned resource absent from restored intents
is quarantined as orphan recovery debt; no new mutations until explained/retired
under the standing charter. Do not fabricate accepted source/history after the
backup boundary. Publish active only after all these checks or durable blocked
recovery reasons; missing current credentials never revives backup credentials.

Format 1 has no automatic downgrade or arbitrary migration SQL. Later migrations
need a versioned admitted upgrade, backup and transactional DDL/version marker;
a failed migration leaves the old version usable. Keep all accepted revisions,
active checkpoints, evidence/request/operation history and uncertain roots for the
entire proof. Collect only independently verified unreferenced temporary outputs;
block new allocation before exceeding the state budget. No automatic history
compaction or receipt truncation while an objective may retry/recover. Retirement
of the entire disposable project follows exported evidence and verified owned
cleanup. Future production retention/encryption is separately admitted.

## Implementation sequence and verification

[ADR 0010](../../adr/0010-governed-throughput-and-qualification-audit.md) adds
test-only observed promotion windows and the controller-owned
[coverage catalog](qualification-matrix.json). Start before proposal work; stop at
publicly observed committed promotion, retaining intermediate negative/repair
boundaries. Count distinct accepted revisions with exact parent/tree/causal proof
bindings; charge all build/oracle/upload/observation time. The serial fixed-fixture
rate is diagnostic, not the different admitted eight-builder throughput workload.
The audit consumes exact passed Go tests, the complete normal/interrupted report
inventory/digests and recomputed resource/accounting gates. Work-results carries
coverage and incomplete M2 status separately. The explicit complete-qualification
command fails while the governed workload/rate remains unqualified. These are
development/qualification tools, with no product API or numeric budget changes.

K01 implements the store/schema/CAS/source identities/materialization/history and
an owner-only local CLI facade over the same application commands. It cannot run
agent work or dispatch effects. K02 switches ordinary CLI agent operations to the
authenticated client transport; only root initialization/offline recovery remain
local controller functions. K02 adds objectives/current security/activation, leases/scheduler and mutual-TLS
command contract. K03 adds typed plans and two independently persistent synthetic
providers. K04 adds governed fixture build/oracle/evidence/promotion. K05 runs the
full independent failure and measured budget matrix. These are coherent capability
batches, not a request for one PR per package or document. Tests and docs must track
which behavior is implemented; admission does not pre-mark any gate as passing.

K03's [implementation guide](../../implementation/infrastructure.md) refines this
bounded contract with initialization-only governed adapter configuration, private
subprocess IPC and one-effect frontier plans. Controller step receipts commit
before external calls; duplicate step commands replay their receipt. K04 integrates
its accepted source/artifact with the plan/intent transaction before dispatch.
Complete synthetic token absence after a new provider fence is an independently
reconciled no-effect outcome: retain/refund the old intent and require fresh
planning under current authority. Unqualified adapters cannot use that inference.

K04's [implementation guide](../../implementation/validation.md) refines the fixed
fixture boundary: one separate verifier process uses the existing mutual-TLS API;
`step` persists the composed job, `inspect` projects validation/evidence, and
`publish-evidence` submits the canonical signed envelope. No build blocks an HTTP
request or SQL transaction. Signed execution/cleanup failures have distinct negative
purposes and block; ordinary governing failures assign a bound repair. The first
verified source/receipt/reservation/native intent commits together. A private
verifier-failure marker conservatively retains exceptional cleanup debt, and its
Go build cache is separately disposable/excluded as admitted. These refinements
introduce no schema/dependency/platform expansion or new human approval stage.

K05's [delivery guide](../../implementation/delivery.md) refines the admitted
temporary environment lifecycle using existing states/events. A fresh converged
whole-DAG inventory records the exact release subject and enters observing;
another fresh observation repairs any intervening drift before recording healthy
verification. Subsequent steps retire that temporary environment in dependency
order, preserving failure/backoff debt, and complete only after fresh owned absence.
The release API exposes historical observations rather than live health claims.
Backup/restore and activation verify their subject, phase, plan and cleanup
integrity. Cancellation likewise requires fresh absence even with empty cached
bindings. These changes require no new schema, dependency, provider or approval
stage; the admitted numeric budgets and complete K05 qualification gates stand.

K05's [supervision refinement](../../implementation/verifier-recovery.md) admits
one fixed session/group supervisor, pre-allocation ownership, checked group
absence/cache retirement and a replacement barrier. Current security retains a
required monotonic session counter; the additional `verifier_replacements=3`
gate bounds every launch to four sessions total. This adds a conservative limit
without weakening existing gates or adding a service/dependency/schema/approval
stage. Missing counters cannot reset attempts. Restore refuses unsettled current
ownership. The objective API projects facility quota/cleanup/unavailability;
current credentials and queued inputs remain authoritative. Actual native and
negative regression evidence is required before claiming these paths qualified.

K05's [resource qualification](../../implementation/native-resources.md) adds a
test-only native observer and owner-private compiler wait diagnostics. The latter
are bounded to 64 receipts, excluded from governing predicates, and cannot confer
acceptance authority. Recorded full scenarios use completed compiler waits while
the existing interruption cases retain their explicit aborted-CPU limitation.
No schema, public API, dependency, provider or human approval stage is added.
[ADR 0008](../../adr/0008-native-sampling-and-terminal-accounting.md) distinguishes
the existing sampling-period gate from terminal visibility, preserves all prior
failures, and requires fresh qualification without changing numeric limits.
The native qualification harness holds and verifies owner-scoped macOS idle/system
sleep assertions on AC only during its execution, then releases them even on
failure. Forced sleep remains a visible sampling failure. This test-only host
condition adds no product service or persistent power-setting change.
The single test observer thread requests and verifies native user-interactive
QoS; monitored product processes retain their scheduling policy. Sampling-work
and wait durations are retained separately. Actual gaps still govern coverage,
and the scheduling request is not a real-time guarantee.
Observer deadlines start with each poll; work consumes its existing period.
Overdue work incurs no additional deliberate sleep or busy catch-up burst.

[ADR 0009](../../adr/0009-interrupted-build-resource-accounting.md) admits a
test-only CPU capacity bound for the existing compiler-interruption schedules.
Charge every online CPU from before any owned launch through independently proved
retirement of all interrupted sessions; add all available compiler wait CPU without
refunding overlap. Cancellation/exhaustion close this interval only after terminal
cleanup. Keep observed wait user/system usage separate from that upper bound.
The fixed trusted compiler/descendants inherit the owned group; arbitrary escaping
source is not admitted. No runtime or API change is needed. Native sampling and
all existing numeric gates remain mandatory, with exact-candidate evidence separate
from the decision. Exact aborted CPU attribution is not claimed.

[ADR 0011](../../adr/0011-bounded-validation-source-transfer.md) refines validation transfer: inspection omits inline blobs; the verifier
uses existing authenticated blob chunks, validates exact offsets/stable totals,
chunk/file bounds and complete digests/tree membership, then rechecks job
freshness before execution. Internal store integrity still verifies all bytes.
Current cancellation and evidence/promotion checks remain mandatory. No WAL
policy, wire cap, allowlist, source budget or schema change is admitted.

[ADR 0012](../../adr/0012-eight-builder-governed-fixture.md) admits a format-2 controller-owned validation manifest with required
`eight-builders/v1` profile, eleven exact trees and eight independent requirement
IDs. Legacy format-1 encoding/oracle and default behavior remain unchanged.
Owner-local initialization selects the profile; ordinary agents cannot change it.
Eight ready tasks use the same three identities and public API; unchanged source
blobs are reused by identity, while every executed byte is validated. Native
launch barriers/accounting and exact negative/repair lineage follow the ADR.

[ADR 0013](../../adr/0013-current-verification-and-qualification-history.md) separates current verification from retained qualification history. Every current correctness/resource/cadence gate still applies; known unresolved observations remain input-bound full-M2 blockers across clean caches and source changes. Passing current CI does not resolve them.

[ADR 0014](../../adr/0014-bounded-batched-source-reads.md) admits bounded batched source reads with complete per-read byte/identity/tree/mirror verification, preserving current authority, stored identities and every numeric gate. Maximum-size and post-read corruption contracts remain required; query counts and exploratory profiles do not establish governing throughput.

[ADR 0015](../../adr/0015-fresh-byte-credential-derivations.md) admits constructing
only the selected validation profile and per-Store bounded reuse of successful
credential fingerprint derivations keyed by SHA-256 of all freshly read private
bytes. Retain at most 32 digest/fingerprint entries, no keys, paths, metadata,
negative results or authentication decisions; clear on overflow/restart. Every
call still checks file safety/availability and reads/hashes the complete bytes.
Journal, registry, epoch, grant, time, charter, manifest and COMMIT authority checks
remain current. Canonical legacy/wide manifest bytes, policies and oracles are
unchanged. The private profile establishes work reduction, no overall speedup.
