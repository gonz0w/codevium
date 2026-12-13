# First durable production work workflow

Contract direction approved by the owner on October 21, 2026: a controller creates
an objective and an explicit first agent task atomically, with a narrowed
checkpoint/grant and durable receipt. This is a B02 implementation increment,
not admission of a native attempt or activation of an unqualified public route.

The user outcome is: create work, claim it, checkpoint progress, publish a source
proposal, retrieve it, and let a replacement agent resume the durable checkpoint.
The project and current controller/agent memberships must already be installed.
This does not implement project/credential installation or governing acceptance.

## Frozen first-cut contract

All operations retain the exact `codevium.commands/v1` envelope and project-scoped
authentication. IDs are supplied explicitly; retry the same request key and body
after a lost response. Unknown COMMIT stays unresolved until its receipt is read.
New mutations use the current incarnation and `(DB now, DB now+60s]` expiry.

- `create-objective`: controller class and current `create-objective` capability;
  objective ID required, task/base null, expected version and worker epoch zero.
  Payload is `{budget,deadline,initial_task:{id,checkpoint}}`. Budget is positive
  and bounded by the current project grant; deadline is future and no later than
  that grant. The objective policy is the controller's current project action
  intersection and paths, narrowed to that budget/deadline. The explicit root
  agent checkpoint uses `codevium.checkpoint/v1`, a nonempty bounded role,
  non-null canonical context, empty reads and null candidate. Its nonempty sorted
  actions/paths, positive budget and future deadline cannot exceed this policy
  or the creating controller's current project capabilities. No fixture role is
  generated. Objective/task versions start at one; task owner epoch is zero.
- Creation reserves one project ready position and one of the existing 400 global
  queue slots, obeying the existing 100/project cap. Policy/checkpoint bytes are
  verified and charged to existing project storage quota. Objective, policy,
  checkpoint, task, queue changes, quota and response commit together. A different
  request colliding with an objective/task ID rejects rather than adopting it.
- `claim`: agent class, required objective/task IDs, exact task version and prior
  owner epoch, and the current accepted base. Empty payload. A ready root agent
  task or an expired owned root task may be claimed. Claim increments epoch and
  version, caps the lease at 30 seconds and all current grant/objective deadlines,
  and respects the project active limit. First claim releases the ready slot and
  increments active; replacement retains that active reservation. Existing
  three-attempt ceiling applies. This named-task operation is not an automatic
  cross-project fairness scheduler or a delegated-task implementation.
- `checkpoint`: the exact current owner/epoch/version/unexpired lease and accepted
  base are required. Payload remains `{context}`. Preserve role/grant/reads and
  candidate; replace only canonical context, charge any new immutable blob, and
  increment the task version atomically with the receipt. It cannot renew a lease,
  widen authority or promote a proposal. Context records a publication request key and the deterministically computed
  expected revision ID before submission when another principal must resume.
  Receipts remain private to the original principal; a replacement uses the
  checkpoint's expected ID to inspect a committed proposal, never another actor's
  receipt. Missing inspection is unresolved, not proof that publication failed.
- `publish-revision`: reuse the existing verified private PostgreSQL transaction.
  It publishes a proposal, never an accepted revision. The task's accepted base
  remains unchanged. Lost response is resolved by the existing receipt query.
- `inspect`: required objective, null envelope task/base, version/epoch zero;
  payload remains `{id,kind,offset}`. First-cut kinds are `task` and `revision`,
  offset zero only. Task reads expose durable checkpoint/owner/version/lease;
  revision reads verify the stored revision, tree and actual project content.
  Current project/objective/task scope still applies. Inspection writes no receipt
  or causal state. It is bounded by the existing response and source limits.

The first cut creates root tasks only. Unsupported delegated task manipulation
rejects explicitly; it does not skip lineage checks. Later delegation, scheduling,
completion/cancellation and acceptance/delivery remain their existing B02 gates.

## Essential acceptance and activation hold

The source implementation must exercise the actual PostgreSQL transaction code:
one atomic successful creation, quota/queue/conflict rollback, controller-only and
narrowing denial, exact replay versus changed body, ambiguous COMMIT, competing and
expired-owner claims, stale checkpoint denial, and persisted checkpoint/revision
retrieval across a new server instance. No new model/executor framework is needed.

Scripted SQL regressions establish ordering/arguments/error behavior only. The
actual PostgreSQL, concurrent replicas, mTLS, COMMIT-loss, restart and native
platform acceptance remain mandatory. Existing BS-T01..10/CV-T17 and production
budgets are unchanged. Tests must not manufacture a native success or delete old
failures, ownership debt or consumed attempts.

The staged workflow parser/dispatcher may connect the real transaction functions,
but `ServeHTTP` continues to dispatch the existing heartbeat-only command path.
No production configuration flag, alternate public endpoint or environment
variable activates the new actions. Production activation waits for the separately
admitted native qualification and review. Main freeze25500336 and disabled
Foundation384656092 remain intact.

The current owner-directed local Mac POC is a narrow explicit source exception:
`codevium-server --local-poc --config PRIVATE_FILE` selects the real application
workflow through a six-action handler (create-objective, claim, checkpoint,
publish-revision, inspect and heartbeat), retaining existing project/content/
receipt routes. All worker/provider/Admin actions remain unavailable. Startup
rejects non-Darwin/arm64 before reading config, then requires a literal 127.0.0.1
listener, database host 127.0.0.1, database codevium_poc and user codevium_api
before reading separate TLS credential files, opening DB or binding a listener.
The private config must be read to obtain that scope, including its inline DB
password. Its schema is unchanged. A fixed 300-second parent-bound context covers
startup and requests, followed by the existing bounded shutdown handling; there
is no installed/background-service mode. Default startup and `ServeHTTP` remain
heartbeat-only. This local mode is source-implemented, NOT STARTED or qualified;
actual runtime requires a fresh finite action-time approval. It grants no issuer,
credential-generation, worker, native, C01, production or deployment authority.

## Focused actual integration driver (not executed)

`python3 tools/server-contracts.py --first-workflow` selects only
`TestPostgresFirstWorkflowRecoveryAPI`. It reuses the existing owned PostgreSQL
setup, verified DB TLS/non-owner role, actual mTLS, protocol COMMIT-loss bridge,
two API processes and one replacement. A test-executable-only child mounts the
staged dispatcher through the same private HTTP router; `codevium-server` keeps
its fixed heartbeat-only default production dispatcher. The explicit local POC
mode above is separate and grants no permission to execute this fixture.

The case independently counts committed work/capacity/quota, checks meaningful
unscoped/scoped/pooled RLS after creation, races claims, checkpoints the expected
proposal identity, uploads real source/metadata, loses a backend-confirmed COMMIT
acknowledgment, kills an API at an observed pre-COMMIT quota wait, restarts, waits
for actual DB lease expiry, and resumes as a different principal. The replacement
reads the persisted expected revision ID and verifies revision/source bytes;
original-principal receipts remain private. Quota failure rolls back partial work,
and current certificate revocation denies old-owner receipt recovery.

This option requires an already available, independently admitted exact local
Linux ARM64 PostgreSQL image and uses `--pull=never`; it cannot fetch an image or
create/start/reconfigure a VM. It stops only the freshly verified recorded
container ID, then retains the container, volume, image, private credentials and
run files. Observation failure, unresolved observer or container identity/stop
makes the result fail closed. Destructive disposal is a later explicit action.
Default invocation selects only the original native test, so adding this case
does not widen existing campaigns implicitly.

The driver is source, not native admission. Historical OPEN/UNKNOWN ownership,
unaccepted caches and consumed attempts remain blocking, including when a new
lab name is proposed. Source compilation, pure driver tests and a clean review do
not authorize executing the option. Linux component results cannot qualify
FreeBSD/OpenBSD or activate the supported public route.

The [single proposed execution](first-workflow-execution.md) records exact scope,
limits, temporary effects and retained-data cleanup. It remains blocked by
original custody and exact environment/cache admission; it grants no execution.

## Explicit production client — source continuation

`serverclient.WorkflowCommand` and `codevium-client workflow --command-file` now
provide the ordinary client path for this existing command envelope. This closes
a source integration gap without changing the heartbeat-only server router.
The caller retains the private canonical file and original identities; the client
allows only these first-workflow actions plus heartbeat, verifies the bounded
response envelope, and never changes expiry or automatically resubmits uncertainty.
Mutation recovery uses the existing original-principal receipt read. Inspect
creates no mutation receipt and is never accepted as a replay. These reads and
acknowledgments cannot grant execution or promote source.

Expected source regressions cover exact method/route/body, disabled replay,
malformed/noncanonical/oversized/unrelated local commands before dispatch, wrong
request/incarnation/schema/framing/replay/versions after dispatch, unknown without
retry or diagnostics leakage, historical/current incarnation separation, and
private file/symlink/FIFO/size/parser refusal. They are authored, NOT RUN: the
current Mac/Linux execution prohibition prevents reproduction or red/green runs.
Independent exact-source review supplies alternative source evidence only. Actual
FreeBSD integration, native equality, capacity, issuer, activation and publication
acceptance stay open. Default production dispatch and historical results remain
unchanged; the explicit local POC source mode has no runtime acceptance yet.
