# K03: native plans and synthetic reconciliation

K03 implements the infrastructure component of the admitted
[M2 design](../milestones/M2-local-kernel/EDD.md). The active
[component record](work-results.json) binds exact executable inputs across
K01–K04; the [advisory review](security-review.json) covers the actual source,
tests and linked CLI. Component evidence does not establish an accepted release,
real-provider support or the complete K05 scenario/budgets.

## Run the configured authority

```sh
make product
.tools/codevium init-authority --root /tmp/codevium-infra \
  --synthetic-adapters alpha,beta
.tools/codevium serve --root /tmp/codevium-infra --listen 127.0.0.1:0
```

The optional initialization flag requires two distinct bounded adapter labels.
It registers an initialization-only governed manifest in the independent current
security journal and DB mirror. Existing K02 authorities without that configuration
retain source/work behavior. This slice provides no automatic migration or
reconfiguration of an existing running objective.

The server starts fixed entrypoints of its own executable over inherited private
pipes. Each provider has an owner-only directory, exclusive file lock and atomic
fsynced state replacement. Provider state survives controller/worker replacement;
pipe EOF ends the child process after controller exit. Normal shutdown kills and
waits for owned child processes. There is no agent-selected executable, plugin,
network endpoint, Terraform/OpenTofu or lab dependency.

Authenticated `discover` returns configured capability documents and their typed
content identities. `inspect` with `{id:null,kind:"infrastructure",offset:0}` returns
bounded operations, reservations, receipts and bindings. Bindings describe cached
observed generations; inspection is not a fresh provider health probe. K04 must
use fresh observations for release acceptance. The existing controller
`step` drives pending infrastructure after its command receipt commits; replaying
that receipt does not dispatch again. Inspect state after stepping, because the
step response records the pre-dispatch scheduling transaction. Once K04 has
committed the first governed intent, later controller steps carry its desired
resource graph forward through fresh frontier plans. They recheck the accepted
source base and current policy/trust; changed governance requires a fresh accepted
intent. A converged graph does not declare release completion.

**Source acceptance remains K04's gate.** No public K03 command accepts source,
creates a plan from arbitrary agent input or starts a build. The internal
`prepareInfrastructure` transaction seam requires a deployment/observation phase
or authorized cancellation cleanup. K04 must enter that phase only after its
independent oracle/evidence acceptance. K03 tests deliberately seed that phase as
an internal mechanism fixture; those tests are not evidence of governing acceptance.
Unconfigured three-agent fixtures still stop at
`independent-validation-unavailable`. [K04 validation](validation.md) adds opt-in
governed builds, independent evidence and atomic source/intent promotion.

## Plans and resource lifecycle

`internal/infra` owns strict typed desired resources, properties, output references,
capabilities, observations, bindings and canonical immutable plans. The admitted
kind is `synthetic.service/v1`: exact artifact SHA-256, size 1–16, immutable zone,
an optional declared upstream endpoint, and opaque synthetic secret references.
Unknown required values, unknown properties, wrong tags, foreign scope/ownership,
invalid output fields and missing/cyclic dependencies fail before dispatch.

The whole DAG is preflighted for capabilities and grants before its first effect.
One ready frontier effect is bound to exact desired/observed/capability/policy/trust
inputs. After a predecessor becomes ready, a fresh downstream plan resolves its
actual endpoint. Every effect rechecks observations, current journal, principal,
objective deadline/accounting and any task ownership/epoch/lease. Provider generation
checks reject a stale local observation under the provider mutation lock. This is
not a globally atomic observation or transaction across adapters.

Mutable drift produces an update. A zone change creates a replacement while the
old binding remains available until readiness. Dependent endpoint references move
before the old resource retires. Failed retirement remains debt. Explicit import
requires exact provider identity, owner/scope and an import grant; matching names
never grant adoption. Cleanup follows reverse dependencies, preserves foreign
resources and retains upstream bindings when dependent deletion fails.

Cancellation with live bindings or uncertain reservations stays `cancelling`.
Controller steps reconcile pending work and plan authorized deletion, then mark
`cancelled` only after owned bindings and uncertain reservations are absent.
Exhausted authority/budgets or unresolved effects remain blocked; cleanup is not
permission to bypass them.

## Durable effects and recovery

Plan, operation intent and reservation commit before dispatch. The broker records
an attempt before a provider call, makes that call outside SQL transactions, and
reconciles the exact durable receipt with its binding/accounting in one transaction.
Current registered principals, policy/trust and ownership are rechecked at the
dispatch boundary. Task effects also share their ancestors' delegated budget. Operation parameters
bind the accepted source revision, which is rechecked before dispatch.

Providers persist a stable operation token, exact effect digest, outcome and
resource/deletion identity before replying. The same token with changed parameters
conflicts; the same token after success returns its original receipt. Unknown
results retain reservations and only observe/retry that same identity. Observation
attempts are capped at three and survive restart. Retries use persisted logical
dispatch time with 1/2/4-second backoff and at most three dispatch attempts. A
qualified no-effect receipt refunds the reservation; successful reconciliation
charges once. A definite no-effect outcome can produce a fresh intent after
persisted backoff; total dispatches across an identical plan are also capped at
three so new intent identities cannot reset that retry budget. Unresolved ambiguity
retains debt rather than inferring absence.

Activation first generates a fresh controller incarnation and clears/advances
task owners. Configured providers register the new fence under their own locks;
old incarnations and worker epochs cannot apply or replay an effect receipt.
Recovery checks canonical plans/parameters/receipts, shared accounting, complete
provider token inventory and all owned live resource identities. It reconciles
success even if current authority was revoked, without authorizing a new mutation.
An unstarted intent is refunded and retained for fresh planning. For these specific
providers, complete durable token absence after fencing proves no effect: refund
and replan while preserving attempts. This inference is not available to an
arbitrary real adapter.

Unrecorded receipts or owned resources, missing required provider history,
parameter mismatches and missing bound resources keep the authority recovering
with a durable reason. Explicitly imported preexisting creates are recognized by
their successful import record. Recovery never fabricates post-backup source,
silently deletes orphan resources or rolls back successful upstream effects.

Authority backups exclude live provider state and private credentials. Retain the
current security directory and provider directory independently. After restoring
the DB, start with the original live provider state:

```sh
.tools/codevium serve --root /tmp/restored-codevium \
  --provider-state /tmp/codevium-infra/providers --listen 127.0.0.1:0
```

A required initialization marker distinguishes never-connected providers from
previously initialized state. Missing, invalid or permissive metadata fails closed.
The initialized marker refuses silently creating empty provider files for
a restored configured authority. A provider directory must not overlap controller
state/security/source directories. External provider files count toward managed
state accounting. Both adapter locks must be available; stop the old controller
before attaching a replacement. Revoked keys and the logical high-water come from
independently retained current security, never from old DB credentials.

## Qualification and limits

| Admitted cases | Component evidence |
|---|---|
| CV-T05 ambiguous effects and stale workers | Durable deduplication/fences; lost-receipt and backup boundary tests; actual SIGKILL at before/after intent, before/after provider and after receipt; bounded retry/backoff/replay tests. |
| CV-T06 native resource lifecycle | Whole-DAG typed/capability/grant rejection; staged cross-adapter endpoint; drift, explicit import, foreign ownership, replacement readiness and dependent rebinding tests. |
| CV-T09 cleanup/debt | Failed retirement and downstream deletion preserve debt/dependencies; cancellation reaches observed owned absence. |
| CV-T07/CV-T11 authority and restore | Late policy/revocation/expiry/task/COMMIT rejection, shared reservations, restored uncertain accounting, orphan activation block and current fences. |
| CV-T12/CV-T15 capabilities and partial outcomes | Renamed compiled adapters east/west, authenticated discovery/inspection, independent persistent providers and preserved upstream success on downstream failure. |

The compiled fixture uses the actual CLI/server and two provider subprocesses. It
kills the controller, checks both children exit, restarts with a new incarnation,
exits a provider after its durable mutation, recovers one token/resource, rejects
stale context, proves an unrecorded effect blocks control activation, and explicitly
cleans fixture-owned resources/processes. Provider fault injection is private owner
fixture control, absent from the agent API.

The native profile remains macOS 27 ARM64, pinned Go 1.27.2, Apple Clang/SDK and
SQLite. Limits include two adapters, 16 owned live resources across adapters,
32 retained operation records, persistent shared effect budget, 256-MiB managed
state, 1-MiB provider files/messages and bounded IPC waits. Provider fixture history
additionally caps receipts/incarnations at 128 and worker fence entries at 16.
These conservative limits do not establish production throughput or HA.

Trusted fixed fixtures and the same-UID local host boundary remain unchanged.
Private pipes/files are not hostile-runner isolation. Real provider APIs, arbitrary
source execution, independent acceptance, FWS delivery, BSD/multi-host support,
production PKI, hostile disk rollback and the full measured K05 workload remain
unqualified. The advisory scanner analyzes Go; bundled SQLite C retains its
separate pinned upstream review boundary.
