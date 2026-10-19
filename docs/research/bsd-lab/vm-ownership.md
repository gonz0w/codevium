# Thin VM launcher ownership and failure contract

Status: Source-only design, October 19, 2026, under
[ADR 0018](../../adr/0018-bsd-lab-platform-profiles.md). N01 #20 owns execution;
B02 #51 consumes only qualified capabilities. No launcher, VM, process, root
authority, isolation proof or security change is created here.

## Boundary and ownership

The host runs a closed reviewed topology: one foreground owned QEMU root plus
explicitly registered bounded image/SSH/QMP helpers. No daemonize option or
candidate-controlled host executable is admitted. Product/API/DB/compiler/workload
processes live in an exclusive guest. Existing VMs, active checkouts and unrelated
same-UID processes remain outside the owned domain; do not adopt or kill them.

Bind image/base/overlay identity, source/tool/package exports, helper/QEMU bytes
and options, guest OS/arch, endpoints and finite launch graph before release.
A journal records ownership/debt; a saved PID, name, socket path or journal row
alone is not live authority. Preserve original direct-child ownership and sole
wait through retirement. Never reacquire authority from a reused numeric identity.

Use exact owned directory/marker/file/descriptor identities and collision refusal.
No writable shared host tree, production network, agent forwarding or unrelated
operator HOME is needed. Propose loopback management and isolated guest networking
with prepared inputs; no runtime image/package download is silently added. Bind
any setup/export separately. Keep secret contents out of tracked evidence.

## State contract

| State | Obligations |
|---|---|
| PREPARED | Validate exact input/launch inventory, finite capacities and original monotonic deadline with work/cleanup/proof reserves. A descriptor alone authorizes no effect. |
| RESERVED | Reserve capacity and register each original root/helper owner/finalizer before release; registration failure leaves no released unowned work. |
| RUNNING | Release only registered topology with bounded control and independent readers. Guest receipts remain distinct from host custody. |
| SEALED | On completion/cancellation/deadline/observation failure, stop new admission; retain existing debt and original time limits. |
| RETIRING | Independently attempt retained finalizers: guest stop when available, allocated graceful QMP shutdown and only preauthorized escalation on the still-owned original root. Join helpers/readers and perform each sole wait once. |
| CLOSED | Independently prove original root/helper retirement, endpoint/descriptor/reader closure, final input identity and resource reconciliation within the original proof reserve. |
| FAILED / UNKNOWN | Preserve causes, uncertain effects and unpaid obligations; do not waive retirement, repair authority, extend time or interpret missing evidence as absence. |

Failure describes the claim, not permission to abandon retained owners. Finalizers
are independently attempted after observer/control loss. After an owner is reaped/
retired, never signal a PID derived from that owner, old descendants or a new scan.
A same-UID kill or process whitelist cannot substitute for ownership.

Separate workload success, metric completeness, guest cleanup, host containment,
host resource closure and product acceptance in the terminal record. A clean QEMU
wait alone proves none of the other fields. Unresolved obligations forbid success.

## Independent failure requirements

| Injection / observation | Required result and finalization |
|---|---|
| Construction/registration fails | Do not release work; retire already-created owned resources and retain partial creation/debt. |
| Guest child double-forks/detaches/outlives its parent | Prove guest-domain containment separately. Incomplete inner cleanup/metrics stay failed even after VM retirement. |
| QMP/SSH EOF, malformed receipt, stalled reader or overflow | Fail relevant evidence/control, seal admission, retain bounded diagnostics and independently finalize the original root. |
| Graceful guest shutdown stalls | Record graceful failure; escalate only under retained authority and allocation. Forced retirement proves containment only. |
| Root/helper exits during cleanup | Sole owner records one wait; no post-reap signal, stale transport or PID-based adoption. Other retained owners still finalize. |
| Launcher/controller dies | A foreground child need not die. Establish independently retained fail-stop custody/lease expiry and root/helper cleanup, or abrupt-owner-death coverage is NOT_ESTABLISHED and launch admission fails. |
| Supervisor death or host sleep/reboot/power loss | Claim no guaranteed cleanup. Preserve recovery debt; no automatic reattachment/deletion without exact authority. Availability gaps invalidate affected measurements. |
| Input changes, endpoint collision or escaped host helper | Fail admission/closure; do not absorb unrelated work. Retain packet and ownership uncertainty. |
| Guest reports pass but outer proof expires | Preserve failed/unknown closure; no late passing publication or renewed deadline. |

A VM boundary does not automatically solve supervisor death or hypervisor escape.
This design assumes reviewed trusted host tooling and makes no hostile-code or
complete containment claim. Resolve original live authority, creation ordering,
owner/observer loss and final closure before admitting a launcher experiment.

Existing campaign vetoes remain intact. A VM-domain replacement predicate needs
reviewed exact source/effects and actual scoped evidence before adoption. Neither
an unknown-process filter nor a synthetic model can replace the current novelty
veto. Apple EndpointSecurity/entitlements are not selected dependencies; no host
security setting change is proposed.

## Bounds, disposition and next source step

All owners/helpers/finalizers receive shrinking allocations from one origin with
finite process/output/file/storage capacities. Work cannot consume cleanup/proof
reserves. Failure/sealing starts no new clock. Blocking native/filesystem/control
operations need credible retirement bounds or remain explicit readiness blockers.

Bind immutable base and exclusive overlay/export/scratch paths. Release only exact
originally owned objects under the approved disposition. Preserve failed receipts,
logs/input hashes and useful sanitized evidence outside ephemeral scratch. Never
delete historical failed/unknown roots or private HOME to regain clean state.
Uncertain leftovers retain debt and stop dependent admission; do not rediscover
and adopt numeric identities on a later run.

Rollback of this source-only decision leaves runtime/CI profiles unchanged and
retains superseded design history. A future executable rollback must seal
admission, reconcile original guest/helpers/ports/files and preserve failure
evidence before releasing fixtures. Active paths/tools/worktrees need no move.

Independent source review must challenge registration-before-release, sole waits,
detachment, escaped host helpers, identity reuse, control/observer/launcher/
supervisor loss, deadlines, resource joins and cleanup failure after workload pass.
Next implement an inert manifest/state validator and finite fault model alongside
metric decoders. It must not fork, signal, call native observer APIs, import
campaign drivers, dispatch VMs or certify native absence. Keep unresolved facts in
readiness output. Any native packet needs separately reviewed finite effects,
inputs and authority; no consumed approval is reusable. Existing signature/DCO,
independent review, required checks and conversation gates remain in force.
