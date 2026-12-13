# N02 fixed FreeBSD VM supervisor — adopted source contract

N02 #60, within the existing PR54 product outcome. Owner approval
`Sentinel_ba1966d32b588191b295b27167d664f3` at 2026-10-23 12:36:20 UTC adopts
recommendation A from `Sentinel_4d4b1ded5a9881919f604f8e7b34d991`: a supported
FreeBSD release, unprivileged database worker and small privileged supervisor
restricted to the original job's VM. This supersedes the prior unadopted
CURRENT/non-root proposal, not isolation, external verification or capacity holds.
Approval covers design/source only. No privileged service is installed or active.

## Concrete application path and privilege boundary

The private `runPreparedFreeBSDWorker` constructs the kernel-authenticated local
`SupervisorClient`, then calls the existing SQL-backed `runPreparedWorker` and
`worker.Run`. Current authentication, locks, fresh DB-time/epoch fences and
acknowledged one-use start intents remain in the restricted DB worker. Root
receives no PostgreSQL, provider, oracle or signing capability. Public routes,
scheduler registration, default server configuration and issuer activation remain
absent. Other platforms return unavailable, with no host-execution fallback.

`cmd/codevium-vm-supervisor` is source for the dedicated root service process.
Its staged default startup binds only the fixed local Unix socket for one prepared
job; private `--monitor-child` uses inherited
protected descriptors. It creates no UID, credential, grant, interface, directory
or installed service. Future explicit qualified activation is required before
invocation. Never install it setuid or add sudo access. The already prepared
socket directory must be root-owned 0750 with the explicit worker group; the new
socket starts private then becomes root/worker-group 0660. Both peers still verify
kernel UIDs. Existing sockets are refused and retained, including on shutdown;
no automatic unlink/reuse or new namespace bypass exists. The process owns only
this original job and fixed children, with no unrelated children or secrets.

The fixed socket is `/var/run/codevium/worker.sock`. Both peers authenticate the
kernel's FreeBSD LOCAL_PEERCRED UID; the worker refuses root execution, and root
accepts only the explicit protected worker UID. No authentication field in a
packet can replace these checks. Protected installation supplies canonical
root-owned policy under `/var/db/codevium/worker`, exact profile/kernel/tool pins,
preinstalled rules/topology and numeric targets. No installed policy or default
resource values are supplied by this candidate.

The finite protocol has inputs/check/files/start/exchange/retire/complete and an
explicit read-only original-journal inspection. It has no executable, argv, path,
UID, image, resource, policy, network-setting or configuration request. Scope binds
the original Job, Profile and facility plus one root generation/input-set identity
across both phases. Root reconstructs the launch itself. Only protected replies
supply paths; modified launch data or cross-session custody cannot authorize Start.
Headers are capped at 8 KiB; payloads retain existing source/artifact/log limits.
A narrowed response limit is charged at every layer before buffering; test replies
reject any artifact body before reading or allocating it.
There is no shell, arbitrary-command interface, automatic reconnect or retry.

## Physical lifecycle source

Root retains private no-follow monitor/firmware/disks and independently pins all
six fixed control executables, including bhyvectl and its own child executable.
Before launch, it checks the exact supported kernel release/version fingerprint,
preinstalled RCTL rules, PF enabled status plus main/anchor snapshots, isolated
tap snapshot and ZFS quota/reservation/available capacity. The dataset mountpoint
must contain the protected root; every actual retained input/tool descriptor must
be on that filesystem. Usage includes prepared inputs only once: the total quota
and reservation cover bounded input/tool/journal usage plus cleanup headroom,
while current available space need not contain the input budget a second time. Hash snapshots are
configuration comparisons, not proof of confinement or a qualified envelope.

Source targets FreeBSD 15.1-RELEASE/amd64 with an exact security-patch/kernel pin
before qualification. [FreeBSD's supported-release policy](https://www.freebsd.org/security/)
and the [15.1 bhyve manual](https://man.freebsd.org/cgi/man.cgi?query=bhyve&sektion=8&manpath=FreeBSD+15.1-RELEASE)
are the platform basis; no CURRENT-only control mode or close-to-destroy promise
is assumed. Codevium is FreeBSD-only; Linux/OpenBSD adapters are outside scope.
Stable versioned contracts do not establish another supported runtime.

A durable original starting intent precedes process/VM creation. The child
receives only retained monitor/firmware/phase-disk descriptors and bounded metadata,
checks exact bytes, joins the fixed preinstalled `codevium_vm` login class, applies
the admitted CPU mask and disabled core dumps, rechecks the deadline, and executes
the fixed monitor plan. Root opens the phase disk read/write only after binding
its inode to retained custody. No home share, candidate host command or inherited
secret environment is supplied. Build has no NIC; test has only the admitted tap.
Quiet boot/serial framing and actual fdescfs/firmware/disk behavior need native
qualification; compile-only success cannot establish them.

The original fresh DB-relative phase deadline travels as same-host
CLOCK_MONOTONIC nanoseconds. Receive/conversion anchors local time before reading
that clock, charging IPC/scheduling latency. An RPC reply ends the request, not
the retained phase context. Exchange and idle reads cannot extend that phase;
EOF, cancellation or phase expiry attempts the same original cleanup once.
The original work deadline plus reserved cleanup slices fixes an absolute root
session end, capped independently by the profile envelope anchored at service
entry and the parent deadline; the peer cannot inflate it toward 2400 seconds.
Each phase also has its own boot/build-or-test ceiling. A start cannot consume its cleanup reserve; both the EOF path and
watchdog clamp cleanup to that same end, with no reset after expiry.
The native watchdog independently enforces that original bound, including an
idle or lost worker connection. Guest stdin remains open through the external
oracle; closing it immediately after exchange would stop the trusted guest parent.

The dedicated root process acquires the FreeBSD descendant reaper before effects.
Retirement uses that owned tree, not a recycled PID/group. It waits/reaps its
children, explicitly destroys only the captured generated VM through pinned
bhyvectl, then separately observes absence of its kernel VM/devices and reaper
descendants. Process Wait or a successful command alone is not proof. Attempted starts without a captured original VM device never produce a positive
retirement proof even when its name is absent. A retained devfs root/view identity
is checked; unfiltered visibility and exclusive admitted control are still native
qualification prerequisites, not proven by filesystem metadata alone. Missing or
changed device identity/view, timeout or incomplete observation retains UNKNOWN;
there is no guessed-PID recovery. The [procctl source](https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/sys/procctl.h)
and [bhyvectl source](https://github.com/freebsd/freebsd-src/blob/releng/15.1/usr.sbin/bhyvectl/bhyvectl.c)
define the mechanisms; no such operation was executed during source validation.

## Durable custody, completion and restart

The root-owned append-only `slot.jsonl` records original scope and transitions,
syncing the starting intent before spawn and attributable proofs before replies.
Each unsigned retirement hash binds retained bounded process/exit, device/view,
reaper and named-VM-absence observations, not only a synthesized name. These
observations are not independently qualified acceptance or a protected signature.
Any existing journal prevents a new launch, including after restart. Failed or
partial writes never authorize a new attempt. The explicit read-only inspection
returns retained original metadata with sticky uncertainty; it does not inspect
live guests/processes, infer present retirement, create a permit or release debt.
Unknown/partial records remain visible after attributable cleanup.
Inspection requires the original ordered phase history and append-only cumulative
proofs/observations. Each retirement observation must bind the original scope and
phase and hash to its retained proof; complete additionally binds the final
result to both retirements. Malformed, replaced or regressed evidence is UNKNOWN.
Historical UNKNOWN permits only its original phase cleanup, never resumed work.
After service exit the retained socket is intentionally not rebound. The explicit
root-only `codevium-vm-supervisor --inspect-original` entry reads only the fixed
protected policy and original journal, validating its original job/profile/facility
and full history before bounded canonical stdout. It has a five-second deadline
and no caller path/job/configuration arguments. It neither contacts nor replaces
the socket, runs controls, adopts processes, acquires a reaper, writes data nor
releases capacity. The DB worker cannot invoke it as root; operator execution and
native qualification remain separate. This source command was never invoked.

The existing SQL authority records both retirements, exact artifact custody and
the original final result. Only after SQL completion is acknowledged does the
worker request the root terminal observation. A lost root completion reply is
UNKNOWN to the caller: the server may already have written complete. Do not
assert either retention or release from that lost reply; inspect the original
records without resubmission. No Hold overwrites uncertain SQL completion.

This source increment supports the first prepared job only. The journal and
consumed input set remain retained even after complete; this is **not automatic
facility/input reuse**. Reusable handoff must preserve all old journals/debt and
admit fresh inputs explicitly; no deletion/reset/new namespace is supplied here.
No physical-capacity release is claimed merely from the terminal record.

## Resource targets and remaining action boundary

No numeric aggregate envelope is adopted. Source-policy shape refuses values
outside the unchanged 16-GiB execution/64-GiB storage planning ceilings, including
explicit broker/control overhead; this is not a new measured envelope. Guest RAM flags, RCTL virtual-memory
accounting and broker address-space rlimits are different from total resident or
kernel VM memory; their actual coverage and cleanup headroom remain unqualified.
The [RCTL manual](https://man.freebsd.org/cgi/man.cgi?query=rctl&sektion=8&manpath=FreeBSD+15.1-RELEASE)
distinguishes login-class aggregate accounting from per-process limits. A future
exact policy must include broker/control/monitor/guest/transfer overhead, retained
storage and cleanup reserves, measured on the exact admitted host. The proposed
8 GiB aggregate and 1536 MiB trial remain unadopted. Fixed resources have no source
defaults and unknown capacity is never reclaimed from lease expiry or reboot alone.

The unchanged B02 planning artifact is 4 MiB versus the measured sample's
5,779,626 bytes. The 16 MiB protocol ceiling is not a planning-cap waiver; the
8 MiB planning suggestion remains unadopted. Whole-service capacity admission,
actual host/profile/tool/input/device/PF/ZFS installation, worker credentials,
PostgreSQL/RLS/mTLS/restart/COMMIT-loss qualification and exact native execution
remain held. Main freeze25500336 and disabled Foundation384656092 remain. The
known executed-format1/current-format2 equality failure is not rerun or rebound.
A prior reboot proves present pre-boot host-process retirement only, not historical
acceptance or retained guest/storage disposal. No historical evidence is rewritten.
