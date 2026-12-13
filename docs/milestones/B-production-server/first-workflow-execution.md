# Proposed first-workflow component execution

## Local Linux ARM64 recovery fixture on the December server candidate

From the candidate checkout on a Mac with its existing rootless Podman machine running,
run `python3 tools/server-contracts.py --first-workflow --go-archive PATH`.
Supply the Linux ARM64 Go distribution matching `tools/go-artifacts.json`.
The target uses the locally cached PostgreSQL image in the existing image pin.
It builds the server, Admin command and selected test executable from this checkout,
then transfers those binaries and the verified toolchain into the private guest directory.
It starts the test in a transient systemd user service. Its 125-second runtime limit
and control-group shutdown cover the separate API, compiler and service process groups.
The driver checks the recorded cgroup's disappearance and retains the stopped database
container, volume and evidence. A failed or incomplete run requires inspection.

This test runs the staged Linux dispatcher, including three API and two Admin lifetimes.
The supported Mac local server and the production release each have their own acceptance.
The proposals and earlier runs below describe their original candidates.

### December 1 execution

Test-source commit `a76a542a77af1e3805b96af33a3153e828ae9693` passed
`TestPostgresFirstWorkflowRecoveryAPI` in 54.21 seconds on Linux ARM64 and
56.08 seconds on the Mac local server. Both used PostgreSQL 18.6 and Go 1.27.4.
Independent DB assertions covered duplicate creation and rollback, claim contention,
lost COMMIT, API death before COMMIT, restart, lease replacement and retrieval
of the original checkpoint and proposal. Both runs detected an HTTP conflict
and accepted the repaired revision with fresh signed evidence.

The Linux driver measured all five API and Admin lifetimes and verified cgroup
retirement. The Mac run used the retained component driver and checked that
every recorded process group had retired. The public production router and the
B02 workload still have separate acceptance criteria.
[Run identities, accepted revision and evidence digests](https://github.com/gonz0w/codevium/issues/59#issuecomment-7333689398)

## Historical bounded macOS adapter — source only, 2026-10-27

The owner's later direction permits this narrow Mac workflow path. The
`tools/first_workflow_macos.py` adapter reuses
`TestPostgresFirstWorkflowRecoveryAPI`, including actual SQL/RLS, competing
claims, mTLS, backend-confirmed COMMIT loss, pre-COMMIT API death and replacement,
DB-time lease expiry and different-principal checkpoint/source retrieval.
The PostgreSQL process is not restarted. The production router remains
heartbeat-only. The Linux proposal below is preserved as historical evidence.

The original candidate's one approved Mac component attempt **FAILED** on
2026-10-27 at the required pre-COMMIT quota-wait observation. Its original source,
data, credentials, logs and FAIL remain retained; that approval is consumed.
This corrected candidate is **NOT RUN against PostgreSQL**, with no retry
authorized. The source now clears the same admin connection's activity snapshot
with a separate checked statement before each activity count, and registers
context cancellation before later API cleanup hooks so identity-bound cleanup
runs first. A cached backend list is a strong hypothesis for the failed wait,
not a proven cause. The row lock, predicate, 700-ms window, 1-second lock timeout,
identity checks and all required assertions remain unchanged.

`prepare()` only reads files and returns an exact descriptor; it allocates no run
directory, process or credential. `execute()` and the explicit
`server-contracts.py --macos-first-workflow REVIEWED_PLAN` entry point require
separate action-time approval of that complete descriptor. A plan or hash is not
authorization. Default and historical Linux selection keep their original scope.

Bind the exact source-input manifest, Go 1.27.2/CGO-disabled Darwin/arm64 server
and server-test binaries with SHA-256 hashes, native macOS version/build, and
real PostgreSQL 18.6 executable paths. The runtime manifest must include
`postgres`, `initdb`, `psql`, `pg_controldata` and the complete reviewed non-system
Mach-O library dependency closure. The adapter verifies hashes and load commands;
missing files, unlisted dependencies or unresolved loader aliases fail closed.
The source manifest includes the new Mac adapter, its tests and every Go fixture
seam. Package/bottle identity alone does not supply installed binary/library
hashes. Acquisition remains a separate proposal: any future Homebrew acquisition
must explicitly skip formula postinstall (which would initialize another cluster)
and must not enable a service. Skipping postinstall also skips versioned library/
share links. The adapter requires those separately reviewed, non-initializing
links already to resolve to the bound real Cellar catalog/modules, includes their
targets and hashes in `installation_layout`, and passes `initdb -L` the exact real
Cellar `share/postgresql` directory. Exact `18.6 (Homebrew)` build output and SQL
version number `180006` are bound; there is no version-prefix acceptance. The
[pinned formula](https://raw.githubusercontent.com/Homebrew/homebrew-core/18d7e44c55e33fdeff74142c9ae6a52374d81238/Formula/p/postgresql@18.rb)
defines these build/layout details. This adapter neither acquires nor installs tools.

One fresh retained workspace sibling, for example
`codevium-b02-mac-e841c6a7d902b351`, has a 16-hex owner identity and 0700 mode.
Its private socket directory is at most 88 characters, leaving room for the
PostgreSQL socket filename within Darwin's 104-byte socket address. No retained
credentials or evidence depend on a temporary directory surviving reboot.
One deterministic loopback port in 20000..39999 is selected from that identity;
a collision fails without reselection. Bootstrap uses SCRAM over the private
0700 Unix socket. `pg_hba` permits only loopback `hostssl` SCRAM and explicitly
rejects plaintext IPv4/IPv6 TCP. TLS is enabled by reload after private certificate
creation in the existing Go case. No password appears in process arguments,
environment values or public output; configuration/credential files are 0600.

Before fixture SQL mutation, bind the fresh directory/data inodes, same-UID
native PostgreSQL PID/start/command, `postmaster.pid`, the `pg_controldata` system
identifier and the matching SQL system identifier/data directory/version.
Owned API start identity and retained directory identity are rechecked before
fault signals. The direct supervisor records fixed command sessions as well as
the PostgreSQL and test roots, checks identity before TERM, and refuses success
if any recorded group or output drain remains live. Ambiguity retains UNKNOWN.
There is one attempt, no automatic deletion, no fixture restart and no retry.

The exact component profile allows setup 120 seconds, selected test 120 seconds,
cleanup 30 seconds and total 300 seconds. Each output stream retains at most
8 MiB; excess output prevents PASS. Direct filesystem observations during waits
require PostgreSQL allocated data <=256 MiB and available space >=4 GiB.
These storage samples are observations, not a hard filesystem quota. Go uses
GOMAXPROCS=2 and GOMEMLIMIT=512MiB; those settings are not process-tree CPU,
memory or PID caps. Darwin `ru_maxrss` is bytes; Linux remains KiB. RSS observations
retain the existing 512-MiB per-process/control and 1-GiB conservative API sum
checks. **Native resource and capacity qualification are always false**, even
when functional/component assertions pass: no accepted Mac cgroup-equivalent
CPU/memory/PID containment has been demonstrated.

Retain all source/binary bindings, owner/process records, private credentials,
database data, bounded logs, storage samples, result and retirement evidence on
success or failure. Later disposal is separately scoped. Historical OPEN/UNKNOWN
custody, source equality/publication holds, main freeze25500336, disabled
Foundation384656092, all required native/platform/storage gates and issuer/public
activation remain unchanged. Component success does not close B03/N02, qualify a
worker or authorize production use, merge, release or publishing a check result.

## Historical Linux proposal

**Superseded historical Linux proposal; do not execute.** The owner's later
assignment makes Codevium FreeBSD-only, with no Mac/Linux testing or cross-build
validation. Preserve the original proposal below and its receipts as history;
it is not a request for current approval. B03 requires a reviewed FreeBSD-native
fixture/driver retaining the SQL/RLS/mTLS/recovery cases. FreeBSD setup and
dependent qualification remain deferred; no environment preparation is implied.

Status: **BLOCKED / NOT ADMITTED / NOT RUN**. This is one proposed component run,
not authority to execute it, activate routes, clear old ownership, or qualify BSD.
The exact signed source commit/tree and file/tool hashes are bound in the external
execution proposal accompanying this document, avoiding a self-referential hash.

## Recommended environment and scope

Use the **already running existing Linux ARM64 Podman VM on the connected M5**
only after independent admission. Reuse the actual PostgreSQL/TLS/process driver
instead of creating a new VM, database framework or public API activation flag.
This is the shortest component test of SQL/RLS and the durable work workflow.
The tradeoff is explicit: Linux component success supplies no FreeBSD/OpenBSD
runtime qualification, public-route acceptance, release or merge authority.

The selected child command after admission is:

```sh
python3 tools/server-contracts.py --first-workflow
```

Direct invocation now refuses before allocating anything unless it inherits the
original outer context and journal from `tools/first_workflow_guardian.py`.
The adapter's `prepare()` returns a descriptor without starting a directory,
process, fixture or credential. Its explicit `execute()` boundary remains subject
to separately authenticated exact execution authority; a packet digest or source
test is not that authority. There is no standalone execution/admission CLI.

It selects only `TestPostgresFirstWorkflowRecoveryAPI`, using three lifetimes of
its test-executable-only API child. The product `codevium-server` is also compiled
but its public command dispatcher remains heartbeat-only. No `make verify`, other
native test, image preparation or automatic retry is included.

Pinned inputs: the exact signed candidate and clean tree; all server/source/
security/wire and server-command files, `go.mod`/`go.sum`, `.go-version`, driver,
retain-only adapter,
`tools/product-check.py`, admission pins, and the unchanged owned bootstrap/image
pin. Use admitted Go **1.27.2**, Linux/ARM64 target, CGO disabled, no dependency or
compiler downloads. The image must already be locally admitted at
`docker.io/library/postgres@sha256:89f747171c4b0af0eacf5984550060be79786dbe286eb60cfa691d79d1e8b23f`
(PostgreSQL 18.6, Linux ARM64). The option checks exact RepoDigest/OS/architecture
and launches with `--pull=never`. Missing image/cache/environment stops admission;
it does not permit a pull, VM start, alternate cache or changed pin.

## Mandatory preconditions before any attempt

- Independently reconcile the **original** BSD preparation record for `38338f90`
  (206-GiB image versus its approved 64-GiB cap, ledger OPEN/closure UNKNOWN) and
  Mac refresh `fecc741c` (finalization/containment UNKNOWN). No process absence,
  new UUID, changed directory or approval to this proposal is closure proof.
  Preserve every original receipt/cache/namespace; do not reset, reuse or delete.
- Admit exact existing toolchain/module/image cache bytes and existing VM identity,
  running state, resources and free space. These have not been verified for this
  proposal. Do not borrow unaccepted historical cache custody or prepare a VM.
- Bind one exact source/tree/input manifest and binaries to an independently
  reviewed finite outer execution/cleanup guardian. Original consumed/expired
  timers and attempts provide no authority; this proposal starts no timer.
- Recheck main freeze25500336, disabled Foundation384656092 and unchanged mandatory
  checks. Issuer activation is outside this proposal. Uncertainty blocks execution.

These are real admission blockers. Source review and an affirmative response to a
conditional proposal cannot substitute for the missing proofs.

## Finite effects and resource ceilings

One new owner-recorded container and volume, one private run directory and one
loopback PostgreSQL port selected once in the VM's existing 20000..39999 range.
A collision fails; no port reselection/retry. Bind only to VM `127.0.0.1`; no host
firewall/DNS, external ingress, persistent service, GitHub setting or host account
changes. The test-only API and SQL bridge use loopback ephemeral listeners.

The owned database gets fresh random test passwords, a disposable CA/server/client
key set and test principals/memberships, TLS configuration, roles/schema and
fixture data. Privileged SQL is confined to that disposable database, with actual
requests using `codevium_api` (non-owner, NOBYPASSRLS). Test fault effects include
one withheld backend-confirmed COMMIT acknowledgment, one killed API, one restart,
a quota refusal and test-principal revocation. No real account/provider credential
or pre-existing database is used or altered.

Retain existing bounds: DB 2 CPUs/768 MiB/256 PIDs/64 connections, 256-MiB owned
PostgreSQL data cap and at least 4 GiB VM free space. API lifetime RSS <=512 MiB
each, conservative sum of all three <=1 GiB; control <=512 MiB. Four Go processors
maximum; offline compilation <=120 seconds per binary. Setup <=600 seconds,
selected test <=120 seconds, measured lane <=180 seconds. Observation rounds
wait two seconds between rounds; each remote sampling command may take up to ten
seconds. This is not a guaranteed two-second completed-sample cadence. A failed/
missing sample or unquiesced observer prevents PASS.
The source adapter reuses the existing reviewed `product-record` guardian profile:
1,500 seconds work, 270 seconds cleanup, 30 seconds outer reserve, hard end at
1,800 seconds. It does not add a profile or extend inherited deadlines. Within
that existing allocation it caps cooperative waiting at 120 seconds, preserving
90 seconds for root retirement/fixture stop; identity-bound retention gets at
most 45 seconds and independent guest/local proof gets at most 20 seconds.
Expired allocations fail closed. This supersedes the earlier unimplemented
1,620-second proposal **for preparation only**; no execution request is admitted.
The proposed stricter 1,536-MiB memory envelope is also **unadopted**. Existing
postmortem RSS checks and historical measurements do not establish live capacity.

Supply the existing guardian's source directory explicitly. Before importing,
the adapter checks exact SHA-256 pins for `product_lifecycle.py`,
`qualification_supervisor.py`, `product_adapter.py` and `postgres_lifecycle.py`.
No core is copied, bootstrapped or modified. Exact runtime/tool/module-cache and
transport admission remain action-time prerequisites. The real driver uses the
existing PostgreSQL phase for its builds, setup, transfer, samples and native
command; each receives the original deadline and acquisition journal. Child
completion binds the same inputs/context, actual result bytes and fixture ID.
The outer verifier independently checks guest retirement, the complete local
process baseline and every acquisition before accepting the child receipt.

## Cleanup, retention and result limits

Wait/reap only owned API children; stop only the recorded immutable container ID
after a fresh ID/name/token check, and verify the same ID is stopped. Observer
nonquiescence prevents concurrent cleanup. On ambiguity retain UNKNOWN, stop
promotion and require inspection; never stop a substituted name or unrelated VM.

Retain the container, volume, image, source/binary hashes, logs, resource reports,
owner record and private credentials/configuration (0600 in 0700 directories) on
success or failure. Do not publish credentials. No force removal, pruning, cache
cleanup or directory deletion is proposed; later disposal requires separate
scope. Retention is not proof that historical custody is closed.

## Operator containment reconciliation

The authorized boot read found August 30, before the two October attempts; it
establishes no intervening reboot. The original missing offending process identity
cannot be recovered by repeating current PID/boot reads. Preserve original
FAILED/OPEN/UNKNOWN records and the oversized image's lack of acceptance.

An operator-performed **full host shutdown and cold boot**, with guests left
stopped rather than resumed, can provide a new boundary for retirement of the
original host processes. A separately authorized, attributable post-boot read
must establish a boot time after both attempts and current guest state; guest
or container containment is not proved by the host boot timestamp alone. Record
that current-state reconciliation alongside the originals. It does not rewrite
historical success/closure, reset leases, accept the image, authorize VM startup,
or authorize a new workflow attempt. This document does not initiate or authorize
the shutdown, reboot, signals or observations.

Acceptance is the actual workflow in [first-workflow.md](first-workflow.md):
atomic creation and duplicate/quota rollback, populated unscoped/scoped/pooled
RLS controls, competing claims, context checkpoint, actual source publication,
backend-confirmed lost-COMMIT recovery, pre-COMMIT API death, restart, real DB-clock
lease expiry, different-principal checkpoint/proposal retrieval and stale-owner
fencing. The replacement uses the expected revision ID durably recorded before
submission; another principal's receipt stays private.

Even a passing component record leaves all applicable BS/native/platform gates,
required check issuers, supported-route activation and merge/release requirements
mandatory. No GitHub SUCCESS/check publication or deployment is included.
