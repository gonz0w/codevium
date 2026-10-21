# Proposed first-workflow component execution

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

The sole command proposed after admission is:

```sh
python3 tools/server-contracts.py --first-workflow
```

It selects only `TestPostgresFirstWorkflowRecoveryAPI`, using three lifetimes of
its test-executable-only API child. The product `codevium-server` is also compiled
but its public command dispatcher remains heartbeat-only. No `make verify`, other
native test, image preparation or automatic retry is included.

Pinned inputs: the exact signed candidate and clean tree; all server/source/
security and server-command files, `go.mod`/`go.sum`, `.go-version`, driver,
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
Proposed outer guardian: at most 1,500 seconds work plus 120 seconds cleanup,
then hard stop at 1,620 seconds. This outer guardian is an admission requirement,
not an implemented or currently running authority in this source driver.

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
