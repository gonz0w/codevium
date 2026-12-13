# N01 first Go-service test design

Codevium is FreeBSD-only by the owner's 2026-10-23 assignment. No tests or
validation may run on Mac/Linux, including portable/intercepted suites and
cross-builds. Retain these assertions for FreeBSD-native execution; earlier
results are historical only. FreeBSD setup and dependent native execution
remain deferred.

| Requirement | Source verification | Native acceptance still required |
|---|---|---|
| NW-01 | `TestWorkerSourcePreparationToBuildRetireTestExternalOracle`: actual first-service/module/four-record snapshot and existing preparer, framed transfer/materialization, intercepted fixed compiler, actual temporary artifact fsync/readback and custody receipt. | Exact admitted guest/compiler builds the real service; independently hash/read back durable external artifact through authorized storage. NOT RUN. |
| NW-02 | Fixed bhyve/child command tests; initial readiness/no POST retry regression; strict bounded codec; external-oracle negative health/redirect/oversize tests. | Actual no-NIC build, isolated oracle-only test networking, no host share/credentials, real HTTP behavior and image separation. NOT RUN. |
| NW-03 | Scope/profile/tree/module rejection before facility effects; guest output cannot contain acceptance; custody and retirement mismatch tests. | Actual PostgreSQL/RLS/mTLS/current-time/lease/revocation binding, artifact access control and independently protected issuer. NOT RUN. |
| NW-04 | Unknown start/stop/transfer/custody/revocation/oracle/Finish cases retain original capacity; build retirement ordering; aggregate three-cleanup ceiling and absolute deadline regressions. | Kill/lost-result/restart/disk/log exhaustion with attributable descendant/monitor retirement, durable original claims/custody and measured capacity. NOT RUN. |
| NW-05 | Execute source-contract and unsupported-runtime refusal cases on the admitted FreeBSD target; no other-OS cross-build lane. | Actual FreeBSD/amd64 bhyve qualification. Other OS adapters are outside scope. NOT RUN. |

Compile-only first-service evidence also records the actual artifact size and
B02 planning-workload mismatch. `TestWorkerArtifactProtocolCeilingDoesNotAdmitAProfile`
keeps the existing governed 16-MiB ceiling bounded; it grants no native profile.

All worker tests intercept process and HTTP boundaries. The artifact is literal
nonexecutable bytes; no compiler/service/VM/listener/database/provider/signer runs
inside this suite. Actual ordinary temporary files test transfer/materialization
and fsync/readback only. Compiling the guest command never runs its privileged or
native paths. Existing source preparation and M2 materialization limits remain.

Focused command with installed pinned Go and an offline private accepted module cache:

```sh
go test -p=1 -parallel=1 -count=1 -timeout=60s ./internal/worker ./internal/source ./cmd/codevium-job-guest -run '^Test(Worker|Server|Typed|Tree|Bounds|Filesystem)' -v
```

Then run the existing admitted portable assembly, vet, Python source checks and
compile-only platform lanes. Do not invoke guest entry, server native driver,
fixture bootstrap or default whole-product gates under source-only authority.
`make verify` remains the mandatory publication gate; native source equality is
expected to reject this changed assembly until exact qualified evidence exists.
No new baseline, skip or previous pass can waive that rejection. Existing B02
SQL/workflow/native evidence remains unchanged and does not qualify N01.

N02 custody source increment traces NW-01/03/04 to `TestWorkerCustody*` in
`internal/server/worker_artifact_test.go`: actual transaction SQL/body arguments,
atomic quota/readback/receipt failure, lost COMMIT acknowledgment, expired original
request/lease replay, current chain before/at/after expiry, narrow runner/project
scope, malformed input rejection and real signed initializer action validation.
The private entry performs post-COMMIT authenticated readback in source; actual
network/database behavior remains NOT RUN. Existing content-read and receipt
routes are reused; the worker mutation action remains unregistered publicly.
Root build/validate tasks only are supported; descendant grants are not bypassed.

`TestClientWorkerArtifactResolvesOriginalReceiptAndVerifiesBytes` runs the actual
SDK through intercepted HTTP transport: verified original custody/artifact, unknown
receipt with no resubmission, wrong job/profile before download, corrupt bytes,
raw hash/length mismatch and incarnation change all preserve the read boundary.
No socket/listener, real credential or network effect occurs.

The N02 claim continuation uses `internal/server/worker_claim_test.go` against the
actual staged workflow/heartbeat/custody transactions: root build and validate
runner claims, checkpoint preservation, assigned unaccepted revision, rejection
of class/role/lineage/source/version/epoch mismatches, current-chain bounds,
fresh-time renewal/expiry, COMMIT-loss uncertainty, original receipt replay after
historical lease expiry, and artifact custody after a same-epoch renewal without
changing the original Job digest. These are intercepted pgx tests, not actual
PostgreSQL concurrency, mTLS, host retirement or restart acceptance. No lease
expiry test constitutes capacity retirement. All native gates remain NOT RUN.


The admitted allocation continuation is tested in `worker_allocation_test.go`:
actual reservation/phase SQL, hidden busy slot, immutable original task epoch,
sequential retirement and exact actual-byte artifact receipt before test start,
no start token on replay/UNKNOWN/lost COMMIT, no release before result+retirements,
post-quota DB expiry/final original-allocation fences, and bounded Admin
containment-only recording after revocation. DDL checks retain zero seeded
facilities, immutable history, existing worker column privileges/FORCE RLS and no
SECURITY DEFINER. `TestFreshInstallRefusesOldSchemaBeforeWitness` refuses format 1
before witness publication. All are source/intercepted checks: real PostgreSQL
constraint/RLS/concurrency, maintenance upgrade, worker connection, physical host
identity/custody and native process/device/network enforcement remain NOT RUN.


Completion regressions also exercise task write-lock ordering, task/version and
active-counter fence failure, result-key conflict, final receipt quota/facility
fence rollback and COMMIT uncertainty. The original JobID receipt is checked via
the production receipt transaction. `TestClientWorkerResultRecoversOriginalObservationWithoutMutation`
uses actual SDK read-only HTTP transport interception for saved job/profile,
retirement/outcome/artifact-request mismatch and unresolved-without-resubmission.
The typed record is unsigned observation, never governing acceptance.

The N02 dispatch continuation uses `worker_enqueue_test.go`,
`worker_dispatch_test.go`, `worker_connection_test.go` and
`worker_reconcile_test.go` against the application parser, actual transaction SQL
and pgx/transport configuration boundaries. It checks controller-only explicit
worker creation; exact source/task/version/epoch/path/checkpoint binding;
queue/quota/deadline/conflict rollback; original receipt replay/query with current
chain expiry; ambiguous COMMIT without acknowledgment; no dispatch from historical
claim replay; bounded/hash-verified Go source; separate max-four TLS/SCRAM worker
pool; refusal before/at/after role preparation; and read-only original allocation
inspection after lease expiry. Restart reads reject missing history, proof/phase/
observation mismatch, changed or dropped custody and incomplete final results.
No inspection mutates capacity or issues a start permit.

These portable checks execute no database/connection/listener, native process,
guest or real credential operation. Synthetic certificate generation remains an
in-memory configuration fixture. Actual PostgreSQL role-membership semantics,
RLS/mTLS/concurrency, COMMIT-loss/restart, physical host enforcement and exact
source equality remain unqualified. The already known native-equality failure is
retained without repeating that gate for this source continuation.

`TestWorkerHostInputs*` runs retained input/preflight code on literal temporary
data. It rejects unsafe roots/UIDs/modes/links, symlink/FIFO/directory inputs,
changed hashes/inodes, empty/growing/over-budget inputs, altered launch data,
closed/wrong-job/profile bindings and cancellation. It checks same-root advisory
exclusion, non-destructive handle close and retained build writes before test.
The actual intercepted Run path now requires this preflight and tests missing
pins, input mutation after authority Check, a second valid root and a closed
original object; invalid inputs cannot start the first/second guest respectively.
No monitor, firmware or disk fixture is executable content or an actual VM image.
These local filesystem checks do not qualify native exec/path/device custody,
physical/retained storage, hard IO deadlines, aggregate process/network limits,
FreeBSD locking/retirement or actual SQL authority. Those gates remain NOT RUN.

`TestWorkerSupervisor*` connects the actual worker.Run to the concrete server
Boundary/Reservation and existing real transaction functions through scripted pgx
authentication/SQL and intercepted physical effects. The standard-library example
source is read as data; monitor/firmware/disk inputs are nonexecutable literals.
The ordered path commits reservation and both start intents, retires build before
artifact storage/test, binds exact bytes/receipt, calls the external oracle,
records both retirements and completes/retrieves the original result receipt.
Cases cover lost reserve/build-start/test-start/retire/finish acknowledgments,
expired final DB fence, attributed unknown start, unknown retirement, artifact
COMMIT loss/replay without resubmission and preservation of original request/proof
metadata. No unknown path frees capacity; ambiguous completion is not overwritten.
The DB clock is independent of the host wall clock, delayed clock-query tests
charge latency, and effect/Exchange contexts cannot extend the original lease.
Preflight handles close deterministically even when SQL/physical debt is unknown,
without deleting retained files. Missing physical capability refuses before claim.

These are source correctness tests, not real PostgreSQL/RLS/COMMIT-loss/mTLS,
FreeBSD device/VM/process/network/resource/retirement or restart qualification.
The fixed supported-FreeBSD supervisor source is now present but unregistered.
Profile/aggregate-capacity qualification, retained guest/storage and operational/
native/issuer/activation/publication holds remain; the known native-equality
gate is not rerun.

## N02 fixed privileged supervisor continuation

Journal recovery regressions additionally reject incomplete/foreign final results,
missing or altered retirement observations, replaced/regressed evidence, skipped
phases, post-completion writes and resumed work after UNKNOWN. A valid original
complete chain and UNKNOWN followed only by its attributable cleanup remain
readable; neither observation authorizes reuse or native acceptance.
The actual original-journal parser also reads complete/incomplete histories with
no live socket and rejects missing/oversized records or foreign installed
profile/facility. The root CLI and filesystem checks are compiled, never invoked.

`TestWorkerBroker*` exercises the real local client/core protocol through in-memory
pipes and actual worker.Run, with retained literal inputs and intercepted OS,
compiler/service and external-oracle effects. It checks original job/profile/
facility/generation binding; durable intent before effect; sequential build and
test/custody/retirement/completion; lost intent/running/start/retirement/completion
acknowledgments; no retry or false root-capacity release; bounded headers and
unknown fields; altered command/environment/name/resource rejection; retained
phase lifetime after Start reply; conservative receive conversion; idle phase
expiry/EOF once-only cleanup; and read-only original journal inspection retaining
partial/UNKNOWN evidence; disk usage without prepared-byte double counting;
unchanged envelope bounds and overflow rejection; prebuffer refusal of malformed
test/oversized replies; captured device/view requirements; and original absolute
cleanup reserve, independent profile-derived session/phase ceilings and refusal
of inflated peer deadlines. The existing actual SQL mapping tests require native
Complete to follow acknowledged SQL completion. No in-memory pass qualifies host
RCTL/PF/ZFS, UID/device access, privileged syscall ABIs or bhyve boot/IO/retirement.

Earlier portable verification recorded affected Go tests/vet and compile-only
FreeBSD/amd64, OpenBSD/amd64 and Linux/arm64 outputs. Those original receipts
remain historical; this is not a command to repeat that matrix or acceptance
on FreeBSD. Current validation must execute the meaningful cases on the admitted
FreeBSD target, after the deferred setup and exact authority. Actual native
routes/services remain inactive. Required source equality, end-to-end
PostgreSQL/RLS/mTLS/COMMIT-loss/restart, physical isolation and capacity gates stay
mandatory and NOT RUN; old evidence is never rebound to changed bytes.

## N02 explicit CLI retrieval continuation

Author focused CLI regressions for original result-to-artifact request routing,
unknown receipt without retry, receipt/blob/hash/job/profile/incarnation mismatch
with no bytes exposed, and short/failed stdout writes. Existing SDK transport
regressions retain cryptographic byte and canonical receipt checks. These tests
are NOT RUN on the Mac; execute them only in the admitted FreeBSD lane after
the deferred setup. Source review does not satisfy native acceptance.
