# Same-base proposals and governing acceptance

This B02 increment covers the session-expiration and cache conflict in the
[proving scenario](../../product/proving-scenario.md). It refines BS-03 and BS-07
within the [admitted server design](admission.md). The scope is one project and
objective, two agent identities, one shared base, and one independently verified
repair. No deployment or production activation is required for the test. If a
fixture has desired infrastructure, PostgreSQL must still commit its intent
with acceptance and leave execution separate, as BS-07 requires.

The same-base source assembler takes immutable revisions and canonical trees.
It verifies member identities and write preimages, rejects overlapping writes,
changed reads, missing causal dependencies, and parents different from the
selected base. It sorts member IDs and paths deterministically. The server must
load members under the project and objective scope, then verify exact bytes and
validate the final tree before storing a composition. The assembler's output
grants neither execution nor acceptance authority. Whole ancestry composition
remains outside this bounded check.

## PostgreSQL integration and acceptance assertions

1. A controller assigns two different tasks on the same immutable baseline.
   Each agent claims and publishes from its own task using its own certificate.
   Independently compare the recorded project, objective, base, task owner,
   epoch, revision and paths with the expected fixtures. A candidate from a
   different project or objective, stale task, or another base must reject.
   The staged two-task candidate extends the single-root contract with an
   optional second root task. The controller supplies distinct task identities
   and narrowed checkpoints. Both queue reservations, checkpoints, objective,
   and original response commit together. Prior single-task requests and
   receipts keep their format. The component fixture can grant two available
   active slots; the installer still initializes the active limit to one.
   The staged baseline extension lets the controller pass an existing,
   content-verified project revision in the creation envelope's `base_revision`.
   Creation pins that exact revision on both tasks and leaves `accepted_id`
   null. Claim and publication must match the pinned task base, and any current
   accepted revision still takes precedence. A proposal may read the exact
   pinned parent from another objective in the same project. Ordinary revision
   lookup remains objective scoped.
2. The controller selects exact proposals and records the verified composition
   under current authority. The independent oracle runs a real Go build and
   rejects the combined expiration/cache behavior, even though the paths do
   not overlap. The negative evidence must bind the exact composition and
   create one repair assignment without changing the accepted revision or
   reserving delivery effects. Replaying the same failed evidence must not
   create a second assignment.
3. The repair creates a new immutable revision referencing the failed work.
   Rebuild the new composition and verify it with fresh signed evidence bound
   to the actual artifact, oracle, policy, issuer and current work fences.
   The worker's unsigned result is an observation. The independently trusted
   evidence issuer must be admitted and kept outside the candidate's authority.
   The PostgreSQL schema's acceptance constraints do not authenticate a signature
   or establish verifier custody.
4. Commit evidence, the exact accepted revision and its intent atomically.
   Reject stale membership, authority, evidence or source. Independently compare
   stored identities and artifact bytes with the repaired build. After an
   interrupted acknowledgment, use the original receipt and verify one accepted
   revision and one intent batch. A rollback must expose neither.

`TestComposeSameBase` and `TestSameBaseCompositionWithRealHTTPOracle` passed
with Go 1.27.2 on macOS ARM64. The latter built the combined input from two
proposals, observed `SESSION-BOUNDARY` and `SESSION-EXPIRED-CACHE-HIT`, and built
a distinct repaired artifact that passed the independent HTTP checks. These
component checks do not create PostgreSQL work or governing evidence and do not
satisfy the server acceptance assertions.

The isolated two-task candidate passed `TestPostgresFirstWorkflowRecoveryAPI`
on November 29, 2026, with PostgreSQL 18.6 on macOS 27.3 ARM64. The test took
45.01 seconds. It observed both ready tasks and queue slots, exact creation
receipt replay across replicas, and two distinct authenticated owners on the
persisted tasks. The runner verified that its owned process groups were absent
and retained the private evidence. This covered task creation and claims. The
fixture did not publish two revisions from a shared nonempty base, assign a
semantic repair, or promote signed evidence.

- Component plan SHA-256: `1fbd2b92fbc08338d01bb3cd5724a568c134052bd17fcafaba8a5b6ba4271747`
- Source patch SHA-256: `5a17d373edced82a99363a2be775042d5de312f60853d34dcd0ede79794f0830`
- Native result SHA-256: `696ccc509826047290883f4d0f98bfdf22ee590ced218c84307620ad40e15e79`

The isolated shared-baseline candidate passed the same PostgreSQL test in
45.51 seconds. The test inspected both persisted task bases, rejected claims
that omitted the selected base, and used two mutual-TLS agent clients to
publish distinct revisions. Independent hash checks and PostgreSQL reads
confirmed the same exact parent and zero acceptances. The runner verified
owned-process retirement. This was a source publication fixture; the
conflict, repair and signed governing acceptance sequence did not run.

- Component plan SHA-256: `7492bcf2bc84df88276682a3f2d2bfe783fe2fb93ec351f105d528a1fd0e0ba0`
- Source patch SHA-256 (relative to the two-task candidate): `c1f32fca79bfb06d884b49457745c2c0fa1214b90f5791521fa9907b6e6c4499`
- Native result SHA-256: `d65f334a0b062cedd888594f3bf4c52b75639769b8b19a045807376b44cc3144`

## Full staged PostgreSQL fixture result

On November 29, 2026, the assembled staged server passed the complete fixed
two-agent scenario on macOS ARM64 with PostgreSQL 18.6. The enclosing
`TestPostgresFirstWorkflowRecoveryAPI` took 53.76 seconds. Two separately
authenticated agents published expiration and cache changes from the same
verified baseline. The server persisted their exact composition. The
independent Go build and HTTP oracle rejected the combined behavior, and
signed negative evidence queued one repair without promoting source. Replay
returned the original repair. After an agent published the repair, a fresh
build and HTTP check passed. The API rejected both an agent's evidence attempt
and a tampered signature. Valid evidence committed the repaired revision and
its zero-effect intent together, and replay left one acceptance. All owned
processes stopped.

An earlier attempt failed at composition selection because its controller
query attempted to read a peer membership protected by actor-private RLS.
The correction uses the scoped project key projection for selection. Evidence
submission still checks the authenticated verifier's own current membership
and key. The earlier failure and its cleanup record remain intact.

- Passing plan SHA-256: `4610098aff1f4b5cba5b0328965d0bea7793f5f40ecd5feb48243d0d7be5887f`
- Assembled source patch SHA-256: `6e8db666cd307164011acf8a8df9920bf054d32b3db0f5119e6e39ffd8d9dd95`
- Passing result SHA-256: `761895af891862f780eb81f3c1e8a8e82cc48c68ed56c7e3b987dd86a85782d9`
- Failed result SHA-256: `6e39823416c6ef5e0f24c9bfc1fe2bdfbcaa8a7a0aacfbf5c8014ea74200dfb1`

## Recovery at the final acceptance commit

A follow-up ran the full staged fixture in 53.86 seconds. A dedicated bridge
withheld PostgreSQL's acknowledgment after the transaction containing the
acceptance insert committed. The first API returned `unresolved-request`.
The second API returned the original committed receipt, and an exact replay
returned the same bytes. Independent SQL checks found one acceptance, two
evidence records (failed and passed), and one intent batch. All owned
processes stopped. The product code was identical to the preceding passing
candidate; the follow-up changed only the integration fixture.

- Recovery plan SHA-256: `c7fd281583636aaa7ba5edc9100fc72744504253272130f7d0cb83fc5bc0cc14`
- Fixture patch SHA-256: `3f5eddd07fe2f4bef8c79c9607c77c7895d9cde982f864645f410cbc7be0a23a`
- Recovery result SHA-256: `406a6d6c50699f3dadf36a1d10e3fb90f29fe6ef7899b971773a41f768870565`

This fixture leaves default public routing unchanged. Real provider intents
and full BS-T06/CV-T17 qualification remain open.

## Local API pilot on the Go health service

The November 29 local pilot ran the normal `codevium-server --local-poc`
executable against PostgreSQL 18.6 on macOS ARM64. A test driver installed the
private authority and drove the application over mutual TLS. The executable
served every request through its local application handler. The staged test
dispatcher did not serve the pilot.

The pilot used the checked-in `examples/first-go-service` project from the
candidate. It verified the original source digest, adapted startup to publish
a disposable loopback address, and introduced separate health-policy and
cache files. Two scripted agent identities published independent proposals
from that immutable baseline. One added a draining response and the other
cached healthy responses. After warming the cache, the independent verifier
observed a healthy response while draining and rejected `HEALTH-DRAINING`.
The repair bypassed the cache on draining requests. The fresh artifact passed
the `/healthz`, draining, unsupported method and missing route checks.

In local mode, the controller submits `compose` with sorted revision IDs and
the verified manifest blob ID. The current verifier uses `inspect` with
`kind=composition`, the exact composition ID and an offset of zero. It receives
the pending composition, trust bindings and source manifest. It retrieves the
content-addressed source through the existing authenticated content API. The
verifier then builds the allowlisted tree, signs the exact observation, and
submits it with `publish-evidence`. The agents cannot inspect the verifier job
or submit governing evidence. Signed failure creates one repair. Fresh positive
evidence commits acceptance and its zero-effect intent. The pilot also verified
exact receipt recovery from another API after a lost acceptance acknowledgment.

The passing run took 53.57 seconds. The first attempt stopped during early
fixture setup with `FileNotFoundError`. The retry used a bounded retry of the
whole storage observation when a file disappeared during enumeration. It kept
the existing storage limits and refused incomplete observations. Both attempts
verified retirement of all owned processes.

- Passing plan SHA-256: `290efef0c99c9a8353be9c1bb60762701f45e65fc62b29bb28213572aeed03f3`
- Local pilot patch SHA-256: `2624ee69db60d3696bc28388780f107e8087a9bc13033d9a66606a755f531a86`
- Passing result SHA-256: `69682a76118fb984ef18b81059101cd5eb044684ccd2ce09cfb3d3fa3839706d`
- Failed result SHA-256: `1ec4270cf0d8389b0c6a3f13658545e953ec7e749fe515529311062fabc61e71`

The local pilot uses a fixed catalog of source trees for this project and a
verifier hosted by the external driver. The default public API, qualification
for arbitrary projects and native isolated workers remain separate.

## Go project pilot without preapproved revisions

The `go-http-service/v1` contract binds the verifier, build tool, objective and
ordered HTTP checks. Its `trees` and `target_trees` arrays are both empty.
The controller selects revisions after publishing; the server computes and
persists the exact composition. An external verifier retrieves its source
through the API and signs the observation for that composition, artifact and
current authority. The repair must retain the original manifest ID. The normal
fixture runner rejects this profile before running anything. The local pilot's
reviewed-source runner separately checks the exact tree derived from the
authored changes before it builds or executes it.

The full pilot passed in 54.42 seconds on November 29 with the normal loopback
server and PostgreSQL 18.6. It used the separate quota-service Git repository
at baseline `ab9f98684025e72b9ba0fbcea69fd25160e7a18f`. One scripted agent
lowered the bulk quota from 10 to 2. The other cached quota by account.
After a standard request warmed the cache, the independent verifier observed
10 instead of 2 for the same account's bulk request. Signed failure created
one repair task, and the repair included tier in the cache key. The repaired
artifact passed all four HTTP checks. The server rejected a weaker manifest
for the repair, a valid signature tied to the wrong tree, a tampered signature,
and evidence submitted by an agent. Signed acceptance committed one revision
and one zero-effect intent. A second API recovered the same receipt after the
final commit acknowledgment was lost. All owned processes stopped.

- Passing plan SHA-256: `5b22df8846d832da198e06d94ceb41a13092ad8e1338c916c26931549591d511`
- Incremental patch SHA-256: `597ba7bc604ad6e7f7d5109e2a9c7af2bb30ffc50fba9482a17464bd68c08d48`
- Result SHA-256: `470cd415b8c5e04632a594b18337c96e6d3e3d6acb5ae6dc9f435106eb73a9a9`

The demonstrated execution profile is a reviewed standard-library Go 1.27.2
HTTP service with offline dependencies and bounded loopback checks. Arbitrary
repository execution requires an independently qualified worker isolation path.
Default public routing was unchanged.

## Local VM worker pilot

On November 29, the full PostgreSQL workflow passed in **63.70 seconds** on
the local server candidate, using the same separate quota-service Git
repository and two scripted mTLS agent identities. The manifest had empty
tree lists and the jobs used no preset revision IDs. The verifier fetched
the API-selected tree and its content-addressed blobs. A QEMU 11.1.1 worker
using Apple Hypervisor built each selection with Go 1.27.2 inside an Alpine Linux ARM64 guest.
After reaping the build VM, the worker wrote and read back the artifact on
the host, then booted a separate test image and sent it the artifact.

The guests had no virtual NICs or host mounts. The test guest checked
that it had only loopback and that the source tree and toolchain were absent.
The Go subprocess ran as an unprivileged guest user. A bounded serial relay
returned HTTP status and response bytes. Expected responses, acceptance
decisions, PostgreSQL access and the Ed25519 signing key stayed on the host.
The worker reaped both test VMs before the verifier signed their evidence.

| Composition | Build VM PID | Test VM PID | Worker time | Observation |
| --- | ---: | ---: | ---: | --- |
| Both agent proposals | 67753 | 68981 | 9.119 s | `BULK-AFTER-STANDARD` failed. Signed evidence created one repair across replay. |
| Repaired proposal | 69036 | 69907 | 8.855 s | All four original checks passed. Fresh signed evidence accepted the repaired artifact. |

The API rejected a weaker repair manifest, the agent's publication of
verifier-only evidence, a signature tied to the wrong tree, and a tampered
signature. PostgreSQL committed one accepted revision and one zero-effect
intent. A second API recovered the exact receipt after the final COMMIT
acknowledgment was deliberately dropped. All four VM processes were reaped
and the fixture confirmed that all owned host process groups had stopped.

The first full attempt stopped before acceptance because the build guest
powered off before the host finished reading its last frame. The corrected
guest stayed alive until explicit retirement. The worker, source and
validation Go tests, all 20 Mac launcher tests and the repository snapshot
check passed. The incremental patch applies to the preceding general Go
candidate.

- Accepted revision: `31be9bc0416160707276194a67719aabdd2084700b1c71e07d34ede2f2972c51`
- Accepted artifact SHA-256: `d0fd127997400d7e9f742a18d5c6484929a0b7302399979b76646a6fcabf7966`
- Passing plan SHA-256: `4ecd89146082c501f1ee1820cde22ab96a5bddc42bf003dd52f129bf95fd7a17`
- Incremental patch SHA-256: `7b9a5f26cbed5dee644b2ac8f049fc9addfb394e199d0d67699a8dabc7dee5ac`
- Passing result SHA-256: `cfa43b6770a21476c1a90cd0637f6f308963d7aaaeddd160d654e4714be49983`

This exercise covers a bounded, offline Go/HTTP build with a root module. The
QEMU adapter lives in the local pilot candidate. Production worker admission,
durable dispatch and replacement, capacity, and the FreeBSD/bhyve
qualification tracked by N01 remain open.

## Durable local VM dispatch and recovery

This increment exercises a bounded part of BS-05/BS-T04 and repeats the
BS-07/BS-T06 governing acceptance scenario. The loopback candidate queues
each selected VM composition in the same PostgreSQL transaction as composition.
The selected verifier uses `worker:dispatch-local-vm` to claim, retire, or
complete the job. The objective version, immutable composition and base,
current authority, attempt ID and epoch fence the transitions. PostgreSQL
stores the lease from database time and retains each transition and its
command receipt. A fresh claim acknowledgment permits one supervised launch.

The local supervisor starts a credential-free worker and its QEMU process in
an owned session. A claim replay supplies the original receipt. Replacement
requires a retirement report from the current authorized verifier after the
original worker and VM are confirmed absent. Lease expiry alone leaves the
original attempt unresolved. The recovery budget permits one replacement.
A completion binds the exact artifact bytes and independent HTTP failures
before signed evidence can accept a revision or create a repair.

On November 29, the full pilot passed in **63.58 seconds** using
the separate quota-service repository and two scripted mTLS agents. The crash
was injected after worker 10601 sent the selected source to
build VM 10614. The supervisor verified the worker's SIGKILL,
killed the orphan VM and confirmed that the process group was gone. A second API
replayed the original claim exactly. It denied replacement until the original
epoch's retirement was recorded, then granted epoch 2.
The API rejected completion under epoch 1.

| Composition | Durable phases in PostgreSQL | Worker observation |
| --- | --- | --- |
| Both agent proposals | Ready, leased, retired, leased, complete | Replacement failed `BULK-AFTER-STANDARD`. Signed failure queued one repair across replay. |
| Repaired proposal | Ready, leased, complete | All four original checks passed. Signed acceptance committed once. |

The API denied signed evidence before its worker result was committed.
PostgreSQL committed one accepted revision and one zero-effect intent after
the repair. A second API recovered the same committed acceptance receipt
after the deliberate loss of the COMMIT acknowledgment. All owned processes
stopped. The earlier attempts retired their owned processes after exposing
the command envelope, fixture grant, accounting, and replay-header mismatches.
The affected Go tests, Go vet, 20 launcher tests, and the repository snapshot
check passed.

- Accepted revision: `a73870822f3d9404405e0064fb881cbc27d2539ed92b9964a696bba521389dad`
- Accepted artifact SHA-256: `d0fd127997400d7e9f742a18d5c6484929a0b7302399979b76646a6fcabf7966`
- Passing plan SHA-256: `0284aeb68ed51e59539eb1a3ab5e7101c08b35b752315467b4c2ee34335399bd`
- Incremental patch SHA-256: `82c7b24ed616302fbfdeb10a92a5cf43e3a028a8ee0a87c4d6bbc432c67efab9`
- Passing result SHA-256: `a2408bc9be2a31f7e857805d99999f3ee42b188249d904d06f03e913ade21347`

The patch is based on the retained local VM candidate. This run covers one
build-phase worker crash with its host supervisor available. Production
facility admission, recovery after supervisor or host loss, multi-project
scheduler fairness and capacity, and FreeBSD/bhyve qualification remain open.

## Local supervisor-loss recovery

The loopback PostgreSQL candidate associates a private host custody directory
with the original attempt and epoch. The supervisor and worker share an
inherited lifetime lock. The worker durably records its process group before
launching QEMU and records the build VM before announcing that source was
sent. The worker watches the supervisor's control pipe throughout execution.
Loss of that pipe cancels the VM and prevents a successful worker response.

A replacement supervisor reopens the original custody directory and verifies
the attempt, exclusive lock availability, and absence of the worker group and
the recorded process IDs. It issues no signals to IDs read from disk. The
verifier records the custody digest and both supervisor identities in the
retirement receipt before claiming the next epoch. A missing journal, held
lock, or live process leaves the original dispatch unresolved.

The full PostgreSQL pilot passed in **58.00 seconds** on
November 29. The test sent SIGKILL to supervisor 30274 after
its worker 30275 sent source to build VM 30276. The
worker observed control-pipe EOF and stopped QEMU. Recovery process
30283 confirmed the original worker, VM, and process group
were gone. It rejected a different attempt's use of the same journal. The
test independently matched the retained journal digest to the PostgreSQL
retirement record. The interrupted attempt left no artifact.

A new claim remained blocked until the server recorded retirement. Epoch 2
rebuilt the same two-agent composition. The server rejected completion under
epoch 1. The replacement detected `BULK-AFTER-STANDARD`, signed failure
created one repair across replay, and the repair passed all four checks.
Signed acceptance committed one revision and one zero-effect intent. A second
API recovered the exact committed receipt after the acknowledgment was
dropped. The runner confirmed all owned processes were gone.

The affected Go tests, vet, launcher tests, and repository snapshot checks
passed. The patch applies to the retained durable-dispatch candidate.

- Accepted revision: `462c44268db57ea9b34e309df2922aebd8712b428ca2cacc0e07215fbec42db5`
- Accepted artifact SHA-256: `d0fd127997400d7e9f742a18d5c6484929a0b7302399979b76646a6fcabf7966`
- Original custody digest: `4cc7a66a21d83e3c16563e1b691e92db62254b82f430b9df3f824ed7fe4a94bf`
- Passing plan SHA-256: `1bd74539203b0599a51113218027c52593a994d12883a77057a20bf590f1ea87`
- Incremental patch SHA-256: `be6fe7044fd56e675dcd2fb48c45819090abd38fc35eaadf485a220d5f9eecca`
- Passing result SHA-256: `498e05658af55e38dc6957cb7bedee0c330d50551d532c3e45fd83b4b7c20c38`

The evidence covers supervisor loss after build-source handoff on the same
host, with a surviving worker, verifier and private custody volume. Host
loss, missing or incomplete custody recovery, production scheduling, and
FreeBSD/bhyve qualification remain open.

## Local host-loss recovery

The pilot runs the interrupted build on a disposable Linux ARM64 worker-host
VM. Its custody journal is created in guest tmpfs. The VM has no disk,
virtual NIC, or host mount. The power controller is a separate process
outside that failure domain, with its own Ed25519 key pinned in the governing
manifest.

The verifier first records the host as unreachable. This quarantines the
original host incarnation and epoch immediately. The power controller
then cuts power to the exact VM it launched and confirms its exit before
signing a proof scoped to the project, objective, composition, attempt,
host incarnation, and epoch. PostgreSQL keeps the claim held until the
verifier records that proof. The next claim needs a fresh host incarnation
and a higher epoch. Recovery uses the retained database records and the
power proof after the guest custody journal disappears with the VM.

On November 29, the final PostgreSQL pilot passed in
**58.92 seconds**. The original VM (PID 50038)
started a real Go build and wrote the journal inside its own RAM. While the
VM was still running, Codevium recorded `host-unreachable`, denied its old
result, and refused a replacement. The power controller forcibly stopped
and reaped the VM, taking the journal with it. A second API continued to
deny replacement until it durably recorded the signed power fence. The
test independently read back the proof from PostgreSQL and verified the
signature with OpenSSL.

PostgreSQL rejected local process retirement as a substitute for the power
fence. It rejected a changed signature, a valid proof presented for a
different attempt, and a claim on the old host incarnation. It granted
epoch 2 to a fresh incarnation and rejected completion under epoch 1.

| Composition | PostgreSQL phases | Result |
| --- | --- | --- |
| Both agent proposals | Ready, leased, host-unreachable, retired, leased, complete | Replacement failed `BULK-AFTER-STANDARD`. Signed evidence queued exactly one repair across replay. |
| Repaired proposal | Ready, leased, complete | All four original HTTP checks passed in the separate test VM. Signed acceptance committed one revision and one zero-effect intent. |

A second API recovered the exact acceptance receipt after the COMMIT
acknowledgment was dropped. All owned processes stopped. The initial
attempt aborted during runtime inspection before PostgreSQL or QEMU
started. A subsequent process check found no remaining runtime inspector.
The affected Go tests, vet, 21 launcher tests, and repository snapshot checks
passed. The incremental patch applies to the retained supervisor-recovery
candidate.

- Accepted revision: `0ebcdd4e6827b899ba1adc9ada8bc13dbca53753c2306e2b3b5e5bed627cd04b`
- Accepted artifact SHA-256: `d0fd127997400d7e9f742a18d5c6484929a0b7302399979b76646a6fcabf7966`
- Power-fence ID: `39f221a1fbb9dfe001f040b0a4f72a62d038722d7205ae515532757d953e6b09`
- Passing plan SHA-256: `f6468ce80a8406b2472476c8e8af2be43e14541fadacdef5bf6598524755b618`
- Incremental patch SHA-256: `f8df252c8dcc4adc51e86fb8acf02ae527184781f97570c5a2a493ee83bd6b36`
- Passing result SHA-256: `34884ec0a9900dbb2d0b355c8f9e39da6be7cc49e9b4722f87b9a1c147afc1a9`

This run simulates the loss of the worker host and its volatile custody
volume while PostgreSQL and the out-of-band power controller survive.
Physical and cloud fencing, loss of the power controller, and production
capacity remain separate qualification work.

## Real host-fencing pilot

**Status on November 29, 2026:** Deferred until a usable deployment is
available. The owner limited this pilot to local physical infrastructure.
The preflight stopped before execution. The checked-in configuration
has no designated worker and independent power endpoint. The previously
known LAN SSH endpoints rejected access or timed out, and local service
discovery returned no Redfish or IPMI advertisement. None of these checks
established which physical machine was idle or safe to fence. No real
worker was powered off and no live two-agent result was produced. The
retained local plan, patch, result, and transcript digests still match,
and the simulated power-fence signature still verifies.

Use an idle worker with an independently managed power path and a
replacement worker outside the original failure domain. Keep PostgreSQL
and the verifier running throughout the test. Bind the original claim to
the physical machine identity and worker incarnation. Use volatile
storage for the custody journal, and keep the old host out of the worker
pool through acceptance. For Redfish, confirm the serial number and
`ForceOff` support on the designated computer system, then read back
`PowerState=Off` from its management controller. A managed power outlet
needs a verified mapping to the machine and independent power-state
observation. [Redfish computer system actions](https://redfish.dmtf.org/schemas/v1/DSP2046_2025.3.html).

1. Start the exact API-selected composition on the original worker and
   observe that its build and volatile custody journal exist. Quarantine
   the original attempt while the host is still running. Observe rejection
   of both an old-epoch completion and a competing claim.
2. Fence the original host through the independent power controller.
   Record the completed provider operation and read back terminal state
   bound to the same immutable host identity. Sign the original attempt's
   fence only after that readback. If power or identity is uncertain,
   preserve the hold in PostgreSQL.
3. Recover through the second API with the original journal unavailable.
   Check that an absent, tampered, or wrong-attempt fence leaves the job
   held. Persist the valid fence, claim on the replacement, and verify that
   the original epoch remains fenced and cannot publish a result.
4. Finish the two-agent pilot on the replacement. Confirm one conflict,
   one repair across replay, four passing checks on the repaired artifact,
   one signed acceptance, one zero-effect intent, and exact receipt
   recovery. Record provider operation IDs, power observations, epoch and
   artifact identities, the acceptance receipt, and final resource state.
