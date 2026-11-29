# N02 durable worker allocation — source contract

Admitted for source implementation by the authorized Codevium project agent,
2026-10-23, within N02 #60 and the adopted N01/B02 worker/PostgreSQL authority.
This supersedes only the first source slice's no-SQL-schema exclusion. It creates
no new principal class, execution facility, account, credential, deployment,
network policy or governing issuer. No native profile is admitted or activated.

## State and access

Add finite installer-owned facility rows, project-scoped allocation rows and
append-only transition history to the existing PostgreSQL authority. A facility
is keyed by the unique canonical physical-host identity, never a profile alias,
and has one immutable Profile ID, and at most one current
allocation. The installer alone may seed/reconfigure it after exact admission,
including reconciliation of all historical OPEN/UNKNOWN debt. Fresh installation
seeds **zero facilities**. Workers cannot INSERT/DELETE/reconfigure a facility.
This is not another scheduler or a host-local authority journal.

Reuse the existing free-or-current-project RLS pattern: a busy other-project slot
is invisible and unavailable. The existing non-owner worker role gets only slot
ownership-column updates and its project allocation/history access. FORCE RLS
remains enabled; no SECURITY DEFINER function or cross-project reader is added.
Existing private authenticated runner calls require explicit `worker:execute`
project/objective/checkpoint authority. Adding that action in source installs no
live capability. It never grants artifact-read or result-issuer authority.

Allocation identity is the immutable Job ID/body/digest, facility/Profile and
original owner/task epoch. A task epoch has at most one allocation. Persist and
commit the allocation before any guest effect; lost acknowledgment is UNKNOWN,
never permission to repeat Reserve or start a replacement. Existing source,
current DB-time claim, policy, certificate chain and grant checks precede new
mutations. Every transition compares the original allocation and causal version. Only a fresh
acknowledged starting transition supplies a single-use intent token. Reading or
replaying persisted intent cannot authorize another launch, even under the same
guest name. The host still needs its current effect-time authority and enforcement.

The normal sequence is reserved → build-starting → build-retired → test-starting
→ test-retired → complete. Persist each starting intent before effect. Build
retirement must bind the exact generated guest name, Job/Profile, phase and
independently attributable observation before test start. Test start additionally
requires the existing durable artifact receipt/bytes binding. Completion retains
the unsigned original result, both retirement observations and artifact receipt
atomically with slot release. It does not accept a revision or issue a signature.

Any uncertain phase can become UNKNOWN while preserving its original identity,
retirement observations and capacity. Lease expiry, revocation, process restart,
new names or missing records never free a slot. No timer releases capacity.
Transition history is bounded and immutable; quota failure retains the existing
allocation, not an effectless success. Result/outcome evidence is not fabricated
when a transition acknowledgment is lost.

## Cleanup and format boundary

Revocation blocks new worker effects. The existing separately authorized Admin
maintenance boundary may record original attributable retirement/UNKNOWN after
revocation or lease expiry, under project and original allocation fences. It may
not start a guest, invent proof, accept work or silently release capacity. The
first source increment retains UNKNOWN for further exact reconciliation; it does
not provide destructive disposal or an automatic recovery-release API. This
permits durable containment recording without restoring the revoked runner.

The schema format advances from 1 to 2; format-1 writers and databases refuse
the new runtime. Fresh private installation uses format 2. Upgrading/restoring an
existing database requires a separately reviewed maintenance migration with exact
inputs/backup/current authority and all held native gates; no automatic migration
or live DDL is supplied or authorized here. Historical format-1 evidence is kept.

## Verification and remaining host work

Intercept the production pgx transactions for same/cross-project busy slots,
original identity and epoch uniqueness, current grant/source/lease/chain expiry,
phase ordering, artifact and retirement mismatch, quota rollback, COMMIT-loss,
UNKNOWN retention and no release without the exact original fence. Check DDL
immutability/RLS/column privileges and format-1 refusal. These tests do not prove
PostgreSQL concurrency/RLS, storage durability or native containment.

A concrete host adapter still has to enforce the admitted aggregate resource,
exact input/device/network, bounded IO and attributable monitor retirement
policies, using these durable transitions. No default adapter is registered by
this source contract. Actual host/device configuration, credentials, installation,
native execution and release/publication remain separately held.


Normal completion takes the task write lock before facility/usage locks, atomically
marks that same task/epoch complete, decrements its active counter once, publishes
an immutable typed result receipt under original Job ID, and releases the original
slot. The existing actor-scoped receipt GET resolves it under current authority
without rechecking the old lease. Its typed record includes the persisted artifact
request key, so `Client.WorkerResult` can recover the saved Job/Profile observation
and then use `Client.WorkerArtifact` for independently verified bytes. No new
endpoint is introduced. Unknown result receipt is not permission to retry.
Admin containment cannot publish a completed result or change task/queue state.
Controller creation/dispatch and separate worker connection source are now staged
under [the dispatch contract](dispatch.md). [Retained input preflight](host-inputs.md)
feeds the existing worker Run/Start path, but actual monitor/device/network/resource
enforcement and retirement/source-to-SQL host mapping remain missing. This source
backend does not supply a runnable guest job path.
