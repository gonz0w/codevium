# Trusted verifier supervision and cleanup

K05 implementation refinement, admitted by the project agent under the continuing
owner instruction and the existing M2 PRD/EDD/TDD. This preserves the fixed trusted
fixture, local authority, numeric budgets, source/evidence contracts and provider
scope. Implementation and native qualification results are recorded separately.

The controller launches a fixed supervisor as a session and process-group leader. Its signer,
compiler descendants and sample service inherit that group. The supervisor holds
a controller lifetime pipe; controller EOF or signer loss kills the entire group
while its leader is still alive. Controller recovery only checks recorded group
absence; it never signals a stale recorded PID or process group.

Before allocating directories or authorizing a launch, persist an owner-only record containing a random
worker identity, derived scratch path, separately owned disposable cache and group
identity. The child cannot start work before the record is durable. Parent loss
before launch authorization cannot start a compiler. A supervisor holds no source
or credential-selection authority; the signer still uses the mutual-TLS API and
exact governed manifest. Successful execution independently inventories its group
before submitting proof.

After group absence, validate directory ownership markers before retiring scratch
and cache. Before recursive deletion, a durable retirement receipt records the
validated directory device/inode identities. Recovery can finish deleting partially
retired directories whose markers are already gone; a replaced directory fails
closed. The receipt is removed before the session record, so interruption between
those removals cannot authorize overlapping work. Missing/corrupt records, live/reused group identities, foreign paths or
unproved cleanup preserve debt and deny replacement. Cleanup failure cannot become
successful cancellation. Cancellation/completion wait for the owned verifier
session to retire, including idle cache. Restore cannot clone a still-owned live
verifier session from current security inputs.

Unproved cleanup and temporary verifier unavailability are distinct. Only verified
cleanup clears the former. Replacement is bounded to three per objective, recorded
outside the database with current security so restart/restore cannot reset it.
The admitted `verifier_replacements=3` permits four sessions in total, including
the first. Charge every session durably before launch; interrupted or failed
launches may consume an attempt and never gain a refund by restarting. A missing,
malformed or permissive counter fails closed. Configuration initializes it once;
ordinary startup cannot invent a zero counter. Historical disposable authorities
without this required current-security file need fresh fixture initialization;
their missing counter is not an automatic migration or reset.
Exhaustion blocks validation; it does not invent remaining process debt. Existing
controller steps can resume the saved phase after a qualified replacement without
an approval event. In-flight credential/authority changes invalidate the build;
fresh work must inspect current inputs and select the registered issuer anew.

`inspect` kind `objective` includes a `verifier` projection with
`cleanup_pending`, `max_sessions`, `sessions_started` and `unavailable` (null when
unconfigured). Agents use this projection without reading private paths. Cleanup
pending includes an owned idle session and the replacement barrier. The barrier
persists across the gap between retiring a failed session and publishing a new
one, so cancellation cannot race a new launch. Startup publishes the barrier before
opening an endpoint, then reports readiness after ownership is settled. Clean normal exit does not create
a temporary availability block in the deployment frontier. Successful proof
submission retires the now-idle verifier; cancellation waits for retirement too.

## Actual qualification and limits

`compiled_interruptions` in [work-results.json](work-results.json) binds the native
cases to exact committed executable inputs. The existing controller-loss and
delivery lanes also execute with supervision and use three agent credentials.

| Requirement/test | Actual check |
|---|---|
| CV-004/CV-T04/CV-T07 | SIGKILL the signer while its actual Go compiler is observed; prove old group/cache/scratch absence, replace within the cleanup budget and resume the persisted composition through fresh independent failure/repair evidence. |
| CV-011/CV-T07/CV-T09 | Cancel during actual compilation; retain cancelling until process/cache/scratch retirement; unchanged accepted source, no proof and zero owned resources/processes/caches. |
| CV-006/CV-T08 | Pause the actual Go invocation, signer and supervisor; kill the controller; rotate through offline owner administration while that native invocation remains paused/alive; resume the supervisor's EOF handling, retire old work and require fresh issuer-epoch-2/current-trust evidence. This is a controlled paused-build schedule, not live remote administration. |
| CV-004/CV-T07/CV-T11 | Exhaust all four sessions by killing signers, retain an unavailable block, restart the controller and prove the counter did not reset or launch a fifth session; cancellation can finish after independently proven absence. |
| CV-011/CV-T09 | `TestSessionCannotRetireForeignStateOrLiveRecordedGroup` rejects foreign markers/paths, symlinks, changed ownership records and a live/reused group without signaling it or deleting foreign state. |
| CV-T04/CV-T11 | Store regressions preserve the exact queued composition across a temporary block, hold cancellation across session/replacement ownership, refuse restore over active ownership and retain the session counter from current security. |

Exploration exposed and fixed a false normal-exit availability block and a
cancellation/replacement gap. The [failed signed-candidate run](verifier-recovery-failure.json) additionally
exposed controller loss during partial cache deletion; its owned fixture was
retired, its failure retained, and the final code persists retirement before
deleting markers. A regression verifies both partial deletion and directory
substitution. Only vanished scratch and explicit ephemeral security files are
ignored during concurrent byte accounting; required keys/counters remain strict.
The paused-rotation test also demonstrated POSIX
orphaned-group HUP/CONT behavior under the initial shared session; the final
supervisor owns a separate session so its lifetime pipe controls that schedule.
Failed native explorations retain private ownership/input records under ignored
`.tools/validation-cli-*`; owned caches/processes were retired through checked
recovery. These exploratory outcomes are not passing exact-candidate evidence.

The exact-candidate runs must pass the admitted cleanup limit; elapsed samples
are monotonic wall time. These cases alone do not close the full K05 workload,
RSS/CPU/storage or 30-scenario matrix. `/bin/ps` is a fixed bounded native inventory
command under the admitted macOS profile, with a separate process group, empty
inherited environment and bounded output/deadline. This is trusted fixture lifetime
management under the invoking user, not arbitrary-code isolation or hostile-host
rollback protection. Standalone supervisor SIGKILL with an unproved live descendant
group retains debt; recovery never kills that recorded group by PID.

## Interrupted resource accounting

[ADR 0009](../adr/0009-interrupted-build-resource-accounting.md) and the
[interrupted-resource guide](interrupted-resources.md) extend these schedules with
native RSS/state/cadence/control measurements and a conservative interrupted-build
CPU bound. The interval ends after proved retirement, including terminal cleanup
for cancellation/exhaustion; it never treats a lost wait receipt as zero CPU.
The six-case report is input/digest-bound alongside the normal-wait 30-scenario
report and independently rerun by CI. This can qualify the declared CPU budget
without claiming exact aborted CPU attribution. Governed throughput and the full
failure-matrix audit remain separate requirements.
