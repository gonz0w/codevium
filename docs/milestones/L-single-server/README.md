# L01 · Private FreeBSD service

## Admission

Admitted for the [installer increment](https://github.com/gonz0w/codevium/issues/112)
by the assigned project agent on 2026-12-23, following the owner's selection
of FreeBSD amd64. Inputs are the signed alpha plan at `3113a0ea`, the existing
[B03 workflow](../B-production-server/first-workflow.md), P01, B01 and
[ADR 0018](../../adr/0018-bsd-lab-platform-profiles.md). This admits packaging
and focused testing only. Server support and production qualification remain open.

## PRD

1. Install a standalone bundle on one clean private server. An exact second
   install preserves project state and identities. Refuse incompatible state.
2. Enable boot startup and provide status, local diagnostics and graceful stop.
   Remote clients need private authenticated access without public listeners.
3. Preserve project, revision and receipt through service and host restarts.
   Leave migration, workers and signed release distribution to their own gates.

## EDD

Use the existing Go installer, server and client with one private PostgreSQL
cluster. Bind both listeners to loopback. Forward the HTTPS port over SSH and
give each client only its own mTLS profile. Run the service as a dedicated
non-login account. Keep daemon supervision, PID, executable paths and startup
configuration under root control. Do not enable a second PostgreSQL service.
No bhyve, build worker, Git checkout or compiler is needed on this server.

Pin the initial disposable lab to FreeBSD 15.1-RELEASE amd64 (base release),
Go 1.27.5 and PostgreSQL 18.7. The current FreeBSD package catalogs offer
18.7. This separate pilot profile does not change the 18.6 production fixture.
Use a fresh local QEMU overlay, 2 vCPUs, 3 GiB RAM, 16 GiB virtual disk,
restricted network, loopback SSH, no host mounts and a 105 minute VM limit.
Retain incomplete installations for inspection. Recover by restoring the
entire private state and matching binaries offline or using a fresh guest.
Never regenerate keys over existing state. Keep workers separate.

## TDD

| Requirement | Independent check |
|---|---|
| 1 | Compare configuration and identity hashes across repeat installation. Change permissions or input bytes and require refusal without replacement. |
| 2 | Check the service UID, listener addresses, rc.conf, PID and logs. Discover the project over an SSH tunnel from a separate client. Reject a foreign certificate. Verify API and private database stop together. |
| 3 | Publish a real baseline and query a committed request. Compare exact project, revision and receipt after restart and a reboot with a different boot time. Check only one instance serves. |

Record failures and cleanup. Cross-builds alone cannot pass. No load, HA,
untrusted execution, off-host restore or production cutover claim follows.

## L02 · Private project operations

Admitted 2026-12-23 by the assigned agent for [#113](https://github.com/gonz0w/codevium/issues/113)
after the L01 guest run. Reuse B02 project management and B03 workflow authority.

* PRD. A workstation owner creates and inspects private projects, grants and
  revokes agent access and observes work after reconnect without SQL access.
* EDD. Offer a fresh opt-in profile. Root supplies the initial issuer seed to
  the trusted one-time installer. Retain it outside runtime state. Keep Admin
  separate on loopback with its own login. Derive bounded commands from a
  verified predecessor, compare the pending plan before signing, publish via
  the existing operator boundary and replay exact bytes. Keep agent credentials
  separate and address work by project and objective.
* TDD. On the L01 guest profile use distinct content at identical paths,
  check positive and negative discovery and reads, then revoke and retry.
  Replay a retained creation and compare task identity, baseline, owner,
  lease, checkpoint and result across separate client processes. Reject a
  wrong signer and changed plan. Defer the integrated rehearsal to L06.

## L03 · Reversible Git snapshot pilot

Admitted 2026-12-23 by the assigned agent for [#114](https://github.com/gonz0w/codevium/issues/114)
after [L02 workstation evidence](../../implementation/freebsd-service.md).
Scope is one snapshot under existing B02 project authority and source bounds.

* PRD. Preview one local pinned Go commit, import its bytes and modes once
  for a scoped trial and export an accepted revision with a separate inventory.
  Git remains authoritative. No hooks, remote access, history or cutover.
* EDD. Use a trusted Git executable with an isolated repository view of the
  local object store, no checkout, and the existing Gitleaks tool with default
  rules on blob bytes. Reject unsupported entries, ambiguous paths and
  credential indicators before upload. Bind commit and inventory to the
  publication intent. Retain exact request identities and replay through the
  public API. Reuse verified revision materialization and acceptance proof.
* TDD. Independently compare paths, SHA-256, sizes and executable bits against
  Git. Exercise omitted working changes, hook sentinels, unsupported entries,
  secrets, replay, changed selection, nonempty destinations, receipt mismatch
  and continuing work in Git. Use the disposable L01 guest, a focused
  validation only and no provider or L06 run. Track history under G03.

## L04 · Two agents and recovery

Admitted 2026-12-23 by the assigned agent for [#115](https://github.com/gonz0w/codevium/issues/115)
on the L03 snapshot candidate and existing B02 task and validation contracts.

* PRD. Two workstation agents can checkpoint and resume work from one
  imported baseline. The operator can identify a conflict, validate a repair
  and recover the signed result after reconnect.
* EDD. Keep each agent's credentials and saved commands separate. Match
  the committed claim or checkpoint against live task ownership. Explicit
  reclaim uses the observed expired fence and leaves the atomic decision
  to PostgreSQL. Retain the exact request or composition on interruption.
  Run the Linux ARM64 build and HTTP oracle outside the FreeBSD service.
* TDD. Exercise changed and expired ownership, wrong receipts, unavailable
  worker inputs, disjoint edits, conflicting writes, an independently
  checked repair and verification after service restart on the L01 guest.
  Track native execution separately under #60.

## L05 · Read-only workstation console

Admitted 2026-12-24 by the assigned agent for [#116](https://github.com/gonz0w/codevium/issues/116)
on L02 project discovery and the L04 workstation branch, following the
[R12 console design](../../research/qualification/console.md).

* PRD. An owner can review visible projects and a selected work file,
  inspect assignment and validation progress, compare revision changes and
  check a receipt. The CLI remains responsible for mutations.
* EDD. Serve HTML from the workstation client on IPv4 loopback with a
  separate browser password. Scope every request to one pinned incarnation
  and one mTLS identity. Use public discovery, inspection and receipt
  reads. Keep keys, raw checkpoint text and source bytes out of HTML.
  Prefer ordinary links and optionally refresh details with locally pinned
  HTMX. No public web service, database access or new project authority.
* TDD. Compare CLI and browser values on the FreeBSD guest. Test anonymous,
  revoked, foreign, blank, failed, blocked, repaired, stale and disconnected
  views. Exercise escaping, keyboard access and fallback without scripting.

## L06 · Integrated rehearsal

Admitted 2026-12-24 for [#117](https://github.com/gonz0w/codevium/issues/117)
on the signed L05 candidate. This is a qualification exercise.

* PRD. Decide whether the owner can pilot one private project while keeping
  Git authoritative and preserving all committed work and access decisions.
* EDD. Freeze the signed inputs and [operator plan](../../implementation/freebsd-rehearsal.md).
  Keep service, owner, clients and isolated workers separate. Stop writes
  for a cold backup. Keep the latest signed epoch and backup hash outside
  the guest. Fence the old guest before starting a clean recovery target.
* TDD. Compare two authorized projects, denial after revocation, exact
  receipts, signed members, export inventories and bytes across service
  restart, reboot, recovery, downgrade and re-upgrade. Hold on missing
  evidence, time overruns, stale authority or ambiguous ownership.
  Use the [continuity check](../../implementation/freebsd-rehearsal.md#repeat-the-continuity-check)
  for subsequent captures. Run `python3 -B -m unittest tools.tests.test_alpha_continuity`
  for portable comparison regressions.
