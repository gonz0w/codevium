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
