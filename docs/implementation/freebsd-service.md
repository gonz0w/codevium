# L01 · FreeBSD service evidence

[Installation guide](../../packaging/freebsd/README.md) ·
[Admission and tests](../milestones/L-single-server/README.md)

Local QEMU TCG on Apple Silicon, 2026-12-23. The guest reported FreeBSD
15.1-RELEASE amd64 for kernel and userland, PostgreSQL 18.7 and an expanded
16 GiB virtual disk. The lab used 2 vCPUs and 3 GiB RAM. The official
`FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2.xz` matched SHA-256
`e4ca4db889f8559c9b9dfcacc70405c038476f4b6d41649b152d3809a2ed9e1f`.
Packages were checked against the FreeBSD 15 amd64 catalog and supplied
on a read-only disk. The guest had no shared checkout or external route.

The binary inputs are unchanged from signed source `ea5e7db5`. Go 1.27.5
built the three commands with CGO disabled. The first archive carried macOS
extended attributes and FreeBSD tar refused extraction. Using ustar fixed
the package. Two earlier guest seeds failed during setup before installation.
The initial negative client test failed locally because its identity lacked
a URI. A second test used a correctly formed identity signed outside the
installation trust root and reached the server.

| Check | Observed result |
|---|---|
| Clean install | The standalone bundle initialized a private cluster, enabled rc.conf and started the API. Both processes ran as codevium. Only 127.0.0.1 ports 9443 and 57371 were bound by that account. |
| Repeat and negative cases | A repeat preserved the supervisor PID and manifest. Exposed agent profile permissions, a modified rc.d input and unsafe state directory permissions were rejected. Restoring the original input passed. |
| Remote access | A separate macOS client used SSH forwarding and mTLS. The server logged client identity denial for the foreign certificate. The original client still succeeded. |
| Stop and start | The supervisor stopped, with no remaining service account processes or listeners. The PID changed from 2874 to 3732 on start. |
| Automatic startup | Guest boot time changed from 1798052750 to 1798053217. The serial console recorded shutdown and startup. PID 1231 served the same state without manual startup. |

## Durable work

Inside the guest, the controller onboarded a three-file Go module with
`local onboard`. Agent A added `const Answer = 42` to a.go with `local propose`.
An initial attempt to fetch the seed baseline under the new objective was
refused. The seed belongs to a different objective. The actual agent proposal
was fetched through `local checkout` with its own work file into three fresh
directories. Recursive file comparisons matched the proposal before stop,
after start and after reboot. This proves proposal retention, not signed
promotion. The workstation compared the complete project listing and
`codevium-client receipt` response byte for byte at each point.

| Identity | Value |
|---|---|
| Project | `376763f15cfbf1b3133512e848a824ea` |
| Request | `89b3b1f7ea87a3d12fef31626cf67de0` |
| Revision | `293cc7c7d831e530c03a41b8de63244332100a1f6e869a979d3f33e412ae2e34` |
| Receipt output SHA-256 | `166ecb149c64c02e3f9180d630c882aadf1f8e2f5a4c4b50d7504312ea220c7c` |
| Private manifest SHA-256 | `4bed77f88f4e96d1967dfbfa6b5e36007ef581d4bc10d56ba6f9f7a1634ec26c` |

The clean installation used archive `5c7402e636c5c87dc55b942fcd0a73726f7dd9af5df47b84152e9bf23cf5f3d0`.
Additional repeat-only directory, manifest and UID checks were exercised
against that installation using archive `8528cbf1552b5eb0a12b166393bec3428739875e654b8ddf4b25995998adcbb4`.
The binaries and rc.d file compared equal. The [guest regression](../../packaging/freebsd/check.sh)
initially used an unsupported sockstat option. Filtering by owner in awk
fixed it. As root, run `sh check.sh /root/codevium-bundle` before and after
restart. It checks repeat installation, listeners, identity and discovery.

This was an emulated private server test. It supplies no physical host,
worker isolation, load, upgrade, disaster recovery or production qualification.

## L02 · Workstation access, 2026-12-23

[Owner and client commands](../../packaging/freebsd/README.md#multiple-private-projects)
exercise [#113](https://github.com/gonz0w/codevium/issues/113) on the
L01 branch at `f783b011` plus the project changes. Fresh local QEMU TCG
guest, 2 vCPUs, 3 GiB RAM, restricted networking, FreeBSD 15.1-RELEASE
amd64 BASIC-CLOUDINIT UFS image (compressed SHA-256
`e4ca4db889f8559c9b9dfcacc70405c038476f4b6d41649b152d3809a2ed9e1f`).
PostgreSQL 18.7 from the local package ISO. Go 1.27.5 development bundle
SHA-256 `87c7d9010ca70e19cc9296f3d590629f483a86296d871ee2f7ffbe8ade86462a`.
This identifies the tested build before later workstation flag validation,
help, formatting and regression edits. No native hardware claim.

1. Installed with `--projects`, forwarded 9443 and separate 9444 over SSH,
   used distinct workstation mTLS profiles. Initial discovery showed
   `local` for A and an empty list for B. Created `tools`, granted B and
   verifier separately, then revoked B. Each request went through pending
   signature, offline signing, operator publication and exact Admin replay.
   Completed epochs 2 through 5. Reinstall verified unchanged.
2. Onboarded two directories containing `go.mod` (module example.org/a or
   example.org/b, Go 1.25) and `name.go` (package sample with constant
   Name set to a or b). Assigned name.go to slot A and go.mod to B. Both
   agents discovered and inspected only their own project, read byte-equal
   source there, and got HTTP 403 and zero bytes for the other project's
   known blob ID. B's first read after revocation returned 403 with no bytes.
   B's next list was empty and A still saw local. The verifier could still
   inspect a new ready task on tools. No workstation SQL connection.
3. From baseline `de402132fe028c84a0bb258e5099b9939f39500f4ee7acb17f6aa409e7387d6b`
   agent A claimed task `4f3c4c3995a52adde7901bb37ed6cc19`. A new client
   observed owner `d4e9525845bdc987ea854a1c1e454f1e`, epoch 1, version 2,
   lease through Unix 1798054482, checkpoint and paths. Resumed claim
   `9733d0fdc66ea0beb6504fa60e4f2ae7` to append `const Updated = true`.
   Task status with publication receipt `73a8620af4bd55805b2d4a80e6c95c19`
   recovered revision `70b4310e23a57a0f99e9f9f50407c4110b247ed8e86702a8980806c13837bd37`
   after reconnect. No acceptance or release assertion.
4. Retained a new canonical create-objective with fresh objective, task
   and request IDs against the same baseline. Sent via mTLS, set the
   socket read deadline to 1 ms immediately after sending, observed timeout
   and closed after one second. Two CLI workflow retries of request
   `ed62b5829919aa6427fa80be1b696396` produced identical bytes, both
   replayed, objective `6e19aaf5f4834cf91c7cddfb29fac1b6` and the same
   two requested tasks. No second creation acknowledgement.

An early manually rewritten profile had noncanonical JSON order. The
workstation flags now take the profile and pinned incarnation directly.
Mode-0600 fixture source was correctly rejected. Retried with 0644 files
and resumed the original claim. Go client tests required loopback and
a physical temporary directory. With TMPDIR=/private/tmp the client,
installer, Admin and focused owner and project preparation tests passed.
The first Podman setup stopped before disk inspection. Confirmed absence
of its resources before retry. The [PostgreSQL contract](server-read-api/evidence/3825d0f6434849a5b9b51b8db6440623/result.json)
passed on Linux ARM64 in 16.43 seconds. Both VMs stopped and the FreeBSD
guest synced its disks and exited zero.

[Remaining G01 work](https://github.com/gonz0w/codevium/issues/31)
includes versioned project documents, bounded search, dependency assignment
and evidence-linked decisions. Broader recovery qualification remains with
[B02](https://github.com/gonz0w/codevium/issues/51). This
alpha trusts the bootstrap host and operator and requires a maintenance
window for authority changes. Existing single-project deployments lack
an issuer backup. Migration, multi-step import recovery and the integrated
L06 rehearsal remain open.
