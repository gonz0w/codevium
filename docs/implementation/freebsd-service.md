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
