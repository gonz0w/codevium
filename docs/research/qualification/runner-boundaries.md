# Runner boundaries and qualification plan

R09 findings, October 14, 2026. Scope: research, not native runner admission.

## Observed host and trust

The research host reports macOS 27.0 (26A5421a), Darwin 27.0.0 ARM64, Python
3.14.7 and pinned Go 1.27.2. Read-only version probes find Docker 29.5.2,
Podman 6.1.0 and QEMU 11.1.1. No daemon, container, VM or native BSD guest was
started or inspected. Installed command availability is not a qualified facility.
FreeBSD jail/bhyve and OpenBSD pledge/unveil were not executed here.

The private GitHub bootstrap runner executes trusted maintainer PR code as the
host user. Its owner/repository check occurs before checkout, but it is neither
a tenant boundary nor proof that arbitrary generated code is safe. An agent
running locally or in a cloud has no implied right to that host or its credentials.

## Compared boundaries

| Boundary | Intended enforcement | Remaining responsibility |
|---|---|---|
| Working directory, temporary files, sanitized environment, ordinary subprocess | Reduces accidental coupling; controls passed inputs and a directly supervised process. | Same-UID code can reach other host state. Environment filtering is not a filesystem, credential, network or descendant containment boundary. |
| FreeBSD jail with explicit mounts, VNET and resource policy | OS namespace/resource restrictions with shared host kernel; VNET can provide a separate network stack. | Host rules must constrain egress, devices, mounts, UID mappings and resources. Shared-kernel escape risk remains; test actual settings and teardown. |
| Dedicated disposable VM | Separate guest kernel and bounded virtual hardware. | Hypervisor, image lineage, host shares, network policy, snapshots, credentials and lifecycle still require qualification. |
| OpenBSD pledge/unveil in a cooperating worker | Reduces permitted operations and filesystem visibility. | Requires correct application setup before untrusted work; preopened descriptors, children/exec and network capabilities must be tested. Not a standalone arbitrary-program sandbox. |
| Local containers / macOS sandbox profiles | Possible development facilities requiring an explicit design and runtime profile. | Presence of a CLI or profile does not qualify isolation, BSD support, daemon privileges or host mount behavior. No selection here. |

Primary references accessed October 14, 2026: the FreeBSD
[jail handbook](https://docs.freebsd.org/en/books/handbook/jails/) and
[virtualization handbook](https://docs.freebsd.org/en/books/handbook/virtualization/),
and OpenBSD [pledge(2)](https://man.openbsd.org/pledge.2) /
[unveil(2)](https://man.openbsd.org/unveil.2). These are living documents, not
proof for a deployed Codevium configuration. In particular, jails share the host
kernel, while pledge/unveil restrict cooperating processes; these distinctions
inform the comparison without establishing an escape-proof boundary.

## Minimum M2 boundary

Use only built-in deterministic agents, fixed synthetic service inputs and
trusted fixture executables. Never dispatch arbitrary agent-supplied shell or
provider commands to the maintainer host. If the implementation must compile/run
the fixed sample service locally, allow only the pinned trusted fixture manifest,
fixed argv and scratch workspace, with no resolved provider credentials. General
source execution remains unavailable until an admitted isolated facility exists.
This deliberately narrows M2 to protocol/lifecycle correctness, not general coding
agent hosting. Source bytes remain untrusted proposals, not executable authority.

Separate roles: clients submit work; the control authority grants scoped work;
facilities execute only admitted jobs; the effect broker resolves scoped secret
references and rechecks current authority at dispatch. Clients and build workers
never inherit the broker's provider credentials. Facility registration must bind
principal, platform/version/image, trust class, filesystem/network policy,
resource limits and supported evidence classes. A signed offer still needs
qualification evidence and current revocation status.

`TestPlacementRequiresVerifiedCapabilities` rejects untrusted-source execution,
network/provider-credential requests, another trust scope and a claimed jail
on the trusted-fixture offer. Local/cloud labels cannot change that result.
It tests the placement predicate only, not authenticated registration, actual
isolation or credential non-disclosure. R07's synthetic profile handoff remains
protocol evidence; real cloud identity, transport and host isolation remain open.

## M3 native qualification matrix

Before exposing a facility, pin patched OS/kernel/architecture, image and worker
hashes, mount/network/UID policy and test corpus. Test from inside the boundary:

| Axis | Required probes and passing observation |
|---|---|
| Filesystem | Parent/traversal, symlinks, rename races, preopened descriptors, devices and host shares; only declared scratch/input/output paths reachable. |
| Network | DNS, loopback/host services, IPv4/IPv6 and raw sockets; denied egress stays denied, including after worker replacement. |
| Credentials | Synthetic canaries outside scratch/environment/descriptors; no host/provider secret reaches agent or build output. Real credentials are unnecessary for these tests. |
| Lifetime | Worker/parent death, forked descendants, changed process groups and repeated PID allocation; lease expiry fences effects and the facility proves all owned processes stopped. |
| Cancellation | Cancel during setup/build/output collection and cleanup; retain unresolved external effects until independently reconciled. |
| Limits | Exhaust CPU, memory, storage, output, file descriptors and deadlines; control authority survives and reports bounded failure. |
| Recovery | Host reboot/restore, partial mounts and stale registrations; old epochs cannot resume effects, cleanup inventory remains actionable. |
| Escape/tenant | Cross-workspace reads/writes, socket access and authority forgery; verify both denied operation and preserved foreign state. |

Use dedicated disposable hosts/guests and owned synthetic resources. Kill, wait
and inspect descendants and mounts independently. An inability to prove absence
leaves cleanup blocked. Native tests must run on each declared FreeBSD/OpenBSD
profile; race support and cross-builds are separate facts. No M3 support claim
follows from this plan or from a sibling project's native evidence.
