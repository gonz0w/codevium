# BSD lab services and explicit qualification profiles

Status: Accepted platform scope and source-only design direction, October 19, 2026.
Authority: owner's BSD-only lab clarification and subsequent delegated instruction
to document the platform migration, fixture/resource design and VM ownership contract.
This decision admits documentation, not a runtime adapter, native experiment,
CI replacement, deployment or platform support claim.

## Decision

Deploy lab services on FreeBSD/OpenBSD. Identify three roles in each evidence
profile: development/launch host, product execution guest, and external client.
macOS may remain an editor, Git client, portable checker and owned VM launcher.
Run the proposed Codevium server component qualification inside a disposable BSD
guest. Native compiler/resource and lifecycle claims identify the actual guest.

Propose FreeBSD 15.1 amd64 first, subject to exact patch/image, native PostgreSQL/
toolchain/package and observer admission. Existing suite use is not Codevium
support evidence. Other server OS/architecture and execution-host/provider
capabilities qualify separately; OpenBSD execution does not imply server support.

BSD-only governs lab service deployment. Preserve external Mac clients and existing
platform tests. Preserve Aervium's future optional Linux bhyve instances without
provisioning or expanding them. Mac execution-agent/local-native support remains
separate existing scope, not a BSD lab beta gate. No tests are deleted and no open
qualification is marked complete.

Use the [server fixture/resource design](../research/bsd-lab/server-fixture.md) and
[VM ownership/failure contract](../research/bsd-lab/vm-ownership.md) for source-only
follow-up. Neither is executable admission or run authority. The product remains
provider-neutral; QEMU, SSH, GitHub and named suite projects are lab/bootstrap
choices, not product prerequisites.

## Mismatch and evidence

- [ADR 0016](0016-production-server-priority.md) and
  [ADR 0017](0017-production-server-contracts.md) retain PostgreSQL server priority.
  K05/SQLite proof completion is not a prerequisite for B02/N01 design.
- [B01 research](../research/production-server/README.md) and
  [server contracts](../../tools/server-contracts.py) use Linux ARM64/Podman and
  Linux process/cgroup evidence. They do not qualify BSD deployment.
- [M2's TDD](../milestones/M2-local-kernel/TDD.md) admits a macOS ARM64 measurement
  profile, including native RSS/sleep/QoS controls. Those controls describe that
  recorded profile. BSD needs proved native units, coverage, cadence and terminal
  accounting. Preserve all Mac tests, budgets, failed history and open observations.
- [Current CI](../engineering/ci.md) selects a trusted self-hosted Mac runner.
  Required `repo-hygiene` runs `make verify`, including native research/product/
  server lanes. There is no docs-only exception. No workflow, required check,
  novelty veto or runner setting changes here.
- The local October 19 refresh consumed its one-attempt authority and failed an
  unknown-current-UID veto before native stages. It stays failed; no attribution,
  retry or old-evidence rebinding follows from this ADR. The proposed Apple-specific
  descendant observer is paused and is not a BSD lab dependency. Generic ownership
  and closure obligations remain.

## Suite target map

This inspected documentation map changes no sibling repository, release pin or
external client scope. It is not a new support matrix.

| Project | Lab product target | Existing scope reference |
|---|---|---|
| Bootweave | OpenBSD installer; recorded 7.9 amd64 BIOS/TCG | [Scope](https://github.com/gonz0w/bootweave/blob/main/README.md); preserve installer, serial/VGA and hardware claim limits. |
| Arxwall | OpenBSD firewall, AMD64 first | [Core](https://github.com/gonz0w/arxwall-core/blob/main/README.md); Mac/Linux bootstrap is development support. |
| Aervium | FreeBSD control/compute/storage/services; OpenBSD edge | [Architecture](https://github.com/gonz0w/aervium-core/blob/main/docs/architecture/baseline.md); optional Linux bhyve workload instances remain future capability. |
| Horvium | FreeBSD 15.1 primary, 14.5 compatibility; amd64 first | [Compatibility](https://github.com/gonz0w/horvium/blob/main/docs/compatibility/matrix.md); Mac/Linux file/browser clients remain client scope. |
| Nomvium | OpenBSD DNS; recorded 7.9 amd64 | [Scope](https://github.com/gonz0w/nomvium/blob/main/README.md); host/build evidence remains separate. |
| Aegvium | OpenBSD WAF in a dedicated VM | [Scope](https://github.com/gonz0w/aegvium/blob/main/README.md); component passes do not qualify the complete WAF. |
| Vectivium | OpenBSD reverse proxy/TLS appliance; provisional HAProxy beta engine | [Scope](https://github.com/gonz0w/vectivium/blob/main/README.md); HTTP/1.1 and HTTP/2 baseline, no runtime/beta claim from offline models. |
| Codevium | Proposed FreeBSD server component profile; separately qualified BSD execution/providers | This ADR and the [production packet](../milestones/B-production-server/README.md); Mac/Linux receipts grant no BSD support. |

Native release/patch pins remain authoritative in each project's actual evidence.
Safari, SMB/NFS/SFTP and AWS CLI compatibility can require external client tests
without changing the service OS. No new Mac/Linux core service dependency is added.

## Preserved gates and migration

Keep [production budgets](../milestones/B-production-server/budgets.json),
BS-T01..10/CV-T17, M2 assertions/catalogs and existing exact input bindings unchanged.
A BSD result needs a new profile identity and exact source/tool/image/observer
hashes. Do not relabel old receipts, omit unavailable metrics or rebind an execution
pin to a later tree-identical squash.

Component qualification is not the 200-repository/2,000-client capacity contract.
That gate retains the 1,800-second 500-request/s workload, 200/s heartbeats,
1,000/s bursts, two APIs, four worker controllers, prescribed execution capacity
and off-primary recovery topology. A small VM cannot pass it. No budget or coverage
is reduced to fit available hardware.

Sequence: document explicit profiles/blockers; implement inert parsers/models and
focused source changes; independently review exact inputs and bounded effects;
qualify BSD under separate execution authority; only then propose required-CI/
profile transitions. Authorized agents may admit designs through the existing
document lifecycle; no routine product human approval stage is introduced.
This turn's native/VM restrictions remain in force.

If existing CI cannot pass without prohibited native execution, leave the docs PR
blocked. GitHub's documented commit-message skip can prevent that execution while
required checks remain pending and prohibit merge. Do not fabricate statuses,
use an admin bypass, remove gates or run the skipped native lane manually.

## Alternatives and revisit triggers

Apple-wide observation adds an unrelated capability to a BSD service lab. Keeping
the Linux fixture perpetuates the mismatch; deleting Mac/Linux tests loses evidence
and client scope. A universal BSD image erases justified OS/release differences.
Choose explicit profiles and a thin owned launcher.

Revisit the proposed FreeBSD profile if exact dependencies are unavailable, native
metrics cannot satisfy their scope conservatively, ownership/closure is incomplete
or measured failures expose a platform boundary. Such findings block the claim;
they neither lower a budget nor authorize execution. External client or optional
Aervium workload changes require a separately recorded scope decision.
