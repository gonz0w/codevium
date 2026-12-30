# Codevium

[Agent Temper project policy and routing](PROJECT.md) index the pinned method
and existing contribution, verification and authority rules.

Codevium is an agent-first software factory intended for public use. Give it an
outcome, resources, and operating boundaries; local or cloud agents coordinate
source changes, validation, infrastructure, delivery, and maintenance through one
durable model. The factory owns authoritative state across agent replacements.

The central object is a change with intent, immutable revisions, dependencies,
evidence, and delivery history. Source code, infrastructure, environments, and
operating policies belong to a versioned system graph. Routine operation is
designed to proceed without human review or manual pipeline handoffs. Users
should not have to assemble Git, Terraform, standalone runners and Actions-style
pipelines to obtain that lifecycle; compatibility adapters remain possible.

The core is provider-neutral. FWS is the first intended real lab target; WAF,
NAS and EdgeWall illustrate optional dependent systems a delivery might configure.
Azure, AWS and other providers can integrate through qualified adapters. Lab
services and checkout paths are not product prerequisites. No real provider
support is implemented yet.

[Forge and Codevium](docs/product/forge-console.md) divides client and factory work.
Forge is the dedicated agent console and worker. Other clients use the same contracts.

**Local deployment:** [Install Codevium and run two agents on a Go repository](docs/implementation/local-deployment.md).
The local workflow includes independent VM validation, signed acceptance, and
retrieval of the accepted revision after restart.

**Next milestone** — [Single-server alpha](docs/backlog/README.md#single-server-alpha).
Run Codevium privately on one FreeBSD amd64 server, try a copy of an existing Go project
and verify that its work can be recovered and exported before switching over.
Start with [service installation](https://github.com/gonz0w/codevium/issues/112).

[Build and install the FreeBSD amd64 alpha](packaging/freebsd/README.md) ·
[Local VM evidence](docs/implementation/freebsd-service.md) ·
[Try a pinned Git snapshot](docs/implementation/git-snapshot.md)

**Production baseline:** [B01 is admitted](docs/milestones/B-production-server/admission.md)
under ADR 0017. [B02's server capability](docs/implementation/production-server.md)
provides current mTLS project discovery, verified binary content publication/reads
and durable receipt recovery through PostgreSQL. Start with the [release queue](docs/backlog/README.md#work-queue).
The [first-work workflow](docs/milestones/B-production-server/first-workflow.md)
passed [production-route recovery checks](https://github.com/gonz0w/codevium/issues/59#issuecomment-7677921978).
See [publication diagnostics](docs/implementation/publication-diagnostics.md) for uncertain replies.
[N02](docs/implementation/worker-recovery.md) covers worker recovery
and artifact capacity. Native qualification, full server load and restore
testing remain open.

**Current stage:** K01/K02 provide a native immutable source store, a protected
local authority and authenticated agent clients. Three deterministic agents publish
source proposals through mutual TLS, retain checkpoints and recover across control
replacement. See [the agent/work guide](docs/implementation/agent-work.md).
[K03](docs/implementation/infrastructure.md) adds native typed plans, durable
synthetic effects and provider inventory/fence recovery, including actual private
provider subprocesses. [K04](docs/implementation/validation.md) adds actual governed Go builds, an
independent HTTP oracle, signed evidence and atomic source/infra-intent promotion.
[K05 delivery](docs/implementation/delivery.md) adds observed synthetic release,
drift repair, accepted-state restore and retirement to completion. Its full integrated
workload/resource qualification remains pending. [Trusted verifier supervision](docs/implementation/verifier-recovery.md)
adds bounded replacement, compiler-time cancellation/rotation and owned cleanup;
no real provider support is implemented.
The [native workload lane](docs/implementation/kernel-workload.md) measures 1,000
durable API commands and concurrent 64-KiB proposals, with crash recovery and an
independent byte oracle. Governed acceptance throughput remains unqualified.
The [native lifecycle resource lane](docs/implementation/native-resources.md)
measures the 30 complete normal-wait delivery scenarios and their resource gates.
The [interrupted resource lane](docs/implementation/interrupted-resources.md)
adds conservative CPU capacity bounds and native measurements for the six existing
compiler-interruption schedules; exact aborted CPU remains unattributed.
The [qualification audit](docs/implementation/qualification.md) maps reviewed
failure cases to executed evidence and measures actual governing promotions.
`make qualify` explicitly refuses completed M2 while the admitted governed
throughput workload/rate remains unqualified; green capability CI is separate.
Validation jobs now use [bounded authenticated source transfer](docs/adr/0011-bounded-validation-source-transfer.md)
within the existing wire cap; the governed execution allowlist remains fixed.
An explicitly initialized [eight-builder governed profile](docs/implementation/governed-workload.md)
adds fifty fixed 64-KiB files and eight independent HTTP behaviors; executed
workload evidence and its unmet numeric throughput target remain separate.

**Production release target:** the first production release must support thousands of
active agents across hundreds of repositories. [ADR 0016](docs/adr/0016-production-server-priority.md)
selects PostgreSQL for server metadata and redirects work to B01/B02 production
design, implementation and qualification. Completing or further optimizing the
SQLite proof is not a prerequisite. Existing results remain bounded evidence;
the production server has bounded capability evidence and remains unqualified.
[PostgreSQL admission research](docs/research/production-server/README.md) records
actual concurrent receipt, fencing, content and recovery experiments, including
failed attempts. The [production packet](docs/milestones/B-production-server/README.md)
is admitted; metadata results do not qualify the complete factory.

The [first kernel research batch](docs/research/kernel-contracts/README.md)
contains executable source/authority/recovery/infrastructure fixtures and bounded
design inputs for the local proof. `make verify` includes their pinned Go race lane.
The [next research batch](docs/research/state-composition/README.md) adds embedded
transaction/restore tests, composition failure/repair, agent handoff and evidence
verification. The [qualification follow-up](docs/research/qualification/README.md)
adds measured composition workloads, runner boundaries, actual suite capabilities
and optional console mapping. [Native admission](docs/research/admission/README.md)
resolves the Go SQLite binding, transport and restore boundaries. The
[M2 PRD/EDD/TDD](docs/milestones/M2-local-kernel/README.md) now admit the first
bounded implementation; these existing experiments remain test-only fixtures.

## Start here

1. Read [the product direction](docs/product/vision.md),
   [the factory decision](docs/adr/0004-agent-first-software-factory.md), and
   [the proving scenario](docs/product/proving-scenario.md).
2. Follow [the execution guide](START_HERE.md).
3. Pick ready work in [the backlog](docs/backlog/README.md) or
   [GitHub issues](https://github.com/gonz0w/codevium/issues).
4. Record findings using [the research process](docs/process/research.md).

## Engineering direction

- Go for the core, CLI, runners, controllers, and API.
- Server-rendered HTML, HTMX, and project-owned CSS for the console.
- FWS BSD Classic visual conventions and API-first boundaries.
- BSD deployment is a first-class research and validation target.
- Elixir is eligible when measured requirements justify an ADR.
- Native infrastructure planning and reconciliation are product capabilities.
- Machine interfaces serve agents first, independent of model vendor or location.
- Keep the factory lean; qualify speed, resource cost and scale with measured workloads.
- The alpha supports a pinned Git snapshot and verified accepted source copy.
  Full history migration and cutover remain open.

The [native forge replacement roadmap](docs/product/forge-replacement.md) maps
the complete source/work/CI/CD/infrastructure product to issues and an explicit
Codevium self-hosting gate. Those capabilities remain future qualification work.

## Repository layout

```text
.github/          CI, ownership, issue forms, repository policies
docs/product/     outcomes, vocabulary, proving scenario
docs/architecture/ boundaries, hypotheses, invariants, open decisions
docs/research/    dated findings and reproducible experiment plans
docs/milestones/  milestone scope, requirements, design, test design
docs/backlog/     canonical issue definitions and GitHub mappings
docs/engineering/ coding, dependencies, CI, release and Git conventions
docs/testing/     failure cases, evidence and qualification strategy
docs/templates/   reusable research and design templates
tools/            pinned foundation checks and repository operations
```

`cmd/codevium/` contains the local CLI. `internal/source/` owns canonical identities
and filesystem rules; `internal/store/` owns SQLite persistence, source/work and recovery. Security,
wire, transport and deterministic client packages implement the bounded agent
contract. `internal/infra/` and `internal/synthetic/` own native planning and the
persistent fixture provider protocol. [Current implementation evidence](docs/implementation/work-results.json)
is separate from the research/admission records.

## Local checks

Python must match [.python-version](.python-version). Tool installation stays in
ignored `.tools/`; archive and Python package hashes are pinned.

```sh
make tools
make verify
make product  # also builds .tools/codevium
make hooks
```

See [CI](docs/engineering/ci.md) for the private local runner and
[the documentation index](docs/README.md) for the full foundation.

## License

[BSD-3-Clause](LICENSE). Reused FWS foundation tooling is attributed in
[NOTICE.md](NOTICE.md).
