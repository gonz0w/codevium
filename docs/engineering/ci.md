# Continuous integration

## Prepared activation patch — not live

The owner selected an unpublished [exact workflow/rollback candidate](ci-activation.md)
after the offline increment. It proposes a real source-only gate with an external
admitted verifier root, a separately named exact bootstrap check, and held
native/observer execution. This is source for review, not live policy. Main's
current workflow, required contexts and freeze remain authoritative until a
separately authorized transition.

The owner selected the candidate's source-selector isolation fix for preparation:
same registered executor, proposed `codevium-c01-source` replacing native custom
label eligibility during source admission. The [decision and controlled order](ci-activation.md)
supersede the earlier fixed-label preparation. This is not a live runner-label
change or a new trial allowance; the published/active source and holds remain.

## Approved C01 offline increment — 2026-11-07

The owner approved the separately reviewed C01 source/native policy and bounded
offline implementation in [issue #56](https://github.com/gonz0w/codevium/issues/56).
The [offline policy helper](ci-policy.md) separates reviewed source mechanics,
native qualification and execution admission without activating a new CI route.
This supersedes proposal-only sequencing for that offline increment only.
The workflow and gates described below remain active and unchanged; publication,
runner admission, check transition and the existing freeze require their later
exact-source/control review and authority. Do not use an offline result as a
replacement for an existing required check or native qualification.

The bootstrap CI follows FWS's private local-runner model. GitHub remains the
temporary development control plane while Codevium's native execution engine
is researched. Foundation checks do not establish product execution guarantees.

## Active gates

Every main push and PR runs `repo-hygiene`: required files, local doc links,
strict configuration parsing, immutable action pins, whitespace, source/secret
patterns, backlog contracts, workflow/shell lint, foundation regressions, and
Gitleaks. PRs also require `pr-title` and `dco`. There are no path-filtered
required jobs or passing skipped validation gates.

An explicit manual dispatch with `observer_diagnostics=true` instead runs
[bounded observer research](../research/qualification/observer-delay.md). That
dispatch uses the distinct `observer-diagnostics` check name and emits no required
`repo-hygiene` result. It cannot clear a retained qualification failure. Ordinary
PRs, main pushes and default dispatches always run the full verification lane.

The same local entry point is `make verify`. Its research lane installs the
suite-pinned Go archive, checks formatting/vet, verifies recorded fixture input
digests, and runs the isolated standard-library fixtures with the race detector
and test cache disabled. The earlier experiments have no provider/network calls. This is a
research gate. K01 also runs the pinned product Go quality lane and its admitted
source component/failure tests; native BSD, integration,
and provider gates are qualified at their milestones.

The kernel and state/composition batches both run. The state/composition lane also executes SQLite
transaction/backup/GC/replication experiments through Python's standard library.
It checks the actual Python/SQLite version and SQLite source ID against the
reviewed macOS runtime pins in its experiment directory. Another linked runtime
requires a reviewed profile and refreshed evidence; passing Go tests alone does
not bypass that gate or establish native BSD database support.

## Runner trust and operation

Jobs require `self-hosted`, `macOS`, `ARM64`, and `codevium-local`. A fixed
metadata guard permits only the repository owner's same-repository PRs before
checkout. Other candidates fail visibly and require a separately trusted workflow.
Workflow permissions default to read-only; checkout credentials are not persisted;
actions use immutable SHAs inherited from the reviewed suite foundation.

```sh
python3 tools/local-runner.py install
python3 tools/local-runner.py start
python3 tools/local-runner.py status
python3 tools/local-runner.py stop
```

The runner is registered only to `gonz0w/codevium`. State, credentials, logs, and
workspaces stay under ignored owner-only `.tools/local-runner/`. Installation
verifies a pinned macOS ARM64 archive. The runner's own updater stays enabled.
The listener is a background process, not a login item or system service. Start
it after reboot; an offline runner leaves checks queued, with no hosted fallback.
Stop after active jobs finish. GitHub runner status is the connectivity authority.

AWS/GitHub credential environment variables and the SSH agent socket are removed
from job launch. Jobs still execute as the maintainer and are not OS-sandboxed.
Do not admit untrusted code to this lane. Product runners require the separate
isolation research and native qualification.

The hygiene checkout attaches a repository, platform, architecture, and Python
version scoped cache under `RUNNER_TOOL_CACHE`. Checkout cleanup removes only
the `.tools` link. Bootstrap still verifies artifact markers/digests and pinned
Python package hashes; no GitHub-hosted cache storage is used.

## Repository protections

After the bootstrap push, apply the checked-in main and release-tag rulesets.
Required checks are `repo-hygiene`, `pr-title`, and `dco`; main is linear, signed,
and protected from deletion and force pushes. GitHub plan support must be checked;
an unavailable API is recorded as a limitation, never as a passing protection.

## Future native execution

Codevium jobs are planned to bind exact input/evidence identities, capability
requirements, budget reservations, ownership epochs, operation attempts, and
cleanup. Infrastructure provisioning is a native execution capability. These
features belong to the research and implementation backlog, not this Actions file.

## Measured research workloads

The state/composition research lane also records the full 72-case workload matrix
and synthetic placement/dependency checks. Exploratory timing guardrails are
observations, not shared-host CI performance SLOs; incomplete/duplicate matrices,
lost edits, failed correctness or changed executable inputs fail verification.
The input inventory is rescanned after execution, including newly added files.
Product performance, real isolation and provider gates remain separate.
The pinned suite manifest/generator are input-bound; CI does not inspect or run
sibling repositories. See [the qualification plan](../research/qualification/README.md).

## Native design admission lane

`make research-tools` also verifies the checksum-pinned SQLite module, native
macOS 27.0 ARM64 / Clang 21 / SDK 27 profile and pinned Staticcheck v0.8.2.
Preparation may download the reviewed module/tool sources through Go's verified
proxy/sum database; execution disables the proxy. `make verify` runs the third
`--batch admission` lane: real cgo SQLite transactions/process loss/backup/restore,
security-journal mismatch, immutable rows, cancellation and ephemeral loopback TLS
identity/revocation/expiry. It runs formatting, vet, Staticcheck and race checks.
No provider, public listener, container or sibling code is invoked. A profile
change requires reviewed pins and native evidence, rather than skipping the lane.

`python3 tools/scan-admission.py` is an explicit networked security-review action,
separate from ordinary CI. It records source and actual-linked-binary SBOM/Go
advisory results and exact input hashes. The binary scan must include the cgo
driver. CI binds the dated record; it does not silently turn it into a current
scan or claim that Go analysis covers bundled C. Product qualification repeats
that scan against implemented runtime code.

## Native source product lane

`make product` prepares the admitted tools and runs `tools/product-check.py`:
root-module formatting, module integrity, vet, pinned Staticcheck, uncached race
unit/component/process-loss tests, CLI build and three five-second fuzz smoke runs. It also launches the compiled TLS authority
and authenticated agents, kills/restarts the server, checks durable candidate
context and honest blocked acceptance, and waits for owned process cleanup.
The [native workload](../implementation/kernel-workload.md) adds 1,000 concurrent
durable TLS commands, crash/receipt/epoch checks and 18 seeded 64-KiB proposal
rounds; it retains every timing and checks resulting bytes independently. Proposal
timings remain distinct from governed acceptance throughput and full lifecycle
RSS/CPU/30-scenario qualification.
`make verify` includes this lane. The product schema must match the admitted DDL.
The tested compiler/SDK/OS and linked SQLite runtime are checked, rather than
inferred from build tags. Root-module Dependabot updates remain reviewable.

[Current product evidence](../implementation/work-results.json) binds a clean executable
candidate and all input hashes. `--explore` permits dirty local development without
writing tracked evidence. After committing inputs, explicitly run
`python3 tools/scan-product.py`, then `python3 tools/product-check.py --record`.
The separate networked security scan covers source/tests and the actual linked CLI;
ordinary CI validates that dated record's complete input inventory offline.
See [scope and test traceability](../implementation/source-store.md) for shared M2
gates still owned by K02–K05. The lane executes the admitted fixed Go source
fixtures and local synthetic providers. Arbitrary source execution and real
provider effects remain outside its scope.

The private runner uses umask `077`. Source fixtures explicitly set their admitted
file/directory modes; product evidence records the inherited umask. CLI/storage
permissions are tested without weakening the owner-only runner default.

K05 also records and executes all 30 full normal-wait lifecycle/resource schedules.
See [the resource method](../implementation/native-resources.md) and
[ADR 0008](../adr/0008-native-sampling-and-terminal-accounting.md) for native
sampling cadence, terminal visibility, conservative CPU bounds, complete traces
and preserved failures. Interrupted-compiler CPU and governed throughput remain
separate gates. The 30-minute CI job watchdog includes this serial matrix; avoid
running another Codevium qualification matrix concurrently on the same host.
The product harness verifies temporary native idle/system sleep assertions owned
by its guard PID. The native host must use AC power. Assertions end with the
qualification process, including failure, without changing persistent power
settings. Forced sleep still fails the sampling gate; preserve that failed run.

The signed `684812b` product recording passed in approximately 20m44s measured
from recording-log creation to final write, before the other foundation/research
steps. It cannot fit the earlier 20-minute job watchdog. The 30-minute overall
job timeout accommodates the complete serial suite; it does not change any
individual scenario, compiler, resource, cadence or throughput budget. Manual
observer research retains its separate five-minute step timeout.
The test observer requests verified native user-interactive thread QoS and records
sampling work/wait durations. This is an explicit measurement profile, not a
real-time scheduling guarantee; actual 50-ms coverage remains required.

The product lane also measures all six existing interruption schedules under
[ADR 0009](../adr/0009-interrupted-build-resource-accounting.md). Their compact
input/digest-bound report retains full samples and every outcome, including
failures; same-input retries cannot erase an unresolved failure. The CPU gate
uses whole-host capacity through proved interrupted-session retirement plus all
available compiler waits. Exact aborted CPU is not inferred. CI independently
reruns these six schedules and the 30 normal-wait scenarios at one candidate.

Under [ADR 0010](../adr/0010-governed-throughput-and-qualification-audit.md), the
same product execution audits the reviewed failure/measurement catalog against
exact passed Go tests and the complete bound native reports. Missing/skipped
required tests, duplicate schedules, mixed inputs/candidates, false accounting or
unproved retirement fail capability CI. Each normal lifecycle retains full
first-proposal-to-observed-governing-promotion timing and actual dimensions.
The resulting work-results separates failure coverage from `m2_qualified`.
`make qualify` additionally requires complete M2; it must fail while the admitted
governed workload/rate remains unqualified. Required CI stays fully enabled.

## Current checks and qualification history

Under [ADR 0013](../adr/0013-current-verification-and-qualification-history.md), required CI evaluates every current check against the unchanged bounds. Historical same-input failures are retained and reported separately instead of making `all_runs_passed=false` when every current schedule passed. Known unresolved evidence is tracked in the input-bound M2 blocker inventory and prevents `make qualify` from succeeding, including on a clean runner cache. Clearing that history requires evidence-backed disposition, never a cache reset or an override flag.
