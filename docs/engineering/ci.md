# Continuous integration

## Source CI and native qualification

The owner-approved [C01 activation](https://github.com/gonz0w/codevium/issues/56#issuecomment-6716523368)
integrated the source-only adapter through [PR67](https://github.com/gonz0w/codevium/pull/67).
Ordinary source hygiene and applicable native qualification are separate results.
Use [source admission and recovery](ci-activation.md) for the standing procedure;
[issue #56](https://github.com/gonz0w/codevium/issues/56) owns the actual transition
evidence.

GitHub remains the bootstrap development control plane. Jobs reuse the existing
private macOS ARM64 runner and pinned tools. A source result establishes no product
execution guarantee, native qualification, platform support or measured savings.

The owner-approved [C01 separation](../adr/0019-source-review-and-explicit-qualification.md)
has a finite local candidate-data checker and inert portable/native plan. It
activates no Actions job and changes no current gate below. Its
[migration contract](source-review-migration.md) requires protected verifier/result
provenance and separately admitted workflow/publication/native actions. Data-check
success is not source acceptance, required `repo-hygiene` or native success.

[ADR 0018](../adr/0018-bsd-lab-platform-profiles.md) separates BSD lab services
from host tooling and external clients. Its proposed BSD fixtures do not change
existing runner selection, evidence or required checks.

## Active gates

The [one-time isolated route](ci-activation.md#isolated-runs-for-the-title-fix-and-agent-documentation)
uses an independently admitted bootstrap for #177 and ordinary source checks
for #172. Existing source and product selectors remain the defaults.


The [product route](local-product-ci.md) supplies all three required checks
for reviewed, labeled product PRs. Its dedicated runner verifies the bound
merge with the full verifier. The following describes the source route.

PRs require actual `repo-hygiene`, `pr-title` and `dco` results from GitHub Actions.
Hygiene uses an independently admitted verifier root, exact content contracts,
current provider/source identities and existing tool digests. It executes source,
link/configuration/backlog, lint, secret and selected regression checks; it accepts
only admitted `SOURCE_ONLY` work. There are no path-filtered required jobs or
passing skipped validation gates.

`FULL_REQUIRED` work retains its native hold and fails acceptance while required
native evidence is unavailable. `POLICY_REVIEW` cannot approve its own workflow,
tool or verifier change. This adapter has no native-allow input. Main push and
manual/observer dispatch are held before checkout; the observer input is not
execution authority or an alternative qualification path.

The distinct `c01-bootstrap-source` job remains for exact bootstrap admission.
With ordinary `bootstrap: null` admission it fails, and it is not an ordinary
required context. A workflow can therefore have that expected bootstrap failure
while all three ordinary required checks pass. Never describe it as native success.

## Native commands and qualification

The full local entry point remains `make verify`, under its separate native
authority and budgets. The source adapter does not run it or `make qualify`.
The native lanes below describe their unchanged contracts and historical evidence,
not a routine source-CI execution allowance. The research lane installs the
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

Local native verification on Darwin ARM64 records the observed macOS and kernel versions. Any macOS release can run the checks with the required compiler, SDK and toolchain. Each result applies to the inputs and host on which it ran. This November 29, 2026 decision supersedes the October 29 proposal to pin macOS 27.2.

## Runner trust and operation

Source jobs require `self-hosted`, `macOS`, `ARM64`, and `codevium-c01-source`.
The same registered runner retains only that custom source label; the old
`codevium-local` custom label is absent, so legacy native selectors cannot match.
Adding the source label while retaining native eligibility is insufficient. A fixed
metadata guard permits only the repository owner's same-repository PRs before
checkout. Other candidates fail visibly and require a separately trusted workflow.
Workflow permissions default to read-only; checkout credentials are not persisted;
actions use immutable SHAs inherited from the reviewed suite foundation.

```sh
python3 tools/local-runner.py status
python3 tools/local-runner.py start
python3 tools/local-runner.py stop
```

The runner is registered only to `gonz0w/codevium`. State, credentials, logs, and
workspaces stay under ignored owner-only `.tools/local-runner/`. Installation
verifies a pinned macOS ARM64 archive and is a separate provisioning action, not
routine source admission. Do not register a new runner or change labels merely
because a check is queued. The runner's own updater stays enabled.

Before starting, admit the actual source/content dossier, finite work-item budget
and complete queue under the standing procedure. The listener is a bounded
background process, not a login item or system service; leave it offline between
batches. An offline runner leaves checks queued, with no hosted fallback. Stop
owned work within its budget and prove process cleanup. GitHub runner status is
the connectivity authority; a removed PID file alone is insufficient.

AWS/GitHub credential environment variables and the SSH agent socket are removed
from job launch. Jobs still execute as the maintainer and are not OS-sandboxed.
Do not admit untrusted code to this lane. Product runners require the separate
isolation research and native qualification.

The hygiene checkout attaches a repository, platform, architecture, and Python
version scoped cache under `RUNNER_TOOL_CACHE`. Checkout cleanup removes only
the `.tools` link. Source admission verifies existing binary digests, artifact
markers, Python/PyYAML versions and pin-file digests. Missing tools fail without
installation. No GitHub-hosted cache storage is used.

## Repository protections

Required checks are `repo-hygiene`, `pr-title`, and `dco` from Actions app15368;
main remains linear, signed, and protected from deletion and force pushes, with
resolved conversations. The owner authorized retirement of the separate bootstrap
update freeze only after actual canonical/standing proof and final control review.
Other protections and each PR's merge-authorization requirement remain intact.
Read current controls before consequential actions; unavailable evidence is not a
passing protection. Source admission grants neither merge nor release authority.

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
driver. The admitted native lane binds that dated record without making it a current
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
the admitted native verification lane validates that dated record's complete input inventory offline.
See [scope and test traceability](../implementation/source-store.md) for shared M2
gates still owned by K02–K05. The lane executes the admitted fixed Go source
fixtures and local synthetic providers. Arbitrary source execution and real
provider effects remain outside its scope.

The [product controller](../../tools/local-product-ci.py) uses umask `077`
for its private work and starts the Make child with `022`. Match the child
setting for a local product record in a private workspace. Run
`(umask 022 && python3 -B tools/run_retained.py core-product-check -- python3 tools/product-check.py --record)`.
The subshell preserves the caller's mask. Applying `077` to the test process
turns requested `0644` source fixtures into `0600` files and also makes
deliberately unsafe permission fixtures private. The report records the
inherited mask. Keep credentials and runner state owner-only.

K05 also records and executes all 30 full normal-wait lifecycle/resource schedules.
See [the resource method](../implementation/native-resources.md) and
[ADR 0008](../adr/0008-native-sampling-and-terminal-accounting.md) for native
sampling cadence, terminal visibility, conservative CPU bounds, complete traces
and preserved failures. Interrupted-compiler CPU and governed throughput remain
separate gates. The earlier full-native CI job's 30-minute watchdog included this
serial matrix; avoid concurrent admitted qualification matrices on the same host.
The source adapter does not execute this matrix.
The product harness verifies temporary native idle/system sleep assertions owned
by its guard PID. The native host must use AC power. Assertions end with the
qualification process, including failure, without changing persistent power
settings. Forced sleep still fails the sampling gate; preserve that failed run.

The signed `684812b` product recording passed in approximately 20m44s measured
from recording-log creation to final write, before the other foundation/research
steps. It could not fit the earlier 20-minute job watchdog. The historical
30-minute full-native timeout accommodated the complete serial suite without
changing scenario, compiler, resource, cadence or throughput budgets. The observer's
five-minute step bound grants no current dispatch authority; that entry point is held.
The test observer requests verified native user-interactive thread QoS and records
sampling work/wait durations. This is an explicit measurement profile, not a
real-time scheduling guarantee; actual 50-ms coverage remains required.

The product lane also measures all six existing interruption schedules under
[ADR 0009](../adr/0009-interrupted-build-resource-accounting.md). Their compact
input/digest-bound report retains full samples and every outcome, including
failures; same-input retries cannot erase an unresolved failure. The CPU gate
uses whole-host capacity through proved interrupted-session retirement plus all
available compiler waits. Exact aborted CPU is not inferred. The admitted native
lane independently reruns these six schedules and the 30 normal-wait scenarios at
one candidate; source CI does not rerun them.

Under [ADR 0010](../adr/0010-governed-throughput-and-qualification-audit.md), the
same product execution audits the reviewed failure/measurement catalog against
exact passed Go tests and the complete bound native reports. Missing/skipped
required tests, duplicate schedules, mixed inputs/candidates, false accounting or
unproved retirement fail capability CI. Each normal lifecycle retains full
first-proposal-to-observed-governing-promotion timing and actual dimensions.
The resulting work-results separates failure coverage from `m2_qualified`.
`make qualify` additionally requires complete M2; it must fail while the admitted
governed workload/rate remains unqualified. Native requirements remain intact;
source-only acceptance does not run or clear them.

## Current checks and qualification history

Under [ADR 0013](../adr/0013-current-verification-and-qualification-history.md), full native verification evaluates each current native check against unchanged bounds. Historical same-input failures are retained and reported separately instead of making `all_runs_passed=false` when every current schedule passed. Source CI checks archived evidence integrity without turning it into fresh native execution. Known unresolved evidence is tracked in the input-bound M2 blocker inventory and prevents `make qualify` from succeeding, including on a clean runner cache. Clearing that history requires evidence-backed disposition, never a cache reset or an override flag.

## Local product workflow

The [product check](local-product-ci.md) runs the full verifier on a
separately reviewed PR composition. For admitted PRs labeled `codevium-product`,
it supplies the required `repo-hygiene` result. Manual dispatch is diagnostic.
[Issue #78](https://github.com/gonz0w/codevium/issues/78) records activation.

## Bounded runner storage

Storage prevention C02 uses the optional Agent Temper guard from reviewed revision
`1c9e9fb7e5e1152691dbc669d5f7222a7c0c377d`, copied as
`tools/storage_guard.py` with local attribution. This is separate from any pinned
method bundle; it does not claim a new Temper adoption or activate a runner.

Before linking the scoped cache, `tools/ci-cache.py` checks its actual external
location. Local defaults are 20 GB allocated retained output, 2 GB additional peak
allocation and 200 GB host free-space reserve, all decimal bytes. The reserve must
still remain after that peak. The check repeats even when the cache link already
exists. Exceeding a limit stops attachment; changing a limit requires reviewed
local policy, not a retry that disables the guard. This snapshot does not reserve
space: concurrent jobs need combined peak accounting and further substantial
stages must preflight their own external output roots. It does not bound every
native workload or prevent all writers on the host.

Keep downloaded pinned tools distinct from compiler caches and owned run output.
Keep source, necessary small reproducers, compact text results and unresolved
failure evidence. Use one verified reusable input per identity instead of dated
full copies. Disposable runs must clean only their own explicitly disposable
outputs on success, failure and interruption, preserving required diagnostics.
Never purge an entire cache tree: it can contain tool releases, source, fuzz seeds
and retained products. VM backing dependencies and active holds remain protected.
Record retained bytes and host free space at handoff, including output outside
the repository. No automatic retrospective cleanup is authorized by this rule.

The guard can also inspect staged or current-tree Git blobs. That optional command
is not yet wired into Codevium's admission path. The changed cache helper requires
current C01 exact-source admission and all existing checks before actual use;
source tests alone do not establish live enforcement or native qualification.

## Retain test logs

Under [the owner's bounded decision](https://github.com/gonz0w/codevium/issues/119),
[the test runner](../../tools/run_retained.py) applies the
[log limits](../../retention.toml) before each selected command. It uses
Python 3.11+ on a local POSIX filesystem, the existing storage guard and
`tools/retention.py` from Agent Temper
`d1386e39e68af5f192d9fe94371d391e45648ef2`
under the retained [BSD license](../../.agent-temper/LICENSE).

The Make test target captures the Python suite. Research batches, product
checks, server contracts and qualification audits use separate suites.
The external supervisor still owns the deadline and process group. The
wrapper forwards a soft cancellation once and lets the child finish
cleanup inside that deadline. For direct runs, the operator must enforce
the approved deadline. The C01 verifier's direct Python source checks and
optional bootstrap keep their separate controls. The approved operators still own disposition of external product
receipts, lab artifacts and other operational evidence.

Keep the last two completed results per suite, host platform and
architecture across checkouts for the same account. Inside
`$HOME/.temper-test-logs-v1/codevium`, each group has a private
directory with a compact `cycles.json` report and individual logs. A failure
counts as completed and stays on hold. Interrupted runs stay on hold without
advancing the window. After each result the runner previews eligible logs
and removes only verified, newly managed, unheld logs outside the window.
It prints a receipt with the retired IDs and measured bytes.

The 512 MiB aggregate budget, 64 MiB peak estimate and 1 GiB free-space
reserve apply to the new logs. Keep the existing capacity checks for other
outputs and account for concurrent peaks separately. The runner forwards
both streams and keeps combined output up to the peak. Excess output marks
the log truncated and held. The command can still finish cleanup. Its
failure status is preserved. A runner error or truncation after a successful
command returns 125. Keep secrets out of output. Record the exact build and
command separately when a base commit alone cannot identify changed inputs.

Use a persistent private home. Stop on contention, insufficient space or
ledger drift. Signal the existing process group on cancellation and preserve
incomplete stores for authorized recovery. Inspect a group from the root
with `python3 -B tools/retention.py inspect "$STORE"`. Before another run,
record any additional protection using `retention.set_hold` with the store,
cycle ID, decision and reason. Only an authorized owner may release a hold.
Preserve existing worktrees, Git history, OS media, caches, backing disks
and required evidence. Existing execution and publication holds still apply.

Check wiring with the disposable Make fixtures and runner tests in
`tools/tests/test_make_retention.py` and `tools/tests/test_run_retained.py`.
Verify each real entry point under its required gate before reporting
operational acceptance. Recheck after an entry point or dependency changes.

Before the first two-cycle run on a bound three-cycle store, coordinate
all checkouts and stop new admissions for that suite. Confirm holds first.
With owner approval and an idle group, run
`python3 -B tools/run_retained.py --migrate SUITE` with the exact Make suite
name under its normal account on the original host OS and architecture.
Keep the receipt. This verifies limits, log contents, group and ledger
under lock, updates the window and retires only expired unheld logs
against a matching plan. A repeat rechecks the current state.
Stop on refusal, partial removal or an unexpected writer. Preserve the
ledger and all holds. Never edit the ledger or switch homes to avoid
a refusal. Keep the compatible runner when rolling back other changes.
Retired log detail cannot be restored from a digest.

### Recover a changed filesystem device number

If a remount changes the device number, ordinary runs still stop. Confirm
the original volume, account, path, suite and prior evidence independently.
Stop admissions for that group. With owner approval, preview one group with
`python3 -B tools/recover_log_device.py SUITE OLD_DEVICE CURRENT_DEVICE`.
Compare the ledger digest, report and hold inventory with prior records.
Only for a verified device-only change, repeat with `--apply PLAN` using
the exact preview token. Keep both receipts and check the result with
`tools/retention.py inspect`. Each account needs its own verification.

The command takes the normal directory lock and checks the policy, group,
inodes, log sizes and hashes. It changes only the directory and live log
device numbers and the ledger checksum. It never retires a log or releases
a hold. A matching inode alone cannot prove volume continuity. Stop on an
unknown volume, a copied store, a stale plan or any other discrepancy.

## Hosted source proposal

See the [inactive hosted profile](ci-activation.md#proposed-standing-hosted-profile)
for the separate standing activation decision, independent reviewer command,
cold-tool acceptance and rollback. Local source remains the default until
that decision. Product and native authority are unchanged.
