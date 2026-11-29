# macOS 27.2 compatibility candidate

Status: proposed compatibility profile; not admitted or qualified.

This finite candidate belongs to the existing
[B02/#51 qualification batch](https://github.com/gonz0w/codevium/issues/51),
based on published PR54 revision
`1b325c93d76a59d72a485f0efec6c2259e72d4c0`. It supplies exact current-host
pins and an evidence-renewal contract. It creates no new project, PR boundary,
product scope or standing execution authority. Agent Temper PR62 and the
preserved historical macOS workflow are outside this change.

## Candidate boundary

The lead supplied these read-only platform observations on October 29, 2026:

| Input | Observed value |
| --- | --- |
| System / architecture | Darwin / arm64 |
| macOS version | `27.2` |
| Kernel release | `27.2.0` |
| C compiler | `/usr/bin/clang` |
| Compiler first line | `Apple clang version 21.0.0 (clang-2100.3.20.102)` |
| SDK version | `27.0` |

These observations identify candidate inputs, not executed native mechanisms,
security scan results, product behavior or resource qualification. Before any
separately authorized qualification, revalidate the actual platform and complete
tool/runtime identities against [pins](experiments/pins.json), including Go,
Python/linked SQLite, dependency integrity, compiler and SDK. Preserve the
inventory and exact candidate/source/input identities in the batch evidence.

Only `profile.os_version` and `profile.kernel` change from `27.0`/`27.0.0` to
`27.2`/`27.2.0`. All compiler, SDK, module/source, tool and build-tag pins remain
unchanged. Exact guards in `bootstrap-admission.py`, `research-check.py` and
`product-check.py` remain unchanged. OS-family matching, an expanded version
range, a bypass flag or a forged platform identity cannot establish compatibility.

This candidate changes no check names, CI workflow, protection, security setting,
budget, workload, test case or acceptance threshold. It grants no OS update or
downgrade, host/security reconfiguration, deployment, provider operation or
production issuer/provider credential custody changes. Product-owner enrollment
changes and other dirty work remain outside its file ownership. Native execution
and advisory scans are separate
actions under the batch's actual authorization, not effects of this document.

## Evidence renewal before ordinary CI

Changing this pin invalidates input-bound admission and product records. Existing
`results.json`, product security/work records and native/interruption reports
remain historical evidence of their original source/profile. Do not edit their
hashes or platform labels to make them appear current. Do not request ordinary CI
as though this four-file candidate already supplies renewed native evidence.

The qualification handoff must complete these steps on one identified, stable
candidate, preserving the existing commit-inputs/record workflow:

1. Review the profile delta and its effect on native behavior and measurement.
   [ADR 0008](../../adr/0008-native-sampling-and-terminal-accounting.md) explicitly
   requires reconsideration for a different OS/kernel. Keep its 50-ms sampling,
   CPU/RSS/state, terminal identity and cleanup bounds; retain actual observer
   self-test and resource evidence rather than assuming unchanged SDK compatibility.
2. Preserve prior result bytes, source identities, hashes and failed/UNKNOWN
   outcomes under the existing history/custody rules before replacing a record.
   Keep retained private fixtures and owned-process retirement evidence; do not
   erase unresolved history through cache deletion, cleanup or a same-input retry.
3. Commit the reviewed executable inputs, verify pinned preparation, then run
   `python3 tools/research-check.py --batch admission --record` under the exact
   candidate profile to renew [admission results](results.json). This must execute
   the native transaction/process-loss/backup/restore/cancellation and loopback
   TLS criteria with the existing formatting, vet, Staticcheck and race gates.
   The admission advisory snapshot binds fixture Go/module/schema inputs rather
   than the profile pin; preserve its dated scope, assess whether reuse is valid,
   and refresh it explicitly if those inputs or the authorized review require it.
   An old binary scan is never a fresh scan of a newly built current-host binary.
4. Run the separately authorized `python3 tools/scan-product.py` against stable
   inputs to renew `docs/implementation/security-review.json`. Its input map
   includes this pin. Retain actual source and linked CLI/server SBOM coverage,
   scanner identity, dependency checks and stated C/image-analysis limits.
5. Run `python3 tools/product-check.py --record` on clean committed executable
   inputs to renew `docs/implementation/work-results.json`,
   `docs/implementation/native-scenarios.json` and
   `docs/implementation/interrupted-scenarios.json`. Execute all unchanged
   product/CLI/TLS/crash/recovery/workload and fuzz gates, all 30 normal lifecycle
   schedules and all six interruption schedules. Bind report hashes, exact
   inputs, platform, cleanup and audit results; preserve failed runs and remaining
   qualification blockers. Neither historical passes nor input-map edits can
   replace actual execution.
6. Review the resulting records and assembled source independently, then perform
   ordinary full `make verify`/required CI at the resulting candidate, including
   actual PostgreSQL contracts under their existing scope. Revalidate unaffected
   research runtime pins; do not regenerate unrelated fixture history merely to
   obtain new timestamps. Preserve signatures, DCO, protections and review gates.
   Record admission actor, exact source/inputs, resolved profile questions, checks
   and limits through the existing [document lifecycle](../../process/document-lifecycle.md).
   CI success remains distinct from `make qualify`, completed M2, production
   capacity, provider support or FreeBSD acceptance.

No qualification, scanner, service, database or runtime probe is performed by
this candidate preparation. Parsing JSON and checking the diff establish only
inert source properties. Required execution evidence remains outstanding until
the steps above actually complete; no native success is claimed here.

## Completion and rollback

This candidate ends when its scoped qualification/admission is recorded or it is
rejected or abandoned within #51. It supplies no reusable waiver for later host,
tool or product changes. Any changed executable input requires the applicable
fresh evidence and separate review.

If qualification fails, stop only dependent acceptance and preserve the failure
and owned fixture custody. Correct within authorized scope or abandon the
candidate; do not relax guards, sampling or acceptance. A reviewed rollback
restores the prior pin/current documentation from the base revision and
supersedes this candidate note, preserving unrelated work and all historical
records. Restoring old pins does not make macOS 27.2 satisfy the macOS 27.0 guard.
