# Initial research source manifest

Recorded October 14, 2026. These are reference inputs, not selected runtime
dependencies. Experiments must pin their own source/tool/platform versions.

| Input | Exact reference | Purpose |
|---|---|---|
| Aervium Core | `46713e661fcd7c0588d4be3c6f7b869cfc7c38f3` | Suite engineering, Git, CI, API and BSD boundaries. |
| Aervium Console | `fdb5bfd84bc1ec24d04aab00bd37617b234ea396` | Go/HTMX and planned BSD Classic visual conventions. |
| Foundation Python | `3.14.7` | Existing suite tooling baseline. |
| Initial Go direction | `1.27.2` inherited pin | Review again when the first runtime design introduces Go code. |
| Development tools | `tools/pins.json`, `tools/requirements-ci.txt` | Reviewed suite versions and artifact hashes. |
| Runner bootstrap | `2.337.0`, archive hash in `tools/local-runner.py` | Existing macOS ARM64 bootstrap pin; auto-updates remain enabled. |
| Jujutsu | [operation log](https://github.com/jj-vcs/jj/blob/main/docs/operation-log.md), living docs accessed October 14 | Recoverable repository operations and concurrent views; pin a commit before experiments. |
| Pijul | [change model](https://pijul.org/manual/why_pijul.html), living docs accessed October 14 | Patch identity and composition alternatives; pin code before experiments. |
| OpenTofu | [state model](https://opentofu.org/docs/language/state/), living docs accessed October 14 | Resource bindings and ownership obligations. |
| Temporal | [workflow execution](https://docs.temporal.io/workflow-execution), living docs accessed October 14 | Durable workflow concepts; no adoption decision. |
| SLSA | [provenance v1.2](https://slsa.dev/spec/v1.2/provenance), accessed October 14 | Artifact provenance terminology and evidence input comparison. |

The reference DNS directory `/Users/cam/DEV/DNS` was absent at onboarding. R11
includes locating it and reconciling any additional suite conventions.

## Kernel research batch

The October 14 [kernel contract findings](kernel-contracts/findings.md) add the
[Git object model](https://git-scm.com/book/en/v2/Git-Internals-Git-Objects),
[Temporal activity semantics](https://docs.temporal.io/activities),
[OpenTofu resource behavior](https://opentofu.org/docs/language/resources/behavior/),
and [EC2 client-token semantics](https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html)
as primary comparison sources, accessed October 14, 2026. They are living
documentation, not installed engine versions. The experiments use no third-party
runtime libraries; the Go archive is pinned in `tools/go-artifacts.json`.
Executable input hashes and the actual toolchain are recorded in
[results.json](kernel-contracts/results.json).
