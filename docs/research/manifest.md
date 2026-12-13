# Initial research source manifest

The [October 31 selected-work investigation](selected-work/README.md) binds its
own inspected current/historical source and proposes a G01 contract. It is separate
from this initial reference inventory and does not admit runtime behavior.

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

The reference DNS directory `/Users/cam/DEV/DNS` was absent at onboarding.
R11 subsequently located it at `~/DNS`; see the qualification inventory below.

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

## State composition batch

The October 14 [state/composition findings](state-composition/findings.md) compare
SQLite's [WAL](https://sqlite.org/wal.html), [atomic commit](https://sqlite.org/atomiccommit.html),
[backup](https://sqlite.org/backup.html), [corruption guidance](https://sqlite.org/howtocorrupt.html)
and [license](https://sqlite.org/copyright.html) with
[PostgreSQL 18 isolation](https://www.postgresql.org/docs/18/transaction-iso.html).
They also use [SLSA v1.2 provenance](https://slsa.dev/spec/v1.2/provenance),
[verification](https://slsa.dev/spec/v1.2/verifying-artifacts),
[DSSE protocol 1.0.2](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md)
and [Go TLS verification](https://pkg.go.dev/crypto/tls#Config.VerifyConnection).
All were accessed October 14, 2026. Living documentation is a comparison source;
no PostgreSQL service or third-party Go runtime was installed.

[Experiment pins](state-composition/experiments/pins.json) identify the actual
Python 3.14.7 / SQLite 3.53.4 runtime and SQLite source ID. Go remains 1.27.2.
[Results](state-composition/results.json) bind those identities and executable
inputs. Neither the Python binding nor the metadata proposal admits a product
Go driver or establishes native BSD behavior.

## Qualification batch

The October 14 [qualification inventory](qualification/suite-sources.json) pins
six suite commits and selected committed-file hashes, including DNS at `~/DNS`.
[Capability findings](qualification/suite-capabilities.md) distinguish implemented
identity/observation interfaces from unimplemented service deployment operations.
Uncommitted sibling changes are excluded. Reproduction is read-only via
`tools/inventory-suite.py`; ordinary CI needs only the recorded inventory.

[Runner findings](qualification/runner-boundaries.md) use the FreeBSD
[jail](https://docs.freebsd.org/en/books/handbook/jails/) and
[virtualization](https://docs.freebsd.org/en/books/handbook/virtualization/)
handbooks and OpenBSD [pledge](https://man.openbsd.org/pledge.2) /
[unveil](https://man.openbsd.org/unveil.2) manual pages, accessed October 14, 2026.
They are comparison inputs, not Codevium native qualification.

## Native admission batch

The [R13 findings](admission/findings.md) review the checksum-pinned MIT
`github.com/mattn/go-sqlite3 v1.14.52` / SQLite 3.53.4, native macOS/Clang/SDK,
Go 1.27.2, Staticcheck v0.8.2 and govulncheck v1.9.0. Exact module/core/license
hashes are in [pins](admission/experiments/pins.json). [Security review](admission/security-review.json)
binds dated official Go advisory responses and source/linked-binary SBOMs;
[results](admission/results.json) bind native driver/TLS tests and the schema.
All primary references and version/security limits are recorded in the findings.
These are local admission mechanisms, not BSD/provider/product qualification.

## Scion review

[The October 15 Scion review](2026-10-15-scion.md) uses Anthropic's
[engineering article](https://www.anthropic.com/engineering/redesigning-source-control),
published October 13, 2026 and accessed October 15. It maps candidate improvements
to existing G01/N01/S01 work without adopting a new source format, distributed
service or M2 runtime behavior. Reported external performance is not local evidence.
