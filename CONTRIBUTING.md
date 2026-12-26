# Contributing

Follow the [pinned delivery standard and local limits](docs/engineering/agent-tasks.md#delivery-and-ownership).
Choose a ready issue from [the backlog](docs/backlog/README.md). Read its
dependencies and acceptance criteria before starting. Research changes produce
dated findings, reproducible experiments, and a decision or a precise next test.

Product behavior requires an admitted PRD, Engineering Design Document (EDD),
and Test Design Document (TDD). Admission follows
[the document lifecycle](docs/process/document-lifecycle.md); research and
repository tooling do not require a speculative product design.

Use short-lived topic branches and Conventional Commit titles. Every commit
needs its author's DCO trailer (`git commit -s`); canonical history and releases
use verified signatures. Bootstrap uses the suite's existing maintainer identity.

Choose a complete working outcome as the PR boundary. Default to one active
integration branch/PR covering its related issues, prerequisite research,
admitted decisions, implementation, regression tests, qualification and docs.
Keep focused signed commits and separate issue IDs for traceability. Add selected
follow-on work to the same PR and update its title/description as the outcome
develops. A passing check, completed experiment or finished issue is a checkpoint;
continue ready dependent work without requiring an intermediate merge.

Split a batch only for an independent outcome, an actual dependency/access
boundary or a material review/recovery risk, and explain the boundary in the PR.
Use focused checks during development; run the complete required verification
for the assembled candidate. Preserve required evidence and rerun affected checks
when inputs change. Group related pushes so intermediate checkpoints do not each
trigger a full qualification run.

PRs describe the problem, resulting behavior, evidence, compatibility effects,
and migration/recovery implications where applicable. Link the issue and update
the relevant docs. Run `make verify`; product changes also run the admitted test
plan. Do not add runtime dependencies without following
[the dependency policy](docs/engineering/dependencies.md).

Agents leave PRs open for merge unless the user has authorized the merge. The
future Codevium product is designed for autonomous promotion within standing
authority; GitHub contribution mechanics are a temporary bootstrap boundary.

## Verification efficiency

Apply the [Suite verification profile](https://github.com/gonz0w/suite-standards/blob/90660522fc0bb07fb9ede04d999cae2527830541/docs/verification-efficiency.md)
to development here. Agent Temper owns workflow and evidence retention.
Time one already permitted `make check` from the root when investigating cost.
Record revision, host, elapsed time, cache state and outcome in the PR.

Compare `tools/go-artifacts.json` with `tools/bootstrap-go.py` and the
actionlint binding in `tools/pins.json`. A Go archive marker cannot verify
the installed compiler. Before reusing any source analysis, change a shared
file and compare findings with a clean scan. Preserve worker isolation and
the canonical product backlog.

Review `tools/pins.json` for checker archives and `tools/requirements-ci.txt` for
the development Python dependencies. Preserve the existing [C01 cache admission](docs/engineering/ci-activation.md)
and its exact tool checks. This guidance authorizes no additional reuse.
Archive pins alone lack independent proof of the installed files. Reject
a changed executable or supporting file even with an unchanged marker.
For new reuse require a protected, independently verified tree or rebuild
privately from verified inputs. Keep writable state private. Defer shared
storage until ownership, byte limits, expiry and cleanup are defined.
For Go scans require the exact official snapshot retrieved or revalidated
within 24 hours and meeting stricter local event cutoffs. A local read
never extends freshness. Leave the gate unmet if freshness is unknown.

Use `make check` for repository and backlog feedback and `make lint secrets`
for shell, workflow and secret checks. Preserve `make verify` and qualification.
Adopt no additional selector. Unknown scope, policy or dependency changes
require the full applicable gates. A hold leaves the gate outstanding.
Check available host capacity before heavy work and wait if uncertain.
Keep the current implementation unless a like-for-like comparison shows
a useful gain with unchanged behavior and a tested fallback.
