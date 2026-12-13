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
