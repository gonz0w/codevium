# Contributing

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

Bundle related research questions and their executable experiments into one PR
when they establish a coherent design decision. A capability implementation may
also resolve several issues in one PR. Keep separate issues for traceability,
without requiring a separate PR for each issue or document. Prefer a useful,
tested outcome over a sequence of planning-only PRs.

PRs describe the problem, resulting behavior, evidence, compatibility effects,
and migration/recovery implications where applicable. Link the issue and update
the relevant docs. Run `make verify`; product changes also run the admitted test
plan. Do not add runtime dependencies without following
[the dependency policy](docs/engineering/dependencies.md).

Agents leave PRs open for merge unless the user has authorized the merge. The
future Codevium product is designed for autonomous promotion within standing
authority; GitHub contribution mechanics are a temporary bootstrap boundary.
