# Codevium

Codevium is an autonomous software and infrastructure system. Give it an
outcome, resources, and operating boundaries; agents coordinate implementation,
validation, provisioning, delivery, and maintenance through one durable model.

The central object is a change with intent, immutable revisions, dependencies,
evidence, and delivery history. Source code, infrastructure, environments, and
operating policies belong to a versioned system graph. Routine operation is
designed to proceed without human review or manual pipeline handoffs.

**Current stage:** repository foundation and research. There is no product
runtime, native source store, infrastructure engine, or deployment support yet.
The agreed product direction is recorded; implementation choices are research
questions until supported by experiments and adopted in design records.

The [first kernel research batch](docs/research/kernel-contracts/README.md)
contains executable source/authority/recovery/infrastructure fixtures and bounded
design inputs for the local proof. `make verify` includes their pinned Go race lane.

## Start here

1. Read [the product direction](docs/product/vision.md) and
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
- Git import/export is a compatibility research topic. Git is currently used to
  develop Codevium, without defining its future source model.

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

Product directories such as `cmd/` and `internal/` will be introduced by the
first implementation design, rather than populated with speculative packages.

## Local checks

Python must match [.python-version](.python-version). Tool installation stays in
ignored `.tools/`; archive and Python package hashes are pinned.

```sh
make tools
make verify
make hooks
```

See [CI](docs/engineering/ci.md) for the private local runner and
[the documentation index](docs/README.md) for the full foundation.

## License

[BSD-3-Clause](LICENSE). Reused FWS foundation tooling is attributed in
[NOTICE.md](NOTICE.md).
