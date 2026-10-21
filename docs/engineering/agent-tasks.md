# Agent task context for codevium

Use the [shared compact task packet](https://github.com/gonz0w/suite-standards/blob/e9653b677a3b295d5a7c2d507f86cdc3805bd94e/docs/task-packets.md)
from immutable Suite-Standards revision `e9653b677a3b295d5a7c2d507f86cdc3805bd94e`.
This advisory pointer leaves existing standards manifests/pins and stronger local
instructions, reviews and acceptance gates unchanged.

## Local path and command index

- Scope the packet to `cmd/`, `internal/`, `tools/tests/`, `docs/backlog/backlog.json` and the relevant milestone packet. Read the applicable
  instructions and relevant design sections; do not load all sibling documentation.
- Run commands from this repository root using the pinned development tools.
  The authoritative foundation command is `make check lint test secrets`; see `Makefile`,
  `README.md` and `CONTRIBUTING.md` for setup and required final checks.
- `make verify` additionally bootstraps/runs research, product and PostgreSQL fixtures; it is not an automatically authorized documentation check.
- Keep source/portable evidence separate from actual PostgreSQL/mTLS/restart, FreeBSD/OpenBSD and full production qualification.

Naming a command does not authorize native effects, downloads, credentials or
retries. Record exact commands actually run, tested base/head/tree, outcomes and
remaining blocked/not-run gates. Keep dirty work, active owners and failed evidence
intact; a focused source check does not replace a required final gate.

## Provider integration point

There is currently no hosted model API adapter in this repository.
`internal/fixture/agent.go` is a deterministic proposal client;
`internal/transport/http.go` sends the Codevium machine contract, not model prompts.
Neither supplies model token, cache-hit or billing records. Do not turn their
request counts or source-test success into inference usage or product acceptance.

When an actual agent/model adapter is admitted, construct reusable instructions
and tool schemas separately from the variable task/checkpoint context, preserving
authority and provider message ordering. Place stable content first only where
the selected provider contract permits it. Measure that real call boundary with
existing run IDs, elapsed time, observed calls/retry categories and accepted/test
outcome; copy token/cache/cost fields only when supplied by the provider. Otherwise
report them unknown. Keep credentials and raw prompts out of source/evidence.
No provider integration, new telemetry service, model change or cache-control flag
is introduced here. Hosted Codex configuration is not an API adapter contract.

This source guidance is independent of the held PR54/native campaign: preserve
the main freeze, disabled Foundation workflow, original admission/containment
records and all unpassed exact-input gates.
