# Agent task context for codevium

Use the [shared compact task packet](https://github.com/gonz0w/suite-standards/blob/e9653b677a3b295d5a7c2d507f86cdc3805bd94e/docs/task-packets.md)
from immutable Suite-Standards revision `e9653b677a3b295d5a7c2d507f86cdc3805bd94e`.
Use the issue for scope, ownership and acceptance. Follow the [project policy](../../PROJECT.md)
for routing, verification and review.

## Delivery and ownership

Apply [Suite-Standards backlog delivery](https://github.com/gonz0w/suite-standards/blob/4aeb70ae4d7423c4ae7d52c025f94af4fb53ff22/docs/backlog-delivery.md)
at the reviewed revision linked here. Cam (@gonz0w) owns milestone priority.
The assigned lead records the outcome, selected issues, exclusions, owner,
dependencies, acceptance and exit on GitHub before pulling work. Start with
the [release queue](../backlog/README.md#work-queue). Limit work to two active
batches across Codevium and one per implementer, including blocked and review
work. Finish or unblock inherited work before pulling beyond those limits.

Keep selected ready members together through integration. Record new findings
on their owning issues. Only the owner or a controller with standing scope
authority can change membership or priority. Record each attempt's input,
budget, result and remaining allowance. Reconcile uncertain effects before
retrying. Replacement preserves prior spend and evidence. Recheck invalidated
evidence after a composition or policy change. Keep source review, native
qualification and release decisions separate.

## Local path and command index

- Start with the issue in the [canonical backlog](../backlog/backlog.json) and the
  relevant milestone packet. Name the affected paths, such as `cmd/`, `internal/`
  or `tools/tests/`, and record the commands that check them.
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

For a documentation PR, follow the [source CI procedure](ci-activation.md) to
identify the applicable route and required GitHub checks. Record native results
against the product revision and execution that produced them.
