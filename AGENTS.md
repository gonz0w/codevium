# Instructions for coding agents

1. Read `README.md`, `CONTRIBUTING.md`, `START_HERE.md`, and the relevant
   milestone/design documents before editing.
2. Preserve the product objective: a public, agent-first software factory for
   autonomous outcomes across source, infrastructure, validation, deployment and
   operation. Local and cloud agents use the same durable machine contracts.
   Routine product work must not depend on a human approving each change.
3. Work from the canonical backlog in `docs/backlog/backlog.json`. Research and
   bounded spikes are authorized by their issue scope. Record evidence and adopt
   decisions before promoting a spike into product implementation.
4. M2 product implementation requires an admitted PRD/EDD/TDD and prerequisite
   ADRs. Admission can be evidence-based and recorded by an authorized project
   agent; do not invent a mandatory human approval step.
5. Use Go and its standard library where practical. Console work uses HTML,
   HTMX, and project-owned CSS. Elixir or a significant dependency needs an ADR
   grounded in the requirements it satisfies.
6. Keep APIs authoritative. The console must not bypass the control API; the
   adapters must use documented public/Admin boundaries as appropriate. FWS is
   the first lab target; WAF, NAS and EdgeWall are optional examples. Keep the
   core provider-neutral, including future Azure/AWS adapters, and independent
   of lab paths, model vendors and mandatory external Git/IaC/CI orchestration.
7. Treat agent statements and generated tests as proposals. Verify acceptance
   with independently specified contracts and recorded execution evidence.
8. Preserve immutable revision identity, causal dependencies, stale-work
   rejection, execution fencing, and honest partial-failure semantics.
9. Add meaningful regression coverage for behavior and security boundaries.
   Run the applicable repository checks and record actual results.
10. Update docs, requirements, test traceability, and issue dependencies together.
    Keep changes coherent; do not add speculative runtime interfaces.
11. Never store credentials, private keys, live provider state, or raw agent
    transcripts with sensitive content in tracked files.
12. Do not mutate sibling projects or provision real infrastructure merely
    because an adapter is a future integration target.
13. GitHub is the bootstrap development system. After the initial foundation,
    use signed, DCO-signed-off PRs with passing checks. Leave PRs open unless
    the user has authorized their merge; this bootstrap rule does not introduce
    a human review stage into the Codevium product lifecycle.
14. Do not claim native platform support, provider compatibility, autonomous
    recovery, or scale from cross-builds, mock tests, or design documents alone.
15. Batch related research and implementation around a coherent decision or
    working capability. Default to one active integration PR for the outcome,
    spanning related issues, prerequisite research, admitted decisions,
    implementation, regression tests, qualification and docs. Add selected ready
    work to that branch/PR; an experiment, passing CI run or completed issue is a
    checkpoint, not a reason to stop for a merge. Continue through ready dependent
    members. Record new discoveries for selection before expanding the batch. Split only for an independent outcome, an actual
    dependency/access boundary or a material review/recovery risk; record why.
    Keep issue traceability and focused commits without a PR per issue or phase.
16. Keep the factory lean and coherent. Added dependencies and services must
    justify their operating cost. Define workload and latency, throughput,
    resource, conflict/repair and recovery budgets before performance or scale
    claims; qualify actual providers and platforms independently.

## Agent Temper routing

Apply the pinned [method](.agent-temper/METHOD.md), the selected
[Codex profile](.agent-temper/profiles/codex.md) and [project policy](PROJECT.md)
alongside all existing instructions. Only when delegation is already authorized,
use the policy's bounded role routing, explicit fallback and default serial limit.
The lead owns tracker updates and integration and verifies returned evidence;
final review must be separate from authorship. Routing grants no permissions,
concurrency or native authority, and source parsing does not prove runtime use.

## Task context

Use the [local task context](docs/engineering/agent-tasks.md) to prepare a compact
work packet and find the repository commands for the selected issue. Apply the
[pinned delivery standard and local limits](docs/engineering/agent-tasks.md#delivery-and-ownership).

## Storage at handoff

Follow the [bounded runner storage policy](docs/engineering/ci.md#bounded-runner-storage).
Account for external tool caches and task workspaces, not only the checkout.
Retain source and compact useful evidence; do not keep full per-run output by
habit. Exceeding a budget stops new generation, not preservation of active work.
Existing cleanup approval and source/native admission boundaries remain binding.
