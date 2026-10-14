# Autonomous software and infrastructure direction

Status: Accepted. Date: October 14, 2026. Authority: project owner instruction.

Product audience, agent placement, provider independence and efficiency are
clarified by [ADR 0004](0004-agent-first-software-factory.md).

## Context

The owner wants a source and delivery system designed around agents taking
responsibility for large outcomes. Native infrastructure lifecycle belongs within
the same system. Routine operation should leave humans outside the execution loop.

## Decision

Codevium will model objectives, changes, immutable revisions, dependencies,
evidence, resource lifecycles, and observed outcomes. Agents coordinate through
durable state and scoped authority. Native infrastructure planning/reconciliation
is a core capability. The product lifecycle does not mandate human review.
FWS is the intended first suite deployment target when its service APIs support it.

Git hosts bootstrap development and may become an interchange adapter. It does
not define the native source abstraction. Go and HTMX are the preferred stack;
Elixir is allowed when a specific requirement justifies its operating cost.

## Consequences

The project must solve partial external effects, stale work, evidence trust,
resource ownership, isolation, and recovery explicitly. An LLM planner alone
cannot enforce these properties. Research precedes storage and protocol selection.

## Revisit trigger

The owner changes product scope, or measured experiments show the proving
scenario needs a materially different core abstraction.
