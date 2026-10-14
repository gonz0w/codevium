# Document lifecycle

Product direction and architecture decisions are distinct. The owner has adopted
the autonomous product direction. Specific storage, protocol, planner, scheduler,
and deployment choices require evidence and explicit decision records.

## Document types

- PRD: what outcome and supported behavior the milestone must deliver.
- EDD: component boundaries, state, interfaces, failure recovery, operations, and alternatives.
- TDD: Test Design Document; requirement-to-test traceability, fixtures, failure
  injection, platform evidence, and acceptance gates.
- ADR: one durable decision, supporting evidence, consequences, and revisit trigger.
- Research note: dated findings and unresolved questions.
- Spike: a bounded experiment with a question, budget, inputs, method, and outputs.

## Admission

Use `Proposed → Researching → Draft → Admitted → Implementing → Validating → Complete`.
Superseded documents identify their replacement. An admission record names the
authorized actor, scope, input revisions, prerequisite decisions, resolved open
questions, and test criteria. Authorized agents may admit designs within their
assigned scope when the recorded criteria are satisfied. No routine human gate
is implied. Material changes to agreed scope or delegated authority need an
explicit authority record rather than an agent silently expanding its mandate.

Research tasks and foundation tooling may proceed from their issue contracts.
Product implementation requires the relevant admitted PRD/EDD/TDD. Write detailed
designs just before execution; later milestones remain outcome-level plans.

Markdown beside the repository is canonical. Issues link to docs rather than
become the only location of design decisions. Behavior changes update related
docs and traceability in the same PR. Stable requirement and test IDs allow
agents to select and verify the relevant acceptance criteria.
