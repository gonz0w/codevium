# Suite aligned repository foundation

Status: Accepted. Date: October 14, 2026. Authority: owner request to replicate
suite standards and establish docs, issues, and execution readiness.

Product audience, agent placement, provider independence and efficiency are
clarified by [ADR 0004](0004-agent-first-software-factory.md).

## Decision

Use a private `gonz0w/codevium` monorepo in the current Codevium checkout.
Adopt FWS's BSD-3-Clause license, DCO, signed canonical history, Conventional
Commit titles, small-dependency policy, PRD/EDD/TDD/ADR structure, pinned tools,
and guarded private local CI. Keep the initial runtime together until evidence
requires repository or deployment separation.

Use Go, server-rendered HTML/HTMX, and project-owned CSS. Carry FWS BSD Classic
visual conventions into the console design. The first runtime issue reviews
the inherited Go pin and introduces a module and analysis tools deliberately.

Keep a machine-readable backlog in the repo and synchronize stable issue IDs
to GitHub. GitHub remains the bootstrap development tool; autonomous product
promotion follows the charter and evidence model in ADR 0001.

## Consequences

The initial CI listener depends on an online maintainer Mac. Its trusted-code
execution is not a product isolation guarantee. Native runner support, auto
promotion, source synchronization, and FWS delivery remain milestone work.
The suite's PR review convention must not become a mandatory human step in the
Codevium runtime. DNS conventions can be reconciled once its path is located.

## Revisit trigger

Additional untrusted contributors, qualified hosted/native runner availability,
or the first Codevium dogfood migration changes the bootstrap trust boundary.
