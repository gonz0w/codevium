# Research process

Every research issue must answer a decision question with evidence an independent
agent can reproduce. Use [the template](../templates/RESEARCH_TEMPLATE.md).

## Execution

1. State the hypothesis, alternatives, failure cases, time/resource budget, and
   acceptance criteria. Check issue prerequisites.
2. Pin source commits, tool versions, OS/architecture, fixtures, and configuration.
   Consult primary documentation and record access date and actual version scope.
3. Use synthetic inputs and disposable resources. Store spike code and raw output
   under ignored `.tools/spikes/<id>/`; preserve a reproducible method or sanitized
   source archive/digest when it is needed to reproduce a finding.
4. Exercise failures as well as the happy path. Separate observed results from
   inference, unsupported assumptions, and vendor claims.
5. Record commands, expected/observed results, artifact hashes, cleanup inventory,
   and exact candidate revision. Record unsuccessful experiments honestly.
6. Recommend an option or the next discriminating experiment. Adopt an ADR only
   when the issue's decision criteria are met; update dependent issues and designs.

## Budgets and autonomy

Issue timeboxes are proposed research limits, not delivery promises. A local
synthetic experiment is the default. A task does not grant paid model access,
cloud credentials, or permission to change sibling infrastructure. Experiments
within already delegated resources proceed without another confirmation.

## Source evidence

[The source manifest](../research/manifest.md) identifies the initial references.
Documentation about a project does not establish that Codevium implements or
inherits its guarantees. Refresh versions at the experiment's start. Keep
confidential transcripts and provider state out of the repository.
