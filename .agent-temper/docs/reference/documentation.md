# Documentation standard

Documentation helps a person understand a product, complete a task, or make a
decision. Agent-written output must meet the same standard as reviewed human
work: accurate, useful, navigable, and proportionate to the task.

## Organize around a reader need

Use the four reader needs described by [Diátaxis](https://diataxis.fr/):

| Reader wants to… | Form | Include |
| --- | --- | --- |
| Learn through a safe example | Tutorial | A starting point, guided practice, and a visible result |
| Complete a specific task | How-to guide | Prerequisites, ordered actions, checks, and relevant recovery |
| Look up a fact or contract | Reference | Precise behavior, interfaces, limits, and supported values |
| Understand a choice or concept | Explanation | Context, reasoning, alternatives, and tradeoffs |

Give each page one main purpose. Link to related information instead of mixing
an installation procedure with a long design discussion. Create sections when
readers need them; do not create empty directories to complete a diagram.

Imagine a fictional command that inspects files. “What does
exit code `2` mean?” belongs in the command reference. “Why did we choose
that code?” belongs in an explanation. Someone debugging a script at midnight
will appreciate getting the first answer first.

## Give each fact one home

| Artifact | Responsibility |
| --- | --- |
| README | Purpose, maturity, supported scope, quickstart, checks, and navigation |
| Agent entry point | The adopted method, local policy, work authority, and essential commands |
| Project policy | Approved project decisions, extensions, exceptions, and decision authority |
| Contribution guide | How to propose, verify, review, and deliver a change |
| Product and technical docs | Current behavior, contracts, operation, and architecture |
| Decision record | A consequential choice, its reasons, and any explicit supersession |
| Work tracker | Priorities, dependencies, active work, evidence, and continuation |

Link to the authoritative fact. Do not maintain another backlog in a README or
agent memory file. A historical report may describe completed work; label its
date, source revision, and limits so readers cannot mistake it for current policy.

## Write procedures in clear English

Agent Temper uses an original, STE-informed plain-English style.
[ASD-STE100](https://www.asd-ste100.org/about_STE.html) is a controlled language
with writing rules and a dictionary. This repository does not reproduce that
standard or claim formal compliance. Its writing guidance is not a substitute
for the standard when a project requires conformance.

- State the result and prerequisites before the procedure.
- Start each numbered step with an action. Keep each step focused on one action
  or a small action and its immediate check.
- Put a condition before the action it controls: “If the check fails, restore
  the saved configuration.”
- Name the actor and object when they could be confused. Prefer “The operator
  restarts the service” to “It should then be restarted.”
- Use a consistent name for each concept. Define unfamiliar terms at first use.
- Give the expected result at useful checkpoints. Distinguish sample output
  from observations made during validation.
- State the working directory, required tools, inputs, and relevant effects of
  commands. Keep commands copyable; exclude prompt characters.
- Describe meaningful failure recovery. Put a warning immediately before the
  action with the consequence, when that consequence is material.

Use short sentences where they improve understanding. Do not remove necessary
technical detail to meet an arbitrary word count. Preserve exact identifiers,
error text, and required legal wording.

## Make the result pleasant to use

Use descriptive headings and links. Use tables for comparisons and numbered
lists for sequences. Keep heading levels in order. Put code in fenced blocks
with a language when known. Explain diagrams in text and supply useful image
descriptions; color alone must not carry meaning. Keep examples small and use
fictional, non-sensitive data.

The first screen should explain the page's purpose. Remove chat transcripts,
generated filler, repeated policy, empty headings, and stale promises. A new
reader should not need the author's conversation history.

## Review documentation as a deliverable

Verify facts against the supported contract. Trace changes to affected help,
user procedures, technical references, comments and agent instructions. Follow
the procedure from its entry point in a suitable fixture on the supported
version. Check links, navigation, rendered output, control labels, screenshots,
expected results and relevant recovery. Record [checks and limits](verification.md).

If a documented command fails, check prerequisites and version first. A missing
tool leaves the procedure unverified. If the supported command changed, correct
stale instructions within scope and link or file unrelated findings. If the
procedure conflicts with policy, stop the affected action for a decision.

For a command prone to drift, let an existing test compare the published
example with a reviewed invocation. Run only that fixed invocation in an
authorized fixture and check its output. Never feed arbitrary Markdown to
a shell.

Automated checks can detect broken links and missing fields. They cannot prove
that instructions are safe, complete, comprehensible, or formally STE-compliant.
Review those properties directly. Update documentation with the behavior it
describes; use the [workflow](workflow.md) to track any separate deliverable.
