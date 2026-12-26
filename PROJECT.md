# Project policy

This is a compact selection and index of settled policy, not a replacement for
[AGENTS](AGENTS.md), [CONTRIBUTING](CONTRIBUTING.md), the linked contracts or their
stronger constraints. Apply them together; stop affected work and resolve a real
conflict with the authorized owner rather than choosing the easier rule.

## Adoption and transition

Adopt the pinned [Agent Temper method](.agent-temper/METHOD.md) and **only** the
[Codex routing profile](.agent-temper/profiles/codex.md), from reviewed revision
`d1386e39e68af5f192d9fe94371d391e45648ef2`; [source and integrity](.agent-temper/SOURCE.md)
identify the exact bundle. The bundled GitHub and strict-test-first profiles are
inactive. No external extension is selected; the local choices below belong to
the consumer revision containing this file.

The owner authorized this bounded directions/routing adoption in
[gonz0w/codevium#61](https://github.com/gonz0w/codevium/issues/61).
It becomes project policy when merged, with no retroactive product acceptance.
Existing contracts and tracker authority are retained, with only the scoped
publication-timing exception below. The issue holds live adoption progress and
runtime evidence; do not add a repository progress log.
Policy/model/profile changes require an explicit authorized decision recorded
through the existing reviewed, signed contribution process. Cam (@gonz0w)
retains owner/maintainer authority under [governance](GOVERNANCE.md).

## Existing policy index

| Decision | Authoritative selection and limits |
| --- | --- |
| Purpose and boundaries | Public agent-first software factory with durable machine contracts for local/cloud agents, source, infrastructure, validation, delivery and operation; preserve provider-neutral core and autonomous product direction. |
| Product, architecture and design admission | [vision](docs/product/vision.md), [execution guide](START_HERE.md), [document lifecycle](docs/process/document-lifecycle.md), [canonical backlog](docs/backlog/README.md) and [production admission](docs/milestones/B-production-server/admission.md). Product implementation still requires admitted PRD/EDD/TDD and prerequisite ADRs. Authorized agents may record evidence-based admission within existing scope; this adoption introduces no mandatory human product gate. B01/B02 priority and existing incomplete qualification stay intact. |
| Technology and dependencies | Go and standard library where practical; HTML/HTMX/project CSS console. [Standards](docs/engineering/standards.md) and [dependency policy](docs/engineering/dependencies.md) retain tool pins, dependency/ADR review and the admitted PostgreSQL direction. |
| Supported platforms | The owner-selected product direction is a portable POSIX software package. Existing platform-specific contracts and macOS fixture, compiler/SDK/runtime and CI pins remain authoritative for their limited evidence lanes; intended portability does not establish qualified support. FreeBSD and other target acceptance require their applicable native evidence. Cross-builds, mocks and design documents do not qualify platforms or providers. |
| Live work and durable contracts | [Canonical backlog](docs/backlog/backlog.json) owns existing product issue contracts; [backlog guide](docs/backlog/README.md) and [GitHub mapping](docs/backlog/github.json) preserve stable IDs. GitHub owns live discussion/progress. This foundation adoption issue records maintenance outside the product backlog; it changes no product IDs, contracts, priority or admission. |
| Verification and completion | The canonical [C01 source procedure](docs/engineering/ci-activation.md) admits exact reviewed `SOURCE_ONLY` changes through genuine required source checks; it neither runs nor waives separately held native qualification. `make verify` remains the full local entry point under its separate authority and budgets; product changes also follow their admitted test plan. [CI](docs/engineering/ci.md), [CONTRIBUTING](CONTRIBUTING.md) and [START_HERE](START_HERE.md) define setup, focused checks, exact environment and qualification limits; `make qualify` remains a separate full-qualification gate. Keep passed, failed, skipped, unavailable and not-applicable results distinct; acceptance requires the actual scoped evidence and existing review/integration gates. |
| Native authority and resources | [CI](docs/engineering/ci.md), [native resources](docs/implementation/native-resources.md) and admitted test plans retain containment, fixed workloads, serial qualification, compiler/resource/time budgets, owned cleanup and honest partial-failure evidence. This adoption authorizes no Mac/Linux product tests, native workload, provisioning, new runner or CI change. |
| Documentation and evidence | Keep existing Markdown design/ADR/Test Design and evidence locations, stable identifiers, failed/skipped receipts and source bindings. Update affected contracts with behavior; use the existing document lifecycle. Research is evidence until admitted/adopted. |
| Contribution, license and review | [Git/release policy](docs/engineering/git-and-releases.md), [CI](docs/engineering/ci.md) and [governance](GOVERNANCE.md) retain signed history, author DCO, required checks, protections, resolved conversations and existing review/merge rules. Agents leave bootstrap PRs open unless merge is authorized. [BSD-3-Clause](LICENSE) remains the project license; retain imported notices. |
| Security and operations | [Security](SECURITY.md), [AGENTS](AGENTS.md) and existing design contracts remain binding. No new secret access, external communication, spending, deployment, service enablement, destructive action or release authority. |

## Codex routing

Use the exact local templates from the pin under `.codex/agents/`:

| Role/configuration | Model | Effort | Bounded work |
| --- | --- | --- | --- |
| [temper_workflow](.codex/agents/temper_workflow.toml) | `gpt-6-luna` | `medium` | Routine read-only inspection, inventories and summaries. |
| [temper_product](.codex/agents/temper_product.toml) | `gpt-6.1-terra` | `medium` | Accepted documentation, visual/browser tasks and small specified UI fixes. |
| [temper_implementer](.codex/agents/temper_implementer.toml) | `gpt-6.1-sol` | `high` | Accepted implementation, tests and ordinary debugging. |
| [temper_analyst](.codex/agents/temper_analyst.toml) | `gpt-6-astra` | `high` | Complex analysis, architecture and difficult failures. |
| [temper_reviewer](.codex/agents/temper_reviewer.toml) | `gpt-6.1-sol` | `high` | Separate final examination; never required review of its own implementation. |

Delegate only within the user-authorized task and existing project authority; routing itself grants no permission to spawn helpers.
Default to serial delegation. Keep tiny or tightly coupled work with the lead.
No increased concurrency, recursive helpers or expanded native budget follows
from these roles; all stronger repository restrictions still apply.

When delegation is authorized, the lead supplies the issue/discussion, applicable
policy, accepted outcome and facts, relevant files/revision, acceptance, allowed
edits/ownership, checks, budget and stop conditions. Roles return concrete evidence
and actual limits. The lead owns tracker writes and integration and verifies
returned evidence; separate review does not grant independent assurance.

If Terra or its required tools are unavailable, only the lead may explicitly
select `temper_implementer` with Sol/high for that same bounded task and record
the fallback in the issue. The product role may not switch itself or delegate
its fallback. No fallback is selected for other unavailable routes; return the
missing choice to the lead/authorized decision maker. Never silently substitute
models or infer actual use from a model request.

Roles inherit parent permissions, sandbox/approvals and available tools; these
files grant no new tools, access, external writes or operational authority.
No `.codex/config.toml` defaults or concurrency changes are adopted, and this
selection does not change the primary chat model.

Where native named-role loading is unavailable, an equivalent runtime mapping
must use the exact instruction block from the corresponding linked role file
with its selected model/effort and a complete bounded brief, in fresh context if
settings require it. Validate that runtime mapping separately. Fresh role discovery
and actual model use remain
**unverified** until observed client/runtime metadata is recorded in the adoption
issue for each selected route. TOML parsing or a successful answer is not proof;
unobservable settings remain unverified. Do not claim cost or quality savings
without representative measured outcomes, including review and retry costs.

## Finite adoption authority and recovery

The owner's current adoption-only permission allows opening a **Draft** PR while
checks are incomplete. This permission covers only gonz0w/codevium#61 and its
single adoption PR and expires on that PR's merge or abandonment, or on
abandonment of this adoption candidate if no PR can be opened.
This is a narrow exception to pre-publication check timing
for this maintenance outcome, not a check waiver: retain incomplete/blocked
results, signatures, DCO, protections, separate review and all required merge gates.
It grants no enduring bypass, product acceptance or expanded native authority.
Authorization to open a Draft does not authorize prohibited check execution or
other side effects; stop the affected publication if it would trigger them.

Routine accepted implementation/documentation and tracker activity retain only
the authority already defined by the linked policy and user task. Commit, push,
review, merge, release and operational actions remain distinct authorized steps;
this adoption does not grant merge or release permission. Existing product backlog
scope and identifiers remain canonical; the adoption issue records this maintenance
outcome without rewriting them.

Update or remove this selection only through the same authorized review process.
If adoption proves defective, revert the scoped adoption change through normal
signed review, preserving unrelated configuration, contracts and historical
receipts. Keep live failures, blockers and follow-up in the adoption issue.

## Artifact lifecycle

Apply the pinned [artifact lifecycle guidance](.agent-temper/docs/reference/artifact-lifecycle.md). Before allocation, identify output owners, bounds and cleanup; retain compact evidence rather than stale generated data. Protect source, Git history, active work and required fixtures. Guidance grants no destructive, credential, security or native authority; existing exact gates remain binding.
