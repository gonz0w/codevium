# Research questions

Each question has a stable issue contract in [the backlog](../backlog/README.md).

| ID | Decision question |
|---|---|
| R01 | How does an objective advance autonomously while authority, budgets, and acceptance remain enforceable? |
| R02 | Which source representation preserves stable change identity and supports concurrent agent work without inheriting a Git-centered workflow? |
| R03 | What is authoritative, how is it committed, and how do backup and reachability remain consistent? |
| R04 | How can Codevium integrate large concurrent changes and invalidate stale assumptions without claiming semantic merge? |
| R05 | How do durable jobs survive worker replacement without accepting stale work or blindly duplicating external mutations? |
| R06 | What minimum native infrastructure model can cover source-linked provisioning, validation environments, deployment, and maintenance? |
| R07 | How do local and cloud agents share an authenticated, vendor-independent work/checkpoint protocol without session-owned authority? |
| R08 | Which exact inputs and trust assumptions make evidence eligible for autonomous acceptance? |
| R09 | Which capability, placement and trust boundaries isolate local/cloud agent and build execution from unrelated host state? |
| R10 | Which independent agent workloads prove correctness and bound latency, throughput, resource, conflict/repair and recovery costs? |
| R11 | Which FWS and optional lab APIs exist, and which provider-neutral dependencies and partial-failure contracts enable the smallest real delivery? |
| R12 | How can the optional console explain autonomous state without becoming a required execution step? |
| R13 | Synthesize research into the smallest executable autonomous kernel with explicit state, effects, and acceptance boundaries. |

ADR 0004 clarifies product direction. Existing R06 findings remain bounded
design inputs; the expanded agent, delivery and workload coverage is downstream
R07/R09/R10/R11/R13 work, not retroactive evidence of completed integrations.

## Autonomous development

These papers were reviewed on December 13, 2026 to select questions for
Codevium. Their reported results apply to their own settings. Follow the
[research process](../process/research.md) and pin the paper versions and
experiment inputs when a study starts. Each linked issue specifies the
comparison, acceptance criteria, prerequisites and budget.

| Study | Decision question | Research inputs |
|---|---|---|
| [A01 #85](https://github.com/gonz0w/codevium/issues/85) | Can a second pass over a proposed contract expose missing requirements without inventing scope? | [Meta-Engineering Harnesses for AI-Native Software Production](https://arxiv.org/abs/2605.25665), [Ambig-SWE](https://arxiv.org/abs/2502.13069) |
| [A02 #86](https://github.com/gonz0w/codevium/issues/86) | Can an agent justify a design choice that another agent can reproduce from the same constraints? | [Beyond the Agent Harness](https://arxiv.org/abs/2611.06946), [Meta-Engineering Harnesses for AI-Native Software Production](https://arxiv.org/abs/2605.25665) |
| [A03 #87](https://github.com/gonz0w/codevium/issues/87) | Can evidence about a concurrent change prevent wasted work before composition? | [Passes Alone, Fails Together](https://arxiv.org/abs/2609.25396) |
| [A04 #92](https://github.com/gonz0w/codevium/issues/92) | When should a controller reconcile drift, propose a source fix or stop with an unresolved incident? | [DevOps-Gym](https://arxiv.org/abs/2601.20882), [SREGym](https://arxiv.org/abs/2605.07161) |
| [A05 #88](https://github.com/gonz0w/codevium/issues/88) | Which measures flag growing maintenance cost as agents extend a service? | [SlopCodeBench](https://arxiv.org/abs/2603.24755) |
| [A06 #89](https://github.com/gonz0w/codevium/issues/89) | Can a replacement agent reuse a past decision without inheriting obsolete advice or hidden authority? | [Beyond the Agent Harness](https://arxiv.org/abs/2611.06946), [Meta-Engineering Harnesses for AI-Native Software Production](https://arxiv.org/abs/2605.25665) |
| [A07 #90](https://github.com/gonz0w/codevium/issues/90) | When does adding or removing agents improve verified throughput under contention? | [TheBotCompany](https://arxiv.org/abs/2603.25928), [Passes Alone, Fails Together](https://arxiv.org/abs/2609.25396) |
| [A08 #93](https://github.com/gonz0w/codevium/issues/93) | How reliably does bounded repair work when alerts overlap and earlier actions change later failures? | [SRE-Marathon](https://arxiv.org/abs/2609.33023), [SREGym](https://arxiv.org/abs/2605.07161) |
| [A09 #91](https://github.com/gonz0w/codevium/issues/91) | What evidence distinguishes a working deployment from a healthy-looking process? | [FDE-Bench](https://arxiv.org/abs/2609.27571), [DevOps-Gym](https://arxiv.org/abs/2601.20882) |
| [A10 #94](https://github.com/gonz0w/codevium/issues/94) | Can failure history improve future engineering outcomes without allowing the factory to weaken its own acceptance rules? | [Beyond the Agent Harness](https://arxiv.org/abs/2611.06946), [Meta-Engineering Harnesses for AI-Native Software Production](https://arxiv.org/abs/2605.25665), [DevOps-Gym](https://arxiv.org/abs/2601.20882) |

The [roadmap](../product/forge-replacement.md#research-for-autonomous-development)
identifies which designs can use each result. The
[test strategy](../testing/strategy.md#research-comparisons) connects the
comparisons to existing acceptance cases.
