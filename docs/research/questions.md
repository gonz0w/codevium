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
