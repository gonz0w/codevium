# Codevium and Forge

The owner selected [Forge (GoPi)](https://github.com/gonz0w/GoPi) as the
dedicated agentic console and worker for Codevium. Codevium remains a public
factory that any conforming client can use. "Native forge replacement" means
replacing external source and delivery services. Forge is the client application.

This decision allocates product work. It adds no wire format, runtime admission
or platform claim. The [alpha browser](../implementation/freebsd-console.md)
remains a read-only workstation tool for inspection and diagnosis. Keep it
usable when Forge or inference is unavailable. Administration stays on the
authorized CLI for the alpha. Neither UI is a prerequisite for progress.

## What an agent needs

| Stage | Codevium supplies and enforces | Forge does |
|---|---|---|
| Define | Versioned objectives, requirements, decisions, dependencies, budgets and independent acceptance criteria | Interview, research, draft plans and propose changes |
| Assign | Authorized discovery, priority, scoped work, immutable baseline, permitted reads and writes, owner, lease, epoch and checkpoint | Select a model and local roles within policy, rank snippets and prepare an isolated copy |
| Change | Source bytes and history, proposal identity, composition, conflicts and repair assignments | Edit, run advisory checks, report dependencies and submit proposals |
| Verify | Isolated builds, independent verdicts, evidence bound to the composition, artifacts and signed results | Explain diagnostics, propose repairs and cite exact evidence |
| Operate | Plans, qualified provider effects, observed health, drift, recovery and audit | Draft intent, inspect outcomes and explain unresolved effects |

Serve only authorized facts through the common API and CLI. A work packet is
a bounded selection of these facts. Reuse existing reads and receipts before
admitting any new interface. Keep prompts, model selection, local search
ranking and conversation caches in Forge. Server policy limits disclosure and
spend. Local restrictions can narrow authority. Keep credentials and verifier
inputs outside model workspaces.

## Milestone evidence

- **Private pilot.** Reuse [L02–L05](../backlog/README.md#single-server-alpha)
  with an explicit assignment and verified import. [Forge 06](https://github.com/gonz0w/GoPi/milestone/12)
  owns the real-model trial, client integration and fresh-console comparison.
  Keep L06 independent. An agent demo cannot qualify the server.
- **G01 / CV-017 and CV-013.** Replace dependence on known work files with
  scoped discovery. Compare the same task, baseline, dependencies and evidence
  from two authorized clients after restart. Deny a revoked client on its next
  operation. Never grant authority from a cached index or a decision document.
- **O01 / CV-004 and CV-013.** Disconnect the UI, replace an agent, reject the
  old epoch and recover an uncertain publication by its original request.
  An unknown outcome stays unresolved. Demonstrate progress with a conforming
  client independent of Forge. Preserve the original workload and recovery gates.
- **G02, I01, D01 and O02.** Keep artifacts, secrets, infrastructure, delivery
  and restore with their [existing owners](forge-replacement.md). Expose
  evidence through authorized reads as each capability qualifies. Distinguish
  a passed build, accepted revision and observed healthy release.

[Issue contracts](../backlog/backlog.json) govern prerequisites. No Codevium
issue depends on installing Forge or choosing a model vendor.
