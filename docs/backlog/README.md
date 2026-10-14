# Execution backlog

`backlog.json` is the canonical bootstrap issue contract. GitHub holds live
discussion and progress; `github.json` maps stable IDs to published issue URLs.
Update contracts deliberately and run `python3 tools/sync-backlog.py --apply`.
The sync uses embedded markers, preserves discussion, and checks dependencies.

GitHub issue state is authoritative for live progress. An `open` bootstrap state
does not reopen completed issues during synchronization; `closed` explicitly
publishes a completed contract. [Published issue mappings](github.json) preserve
the identity-to-URL relationship for agent clients.

Research issues can begin when their prerequisite issues have qualifying evidence.
Implementation issues require their admitted milestone design. Later epics are
outcome-level placeholders and must be decomposed at their milestone start.

## Work queue

| ID | Work | Prerequisites |
|---|---|---|
| [F00](https://github.com/gonz0w/codevium/issues/1) | chore(foundation): establish repository and execution readiness | Ready |
| [R01](https://github.com/gonz0w/codevium/issues/2) | research(authority): define objective lifecycle and autonomous operating charter | Ready |
| [R02](https://github.com/gonz0w/codevium/issues/3) | research(source): compare native snapshots patches and hybrid change models | Ready |
| [R03](https://github.com/gonz0w/codevium/issues/4) | research(state): select durable metadata content and recovery boundaries | [R02](https://github.com/gonz0w/codevium/issues/3) |
| [R04](https://github.com/gonz0w/codevium/issues/5) | research(composition): define dependency invalidation and independent contracts | R01, R02 |
| [R05](https://github.com/gonz0w/codevium/issues/6) | research(execution): prove recovery fencing and ambiguous effect semantics | Ready |
| [R06](https://github.com/gonz0w/codevium/issues/7) | research(infra): design native resource planning and adapter capabilities | Ready |
| [R07](https://github.com/gonz0w/codevium/issues/8) | research(agents): define durable work protocol and deterministic agent fixtures | Ready |
| [R08](https://github.com/gonz0w/codevium/issues/9) | research(evidence): define provenance trust and evidence reuse | R01, R02 |
| [R09](https://github.com/gonz0w/codevium/issues/10) | research(runners): qualify isolation options and capability boundaries | Ready |
| [R10](https://github.com/gonz0w/codevium/issues/11) | research(testing): specify autonomous scenario failure matrix and budgets | Ready |
| [R11](https://github.com/gonz0w/codevium/issues/12) | research(fws): inventory suite conventions and actual deployment capabilities | Ready |
| [R12](https://github.com/gonz0w/codevium/issues/13) | research(console): map BSD Classic views to the autonomous control API | Ready |
| [R13](https://github.com/gonz0w/codevium/issues/14) | docs(design): admit the local kernel PRD EDD and TDD | R01, R02, R03, R04, R05, R06, R07, R08, R09, R10, R11, R12 |
| [K01](https://github.com/gonz0w/codevium/issues/15) | feat(source): implement admitted immutable revisions and workspace materialization | [R13](https://github.com/gonz0w/codevium/issues/14) |
| [K02](https://github.com/gonz0w/codevium/issues/16) | feat(execution): implement durable objectives work ownership and agent protocol | [K01](https://github.com/gonz0w/codevium/issues/15) |
| [K03](https://github.com/gonz0w/codevium/issues/17) | feat(infra): implement native plans and synthetic provider reconciliation | [K02](https://github.com/gonz0w/codevium/issues/16) |
| [K04](https://github.com/gonz0w/codevium/issues/18) | feat(evidence): implement composition validation and autonomous promotion | [K02](https://github.com/gonz0w/codevium/issues/16) |
| [K05](https://github.com/gonz0w/codevium/issues/19) | test(system): qualify the autonomous local kernel scenario | K03, K04 |
| [N01](https://github.com/gonz0w/codevium/issues/20) | epic(runners): qualify real isolated BSD execution | [K05](https://github.com/gonz0w/codevium/issues/19) |
| [D01](https://github.com/gonz0w/codevium/issues/21) | epic(fws): deliver and reconcile a service through FWS APIs | N01, R11 |
| [O01](https://github.com/gonz0w/codevium/issues/22) | epic(operations): qualify multiple hosts and unattended maintenance | [D01](https://github.com/gonz0w/codevium/issues/21) |

## Product direction coverage

[ADR 0004](../adr/0004-agent-first-software-factory.md) clarifies the public,
agent-first factory direction. Existing issue identities and dependency edges
remain stable: R07/R09 cover local/cloud participation and execution boundaries;
R10 covers provider-independent dependency failures and efficiency budgets;
R11 inventories FWS and optional lab capabilities; R13 admits the expanded
requirement/test scope. D01 qualifies the first real lab delivery without making
FWS or WAF/NAS/EdgeWall mandatory core dependencies. Future Azure/AWS adapters
require their own admitted scope and actual qualification.

## Working rules

Record issue ownership before execution. Keep findings and accepted decisions in
the repository, link their exact revisions, and update downstream assumptions
when a prerequisite changes. A closed issue is progress tracking; its evidence
and admission criteria establish whether dependent work is actually ready.
