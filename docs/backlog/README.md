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

Current priority under [ADR 0016](../adr/0016-production-server-priority.md):
B01 admits the PostgreSQL production server and first-release capacity contract;
B02 implements and qualifies it in the same integration outcome. Their published issues are #50 and #51. B01 is admitted under ADR 0017; B02 is implementing the [first read API](../implementation/production-server.md);
its full source/work/worker and production qualification scope stays open. K05 stays open with
its evidence intact, but no longer blocks production work. Earlier queue wording
that says K05 is next is superseded by this priority.

| ID | Work | Prerequisites |
|---|---|---|
| [B01](https://github.com/gonz0w/codevium/issues/50) | research(server): admit the production PostgreSQL server and capacity contract | Ready; owner-authorized ADR 0016 |
| [B02](https://github.com/gonz0w/codevium/issues/51) | feat(server): deliver and qualify the admitted multi-project production server | [B01](https://github.com/gonz0w/codevium/issues/50) |
| [F00](https://github.com/gonz0w/codevium/issues/1) | chore(foundation): establish repository and execution readiness | Ready |
| [R01](https://github.com/gonz0w/codevium/issues/2) | research(authority): define objective lifecycle and autonomous operating charter | Ready |
| [R02](https://github.com/gonz0w/codevium/issues/3) | research(source): compare native snapshots patches and hybrid change models | Ready |
| [R03](https://github.com/gonz0w/codevium/issues/4) | research(state): select durable metadata content and recovery boundaries | [R02](https://github.com/gonz0w/codevium/issues/3) |
| [R04](https://github.com/gonz0w/codevium/issues/5) | research(composition): define dependency invalidation and independent contracts | [R01](https://github.com/gonz0w/codevium/issues/2), [R02](https://github.com/gonz0w/codevium/issues/3) |
| [R05](https://github.com/gonz0w/codevium/issues/6) | research(execution): prove recovery fencing and ambiguous effect semantics | Ready |
| [R06](https://github.com/gonz0w/codevium/issues/7) | research(infra): design native resource planning and adapter capabilities | Ready |
| [R07](https://github.com/gonz0w/codevium/issues/8) | research(agents): define durable work protocol and deterministic agent fixtures | Ready |
| [R08](https://github.com/gonz0w/codevium/issues/9) | research(evidence): define provenance trust and evidence reuse | [R01](https://github.com/gonz0w/codevium/issues/2), [R02](https://github.com/gonz0w/codevium/issues/3) |
| [R09](https://github.com/gonz0w/codevium/issues/10) | research(runners): qualify isolation options and capability boundaries | Ready |
| [R10](https://github.com/gonz0w/codevium/issues/11) | research(testing): specify autonomous scenario failure matrix and budgets | Ready |
| [R11](https://github.com/gonz0w/codevium/issues/12) | research(fws): inventory suite conventions and actual deployment capabilities | Ready |
| [R12](https://github.com/gonz0w/codevium/issues/13) | research(console): map BSD Classic views to the autonomous control API | Ready |
| [R13](https://github.com/gonz0w/codevium/issues/14) | docs(design): admit the local kernel PRD EDD and TDD | [R01](https://github.com/gonz0w/codevium/issues/2), [R02](https://github.com/gonz0w/codevium/issues/3), [R03](https://github.com/gonz0w/codevium/issues/4), [R04](https://github.com/gonz0w/codevium/issues/5), [R05](https://github.com/gonz0w/codevium/issues/6), [R06](https://github.com/gonz0w/codevium/issues/7), [R07](https://github.com/gonz0w/codevium/issues/8), [R08](https://github.com/gonz0w/codevium/issues/9), [R09](https://github.com/gonz0w/codevium/issues/10), [R10](https://github.com/gonz0w/codevium/issues/11), [R11](https://github.com/gonz0w/codevium/issues/12), [R12](https://github.com/gonz0w/codevium/issues/13) |
| [K01](https://github.com/gonz0w/codevium/issues/15) | feat(source): implement admitted immutable revisions and workspace materialization | [R13](https://github.com/gonz0w/codevium/issues/14) |
| [K02](https://github.com/gonz0w/codevium/issues/16) | feat(execution): implement durable objectives work ownership and agent protocol | [K01](https://github.com/gonz0w/codevium/issues/15) |
| [K03](https://github.com/gonz0w/codevium/issues/17) | feat(infra): implement native plans and synthetic provider reconciliation | [K02](https://github.com/gonz0w/codevium/issues/16) |
| [K04](https://github.com/gonz0w/codevium/issues/18) | feat(evidence): implement composition validation and autonomous promotion | [K02](https://github.com/gonz0w/codevium/issues/16), [K03](https://github.com/gonz0w/codevium/issues/17) |
| [K05](https://github.com/gonz0w/codevium/issues/19) | test(system): qualify the autonomous local kernel scenario | [K03](https://github.com/gonz0w/codevium/issues/17), [K04](https://github.com/gonz0w/codevium/issues/18) |
| [N01](https://github.com/gonz0w/codevium/issues/20) | epic(runners): qualify real isolated BSD execution | [B01](https://github.com/gonz0w/codevium/issues/50) |
| [D01](https://github.com/gonz0w/codevium/issues/21) | epic(fws): deliver and reconcile a service through FWS APIs | [N01](https://github.com/gonz0w/codevium/issues/20), [R11](https://github.com/gonz0w/codevium/issues/12), [G02](https://github.com/gonz0w/codevium/issues/32), [I01](https://github.com/gonz0w/codevium/issues/34) |
| [O01](https://github.com/gonz0w/codevium/issues/22) | epic(operations): qualify multiple hosts and unattended maintenance | [D01](https://github.com/gonz0w/codevium/issues/21), [O02](https://github.com/gonz0w/codevium/issues/35) |
| [P01](https://github.com/gonz0w/codevium/issues/30) | docs(product): define forge replacement coverage and bootstrap exit gates | [R13](https://github.com/gonz0w/codevium/issues/14) |
| [G01](https://github.com/gonz0w/codevium/issues/31) | epic(forge): implement projects work documents and authorized discovery | [P01](https://github.com/gonz0w/codevium/issues/30), B02, [G02](https://github.com/gonz0w/codevium/issues/32) |
| [G02](https://github.com/gonz0w/codevium/issues/32) | epic(delivery): implement artifacts releases and scoped execution secrets | [P01](https://github.com/gonz0w/codevium/issues/30), [N01](https://github.com/gonz0w/codevium/issues/20) |
| [G03](https://github.com/gonz0w/codevium/issues/33) | epic(migration): import existing projects and export portable native history | [P01](https://github.com/gonz0w/codevium/issues/30), B02, [G01](https://github.com/gonz0w/codevium/issues/31), [G02](https://github.com/gonz0w/codevium/issues/32) |
| [I01](https://github.com/gonz0w/codevium/issues/34) | epic(infra): deliver services from concise native resource declarations | [P01](https://github.com/gonz0w/codevium/issues/30), B02, [R11](https://github.com/gonz0w/codevium/issues/12) |
| [O02](https://github.com/gonz0w/codevium/issues/35) | epic(operations): implement independent recovery upgrades and retention | [P01](https://github.com/gonz0w/codevium/issues/30), [D01](https://github.com/gonz0w/codevium/issues/21) |
| [S01](https://github.com/gonz0w/codevium/issues/36) | epic(factory): qualify self-hosted forge replacement and comparative outcomes | B02, [G01](https://github.com/gonz0w/codevium/issues/31), [G02](https://github.com/gonz0w/codevium/issues/32), [G03](https://github.com/gonz0w/codevium/issues/33), [I01](https://github.com/gonz0w/codevium/issues/34), [O01](https://github.com/gonz0w/codevium/issues/22) |

## Product direction coverage

[ADR 0004](../adr/0004-agent-first-software-factory.md) clarifies the public,
agent-first factory direction. Existing issue identities and dependency edges
remain stable: R07/R09 cover local/cloud participation and execution boundaries;
R10 covers provider-independent dependency failures and efficiency budgets;
R11 inventories FWS and optional lab capabilities; R13 admits the expanded
requirement/test scope. D01 qualifies the first real lab delivery without making
FWS or WAF/NAS/EdgeWall mandatory core dependencies. Future Azure/AWS adapters
require their own admitted scope and actual qualification.

## Native forge replacement

[The replacement roadmap](../product/forge-replacement.md) maps CV-017–CV-023
to the complete product rather than treating the kernel as a finished forge.
P01 (#30) records that contract. G01 (#31) owns projects/work/docs; G02 (#32)
owns artifacts/releases/secrets; G03 (#33) owns adoption and portable history;
I01 (#34) owns concise service declarations; O02 (#35) owns independent
recovery/upgrades/retention; S01 (#36) qualifies self-hosting and comparative
outcomes at M6. All seven contracts are published with stable issue markers.

K03 native infrastructure and K04 governed validation are implemented as coherent
capabilities; K05 integrated qualification is next. P01 adds no M2
prerequisite or runtime scope. N01/G02 provide real execution and delivery inputs;
I01/D01 integrate real services; O02/O01 establish recoverable operations. G01/G03
complete native project adoption before S01 proves bootstrap independence. Later
epics require just-in-time designs; group related work into working capability
PRs rather than creating a PR for every issue. A roadmap issue closing does not
establish implementation or provider support.

[The Scion review](../research/2026-10-15-scion.md) adds query, immutable-object
reuse and publication-cost criteria to existing G01/N01/S01 contracts. It adds
no epic, dependency, M2 workload or new runtime admission. K05 remains next;
new optimization work must preserve exact acceptance and prove useful outcomes.

## Working rules

Record issue ownership before execution. Keep findings and accepted decisions in
the repository, link their exact revisions, and update downstream assumptions
when a prerequisite changes. A closed issue is progress tracking; its evidence
and admission criteria establish whether dependent work is actually ready.

B01 transaction/content/claim research is recorded in the
[PostgreSQL evidence batch](../research/production-server/README.md). The
[production packet](../milestones/B-production-server/README.md) is admitted for
implementation under [ADR 0017](../adr/0017-production-server-contracts.md). B01/B02 stay on the same
integration branch; no merge checkpoint is requested for the experiment.
