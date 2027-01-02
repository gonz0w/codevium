# Execution backlog

`backlog.json` is the canonical bootstrap issue contract. GitHub holds live
discussion and progress; `github.json` maps stable IDs to published issue URLs.
Validate with `python3 tools/check-backlog.py`. Review live issue bodies before
publishing. The bulk `tools/sync-backlog.py --apply` command replaces bodies
and retains comments. Preserve extended work packets and appended evidence
with targeted edits when the renderer cannot reproduce them.

GitHub issue state is authoritative for live progress. An `open` bootstrap state
does not reopen completed issues during synchronization; `closed` explicitly
publishes a completed contract. [Published issue mappings](github.json) preserve
the identity-to-URL relationship for agent clients.

Research issues can begin when their prerequisite issues have qualifying evidence.
Implementation issues require their admitted milestone design. Later epics are
outcome-level placeholders and must be decomposed at their milestone start.

## Forge integration

[Client and factory ownership](../product/forge-console.md) maps the alpha
to [GoPi 06](https://github.com/gonz0w/GoPi/milestone/12). G01 owns shared
work discovery and O01 owns unattended recovery. Keep model-driven trials
in GoPi. They do not reorder the queue or reopen the alpha client issues.

## Selected assignment before full discovery

[G04 #185](https://github.com/gonz0w/codevium/issues/185) can enter design admission
after P01, B01, L02 and L04. Its M6 milestone groups the work with G01.
It can proceed alongside B02 within existing work limits.
Use one explicit assignment and the authenticated pilot operations.
Keep project knowledge and authority in Codevium.
[Forge #225](https://github.com/gonz0w/GoPi/issues/225) can display a known task now.
[Forge #219](https://github.com/gonz0w/GoPi/issues/219) needs #225 and the verified G04 contract.

G01 retains P01, B02 and G02 for full discovery and qualification.
G04 grants no production, artifact or release authority.

### M6 standards for selected work

Keep the existing queue and design admission limits. These contracts extend
selected assignments without changing G04, G01 or S01 prerequisites.

| Codevium contract | Requires | Forge consumer |
|---|---|---|
| [G05 approved versions](https://github.com/gonz0w/codevium/issues/188) | P01, B01, L02 | [#227 adoption view](https://github.com/gonz0w/GoPi/issues/227) |
| [G06 applicable rules](https://github.com/gonz0w/codevium/issues/189) | G04, G05 | [#226 bounded context](https://github.com/gonz0w/GoPi/issues/226) |
| [G07 verification plan](https://github.com/gonz0w/codevium/issues/190) | G06 | [#227 evidence view](https://github.com/gonz0w/GoPi/issues/227) |
| [G08 hygiene and handoff](https://github.com/gonz0w/codevium/issues/191) | G06 | [#228 local closeout](https://github.com/gonz0w/GoPi/issues/228) |

Any project can configure its own sources through the Codevium service.
Treat agent-temper, suite-standards and aether-standards as examples only.
Resolve stable identities separately from mutable repository metadata.
Neither product hardcodes source names, locations, layouts or defaults.
A metadata refresh cannot approve new content or extend access.

Publishers maintain their own standards. Codevium records approved versions,
resolves obligations and decides acceptance. Forge applies local safeguards
and explains the authorized results. Keep required checks and focused
regressions with each change. Reuse valid evidence. Reserve integrated
evaluation and optional tuning for [Forge #224](https://github.com/gonz0w/GoPi/issues/224)
after [#218](https://github.com/gonz0w/GoPi/issues/218).

## Work queue

Use the [canonical contracts](backlog.json) for prerequisites and acceptance.
GitHub issues hold current ownership, attempts and progress. The table gives
the order for pulling work. A parent stays open until all its gates pass.

| Order | Outcome | Entry and exit |
|---|---|---|
| Now · Private pilot | [Single-server alpha](#single-server-alpha) | Begin with [L01 #112](https://github.com/gonz0w/codevium/issues/112). End with a verified restore and a decision on one pilot project. |
| 1 · Production server | [B02 #51](https://github.com/gonz0w/codevium/issues/51) | [B03 #59](https://github.com/gonz0w/codevium/issues/59) merged in [#83](https://github.com/gonz0w/codevium/pull/83) with [recovery evidence](../implementation/production-server.md). [B02 sustained HTTP subset passed](../implementation/production-server.md#bounded-client-dispatch-and-sustained-reruns). [Leased agents passed all 60 windows](../implementation/production-server.md#leased-dispatch-recovery). [Concurrent builds and observed delivery passed locally](../implementation/production-server.md#concurrent-execution-and-governed-delivery). Qualify production scheduling, resource isolation and independent recovery. |
| 2 · M3 | [N02 #60](https://github.com/gonz0w/codevium/issues/60) in [N01 #20](https://github.com/gonz0w/codevium/issues/20), then [G02 #32](https://github.com/gonz0w/codevium/issues/32) | N02 awaits native FreeBSD qualification. Verify the [first-service budget](../implementation/worker-recovery.md) on the native worker before activation. G02 needs P01 and N01. |
| 3 · M4 | [I01 #34](https://github.com/gonz0w/codevium/issues/34) then [D01 #21](https://github.com/gonz0w/codevium/issues/21) | I01 needs P01, B02 and R11. D01 needs I01, G02, N01 and R11. |
| 4 · M5 | [O02 #35](https://github.com/gonz0w/codevium/issues/35) then [O01 #22](https://github.com/gonz0w/codevium/issues/22) | Recover and upgrade after D01 and P01, then qualify unattended operation. |
| 5 · M6 | [G01 #31](https://github.com/gonz0w/codevium/issues/31), [G03 #33](https://github.com/gonz0w/codevium/issues/33), [S01 #36](https://github.com/gonz0w/codevium/issues/36) | G01 needs P01, B02 and G02. Prove migration after G01. S01 also needs I01 and O01 before bootstrap exit. |
| Separate · M2 | [K05 #19](https://github.com/gonz0w/codevium/issues/19) | Preserve failed samples and outstanding performance gates. [ADR 0016](../adr/0016-production-server-priority.md) removes this from the production critical path. |

The [local demonstration](../implementation/local-deployment.md) covers two
agents, repair, signed acceptance and restart. The release gate remains the
[production packet](../milestones/B-production-server/README.md), including
BS-T01..10 and CV-T17. Decompose later epics against admitted designs when
selected. [F01 #58](https://github.com/gonz0w/codevium/issues/58) owns the
[contributor workflow](../engineering/agent-tasks.md).

## Single-server alpha

The owner selected [this milestone](https://github.com/gonz0w/codevium/milestone/9)
ahead of further production-scale campaigns. Build on B03 and the existing
PostgreSQL server. Target **FreeBSD amd64** for the server. Pin the release and
package versions under [ADR 0018](../adr/0018-bsd-lab-platform-profiles.md).
Use an unprivileged rc.d service and test automatic startup after reboot.
Select the worker separately. Serving projects does not require running
builds on the same host. The current Mac installer is evidence for its own profile only.
No cloud account or remote provisioning is required to start development.

| Pull order | Outcome | Ready after |
|---|---|---|
| [L01 #112](https://github.com/gonz0w/codevium/issues/112) | Install, supervise and restart a private server. Verify workstation access. | P01, B01, B03 (closed) |
| [L02 #113](https://github.com/gonz0w/codevium/issues/113) | Manage projects, grants and tasks from the CLI. | L01 |
| [L03 #114](https://github.com/gonz0w/codevium/issues/114) | Preview a pinned Git snapshot, import a copy and verify export. | L02 |
| [L04 #115](https://github.com/gonz0w/codevium/issues/115) | Complete conflicting edits with two agents, isolated builds and signed acceptance. | L03 |
| [L05 #116](https://github.com/gonz0w/codevium/issues/116) | Inspect projects, agents, diffs and receipts in an API-backed console. | L02 |
| [L06 #117](https://github.com/gonz0w/codevium/issues/117) | Rehearse installation through restore, upgrade and rollback on the selected server. | L04 and L05 |

Use one integration batch for related ready slices and the
[alpha test cadence](../testing/strategy.md#alpha-test-cadence). The console can
proceed after L02 even if import is blocked. Keep the original Git repository
authoritative. Compare the source inventory, exercise a change and export the
accepted tree to a fresh directory. A snapshot retains commit provenance only.
Full history, issue and review migration remain with G03. Stop on an unexplained
difference or failed restore. Decide on each project separately after L06.

The pilot supplies evidence to B02, G01, G03, O02 and S01. It closes none of
their broader obligations. ADR 0016 still governs the production release.

## Autonomous development research

Select these studies alongside the [roadmap decisions](../product/forge-replacement.md#research-for-autonomous-development)
they inform. The [paper index](../research/questions.md#autonomous-development)
links all ten issues. Milestones indicate intended use. Research adds no
production activation or release prerequisite.

| Work | How results feed later studies |
|---|---|
| Design and maintenance (M6) | A01 supplies a contract for A02 design comparisons. A05 extends those designs over repeated changes. A06 independently studies handoff of prior decisions. |
| Coordination (M5) | A03 supplies parallel conflict cases for A07 allocation trials under B01 limits. |
| Delivery and operations (M4–M5) | A09 supplies the independent behavior check for A04 repairs. A08 runs those repairs under overlapping faults. |
| Factory comparison (M6) | A10 uses A05 and A08 failures with A06 evidence links to evaluate an improvement on held-out work. |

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
outcomes at M6. G04 (#185) covers the selected assignment under G01.

K03 native infrastructure and K04 governed validation are implemented as coherent
capabilities; K05 retains its own qualification gates. P01 adds no M2
prerequisite or runtime scope. N01/G02 provide real execution and delivery inputs;
I01/D01 integrate real services; O02/O01 establish recoverable operations. G01/G03
complete native project adoption before S01 proves bootstrap independence. Later
epics require just-in-time designs; group related work into working capability
PRs rather than creating a PR for every issue. A roadmap issue closing does not
establish implementation or provider support.

[The Scion review](../research/2026-10-15-scion.md) adds query, immutable-object
reuse and publication-cost criteria to existing G01/N01/S01 contracts. It adds
no epic, dependency, M2 workload or new runtime admission. New optimization work must preserve exact acceptance and prove useful outcomes.

## Working rules

Record issue ownership before execution. Keep findings and accepted decisions in
the repository, link their exact revisions, and update downstream assumptions
when a prerequisite changes. A closed issue is progress tracking; its evidence
and admission criteria establish whether dependent work is actually ready.

B01 transaction/content/claim research is recorded in the
[PostgreSQL evidence batch](../research/production-server/README.md). The
[production packet](../milestones/B-production-server/README.md) is admitted for
implementation under [ADR 0017](../adr/0017-production-server-contracts.md).

## Reviewed non-HTTP Go projects

[Integration request #154](https://github.com/gonz0w/codevium/issues/154)
maps to [N03 #155](https://github.com/gonz0w/codevium/issues/155) under N01.
[ADR 0020](../adr/0020-reviewed-go-tests.md) limits this increment to one
reviewed local Go revision. G02 still owns release custody. The local profile
does not qualify N02 or change the production queue.

## Application lifecycle studies

Carry the [operating model](../architecture/infrastructure.md#operating-a-delivered-application)
into milestone design review. These planning requests leave the canonical
contracts and current execution order unchanged.

- **M4** — I01 [#34](https://github.com/gonz0w/codevium/issues/34) and D01
  [#21](https://github.com/gonz0w/codevium/issues/21) should trace two releases
  of one revision through resource replacement and rollback. Compare A09
  [behavior evidence](https://github.com/gonz0w/codevium/issues/91) with
  delivery receipts. Exercise lost replies and missing markers.
- **M5** — For O01 [#22](https://github.com/gonz0w/codevium/issues/22),
  extend [regression](https://github.com/gonz0w/codevium/issues/92) and
  [overlap](https://github.com/gonz0w/codevium/issues/93) studies with missed
  incident revisions and restart after dispatch. Drop the final hint on
  an idle connection and crash after checkpointing before dispatch. Verify
  bounded catch-up and recovery of the pending work. Reconcile the
  [policy exercise](https://github.com/gonz0w/codevium/issues/175) and
  [optimization study](https://github.com/gonz0w/codevium/issues/174)
  with the canonical backlog before admission. Require one investigation
  per eligible transition, no unauthorized effects and a no-change baseline.

## Suite service reuse

At milestone entry, check existing Suite services and planned capabilities before
building a parallel implementation. Prefer qualified reuse. Record any gap, local
fallback and recovery test in the owning issue. Preserve standalone operation and
all native gates.

- [#34](https://github.com/gonz0w/codevium/issues/34) Prefer existing provider capabilities before adding infrastructure controllers. Codevium owns service intent, approvals and receipts. Aervium owns delegated stack children. Reconcile lost results without creating a second writer.
- [#21](https://github.com/gonz0w/codevium/issues/21) Use qualified Aervium (FWS) APIs for the first cloud adapter. Prefer Forge for isolated work and Horvium for protected exports when admitted. Preserve provider neutrality and independent recovery. No direct edits to delegated resources or custom AWS client requirement.

## Optional agent tools

At B02 review the [MCP adapter boundary](../architecture/baseline.md#optional-mcp-adapter)
against the direct API. Compare a scoped read and receipt lookup from two
clients across reconnect, revocation and wrong-project access. At I01/D01
consider a typed preview only after the underlying operation is qualified.
Prove stale intent cannot publish or initiate delivery. Separate admission
is required for effects. This study adds no milestone dependency. A2A is deferred.
