# Native forge replacement roadmap

Status: product scope and qualification gates. This roadmap extends the public
factory direction; it does not admit new runtime behavior or enlarge the bounded
M2 design. Later capabilities require their own just-in-time PRD/EDD/TDD.

Codevium is intended to replace GitHub, Gitea, Forgejo or GitLab as the source and
work system for its supported projects, including native CI/CD and infrastructure
management. Its authoritative lifecycle is:

`objective -> candidate composition -> independent evidence -> artifact -> resource plan -> observed release -> repair`

Agents use one durable machine contract across that lifecycle. Native operation
must not require Git, an external forge, an Actions/workflow service,
Terraform/OpenTofu or Argo. Optional imports, exports and compatibility adapters
do not become authoritative state. Owners set standing authority, acceptance and
budgets; normal delivery does not introduce a per-change human approval stage.

## First supported project class

The first replacement target is Codevium itself and a representative agent-built
Go service, with actual supported execution platforms and qualified FWS delivery
operations recorded in the release. Required storage/network operations must be
available and independently qualified; planned sibling APIs do not count.

The minimum product includes project membership and scoped work, native source
and history, versioned project documentation and decisions, authorized discovery,
governed builds/tests, reusable execution definitions, artifacts and releases,
scoped execution secrets, native service/resource lifecycles, and operational
recovery. The API/CLI must support the whole lifecycle. The optional console uses
Go, HTML, HTMX and suite CSS through that same authority boundary.

Initial qualification does not promise every language, Git construct, registry
format, cloud, social feature or enterprise identity integration. Namespace and
tenant boundaries, import losses, supported artifact formats and provider coverage
must be explicit. Unsupported capabilities produce an honest blocked result.

## Requirement ownership and evidence gates

CV-001–CV-016 remain the source, authority, execution and lifecycle foundations in
the [vision](vision.md). The additional requirements make product completeness
and bootstrap independence explicit.

| Requirement | Owning issue | Qualification gate |
|---|---|---|
| CV-017 Projects, scoped work, documents and discovery | G01 | Two projects with authorized source/work/document/history APIs; negative isolation and revocation tests, including integrated artifact access. |
| CV-018 Artifacts, releases, execution definitions and scoped secrets | G02, N01 | Native build-to-release evidence, pinned execution inputs, artifact access/retention, credential rotation and secret/cache isolation on actual runners. |
| CV-019 Project adoption and portable native history | G03 | Import real projects with declared losses; native continuation without Git/forge; integrity-checked clean-host export restore and resource reconciliation. |
| CV-020 Concise native service declarations | I01, D01 | One declaration reaches a healthy service through typed plans; qualify import, drift, lost results, replacement, partial failure and retirement for actual operations. |
| CV-021 Independent operational recovery | O02, O01 | Clean-host recovery independent of managed services, safe upgrade/retention/quotas, current revocation and provider reconciliation within declared budgets. |
| CV-022 Native forge bootstrap exit | S01 | Codevium changes and releases itself and the representative service with external forge/Git/CI/IaC runtimes unavailable to the native run. |
| CV-023 Measured replacement advantage | S01 | Repeated equivalent-outcome trials against an existing toolchain, frozen thresholds, complete failures/costs/interventions and reported limitations. |

P01 owns this scope, traceability and roadmap publication. Its completion is a
planning result; implementation and qualification issues remain separate gates.

## Execution sequence

[ADR 0016](../adr/0016-production-server-priority.md) supersedes the ordering below:
B01 production architecture/admission and B02 implementation/qualification are
the production baseline. The [single-server alpha](../backlog/README.md#single-server-alpha)
comes first for private use. CV-024/CV-T17 make high-volume multi-project
operation a first-release requirement. N01/G01/G03/I01 no longer wait for K05;
their canonical dependencies now consume B01/B02. Preserve K05's open gates and
historical evidence. This change reprioritizes work without claiming a completed
forge, qualified runners or real providers.

[G04](../backlog/README.md#selected-assignment-before-full-discovery) can serve
one selected assignment before B02 and G02 qualification after its own design admission.
G01 retains the full CV-017 gate, including integrated artifact access.
G02 retains CV-018. B02 retains BS-T01 through BS-T10 and CV-T17.

1. Complete K03 native plans/effects, K04 independent acceptance and K05 integrated
   local qualification. P01 does not block or expand their admitted scope.
2. Qualify N01 real isolated runners, then G02 artifacts/releases/secrets. Extend
   the proven planner through I01 service declarations and integrate D01 real FWS
   delivery. These capabilities reuse exact source/evidence identities.
3. Develop G01 project/work/document discovery and G03 migration against the
   qualified native lifecycle. Implement O02 independent recovery/upgrade/retention;
   O01 qualifies its multi-host and unattended behavior.
4. Qualify S01 native self-hosting and comparison at M6. A simulator demonstration,
   GitHub mirror, source acceptance or successful build cannot substitute for the
   healthy deployed outcome and independent recovery gates.

These are dependency gates, not a requirement to serialize unrelated work or
open a PR per issue. Batch related designs, implementation and evidence around
working capabilities. Keep future epics at outcome level until their evidence
supports a detailed design.

## Research for autonomous development

Use the [research questions](../research/questions.md#autonomous-development)
when preparing each design or qualification plan. The milestone identifies
where a result can help. Only the prerequisites in the
[canonical backlog](../backlog/backlog.json) block a study. A study can
recommend keeping the existing approach. None changes an admitted release gate.

| Roadmap decision | Research input | Evidence to compare |
|---|---|---|
| G01 objective and decision history | A01, A02, A06 | Can a successor trace a requirement to its authority, reproduce a design choice and discard outdated advice? |
| B02 coordination and O01 multi-host work | A03, A07 | At equal budgets, do notices or adaptive allocation reduce the cost of accepted compositions without sacrificing fairness? |
| G02 release evidence, I01 plans and D01 delivery | A09 | Can an independent check reject a ready service that violates its behavioral contract? |
| O01 unattended repair | A04, A08 | Does a repaired release stay healthy during overlapping faults, including after worker replacement? |
| S01 comparative proof | A02, A05, A10 | Does a design or process improvement still help on later changes and unseen failures after charging for maintenance? |

Use the [session service](proving-scenario.md) to connect the studies. An
expiry rule can guide a cache design, expose a conflicting edit, catch a broken
deployment and become a regression case for future repairs. Keep independent
checks at each step. Reuse the scenario without making all ten studies a
single prerequisite chain.

## Bootstrap exit scenario

Starting from an independently stored recovery bundle, create or restore a native
Codevium project, discover an objective, coordinate concurrent changes, catch and
repair a semantic composition conflict, build and independently validate the exact
artifact, and release through the qualified FWS service/resource plan. Verify
health and continued bounded repair. The optional legacy mirror is disconnected
throughout this run.

Replace an agent, interrupt a runner, lose a provider response after success and
introduce drift. Preserve ownership, reject stale effects, reconcile unknown
results before retry, and record incomplete delivery/cleanup honestly. Recover
the authority and required artifacts without depending on a healthy instance of
the managed deployment. Source export or backup must not restore private keys or
revive revoked execution authority.

Codevium must be able to release its next version through this path. The admitted
qualification names the exact trusted initial bundle, independent storage,
toolchain, allowed provider APIs, networking and credentials. Bootstrap
independence does not imply no OS/compiler/provider dependencies. A real model
client and its version/permissions must be recorded before claiming actual-agent
autonomy; deterministic fixture clients establish only their declared coverage.

## Comparative proof

S01 must admit a comparison protocol before running trials. Select and pin a
representative existing forge/CI/IaC deployment stack capable of the same outcome;
it may automate approvals and recovery. Freeze functional requirements,
independent acceptance, initial state, failure schedule, authority, resource
budgets, model/tool versions, trial count and success thresholds. Choose thresholds
from the qualified workload rather than deciding them after seeing results.

Measure time to the verified healthy outcome, authored configuration and setup,
compute/storage cost, agent coordination and repair effort, human interventions,
recovery time, leaked resources and accepted stale effects. Include failed and
blocked trials, maintenance/setup costs and incomplete cleanup. Separate initial
adoption from steady-state work and publish exact native platform/provider scope.
Never infer production scale or superiority from a successful local fixture.

The architectural hypothesis is that a shared authoritative lifecycle reduces
coordination and recovery overhead. Current K01/K02 evidence covers bounded native
source, authenticated deterministic clients, durable work and restart recovery.
It does not establish production CI/CD, provider delivery, complete forge support
or an advantage over established products. S01 records results even if the
hypothesis fails and identifies the next measured constraint.
