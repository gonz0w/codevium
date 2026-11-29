# Starting research and execution

## Current execution priority

Start with B01/B02 in [the canonical backlog](docs/backlog/backlog.json), under
[ADR 0016](docs/adr/0016-production-server-priority.md). The owner's first-release
requirement is production operation for thousands of active agents across hundreds
of repositories. PostgreSQL is the server metadata direction. The [production packet](docs/milestones/B-production-server/admission.md) is admitted
for implementation under ADR 0017 from bounded actual PostgreSQL/security-recovery
evidence. Continue B02 implementation and qualification on the same integration
branch/PR. [The source content API](docs/implementation/production-server.md) is implemented
and tested with actual PostgreSQL TLS and independent API processes. Binary
publication and durable actor/action-scoped receipts have actual COMMIT-loss/
API-death recovery tests. The local PR54 assembly reconciles DB-time heartbeat
renewal with strict content/revision/heartbeat receipt validation and fresh
charter checks on replay. Existing native reports qualify only their recorded
inputs; the assembled source still needs actual PostgreSQL/platform checks.
The [first-work workflow](docs/milestones/B-production-server/first-workflow.md)
connects atomic creation, claim, checkpoint, private publication and retrieval in
staged PostgreSQL source. Its public activation and actual database/mTLS/restart
qualification, workers and full BS-T01..10/CV-T17 remain open. K05 completion
is not a prerequisite. Preserve existing checks and evidence; avoid further local
fixture optimization as a substitute for the required server. The sequence below
describes the earlier local milestone and is subordinate to this priority.

## First usable deployment

[Install and use Codevium locally](docs/implementation/local-deployment.md)
describes the first B02 deployment. The maintained installer, server and
client initialize PostgreSQL, start Codevium, and onboard a Go repository.

The first-use check is a complete workflow through the documented API or
CLI. Two agents claim separate tasks against one baseline, publish their
proposals, and reach an accepted revision after build, validation, and
repair if needed. The accepted revision and its receipt must remain
readable after a normal restart.

The [retained recovery evidence](docs/milestones/B-production-server/two-agent-acceptance.md)
belongs to the qualification backlog. Defer physical host fencing and the
associated host-loss reruns until there is a deployed product to test.
Continue ordinary installation checks and workflow smoke tests as part of
getting the first deployment usable.

Codevium's first objective is to establish an executable contract for autonomous
software and infrastructure work. R01–R12 research is merged and R13 admits the bounded
[M2 design packet](docs/milestones/M2-local-kernel/README.md) in the current candidate.
K01 adds the first runtime capability: [native source storage and CLI](docs/implementation/source-store.md).
K02 adds [authenticated agents and durable work](docs/implementation/agent-work.md).
K03 adds [native infrastructure and synthetic recovery](docs/implementation/infrastructure.md).
K04 adds [governed builds, independent evidence and autonomous promotion](docs/implementation/validation.md).
K05 adds [observed delivery, drift repair and retirement](docs/implementation/delivery.md);
its complete integrated failure/workload/resource qualification remains open.

The [forge replacement roadmap](docs/product/forge-replacement.md) extends that
kernel into projects/work/docs, native execution/artifacts/releases/secrets,
service declarations, migration, operations and self-hosting. P01 records scope;
the later epics do not block K03/K04 or enlarge the admitted M2 design. Execute
capability-sized batches, not a separate PR for every issue.

## First work

1. Read [AGENTS.md](AGENTS.md), [the vision](docs/product/vision.md), and
   [the architecture baseline](docs/architecture/baseline.md).
2. Open [the backlog](docs/backlog/README.md). The current
   [kernel contract batch](docs/research/kernel-contracts/README.md) completed R01,
   R02, R05 and R06 in PR 23. The current
   [state/composition batch](docs/research/state-composition/README.md) covers
   R03/R04/R07/R08, merged in PR 25. The
   [qualification batch](docs/research/qualification/README.md) covers R09–R12
   merged in PR 26. R13's [native admission](docs/research/admission/README.md)
   resolves the remaining choices. Read the [M2 packet](docs/milestones/M2-local-kernel/README.md)
   and the [source](docs/implementation/source-store.md) /
   [work](docs/implementation/agent-work.md) /
   [infrastructure](docs/implementation/infrastructure.md) implementation guides, then execute
   the remaining K05 qualification matrix with its admitted gates. K04 binds its
   verified artifact and accepted source to K03 plan/intent in one transaction;
   controller `step` then drives committed effects outside the SQL transaction.
3. Claim a coherent issue or related batch in GitHub. Record the candidate
   revision, experiment scope, resource budget, and intended output before a spike.
4. Follow the [research protocol](docs/process/research.md). Store reusable
   findings and sanitized evidence in `docs/research/`; put disposable code and
   outputs under ignored `.tools/spikes/<issue-id>/`.
5. Keep related research, implementation, tests and documentation on one active
   integration branch/PR through the batch's working outcome. Continue ready
   dependent issues without stopping for intermediate merges. Complete the
   batch's acceptance criteria, update traceability and dependent documents,
   then run `make verify` for the assembled candidate. Use signed,
   DCO-signed-off commits and group related pushes.

## First decisions

- R01 defines authority, lifecycle states, and machine-checkable outcomes.
- R02 and R03 select source representation and durable state boundaries.
- R05 establishes execution recovery, fencing, and ambiguous-effect handling.
- R06 establishes native infrastructure resource and plan semantics.
- R13 combines the evidence into an M2 PRD, EDD, and TDD with a named decision
  for each prerequisite. It cannot pass by treating untested assumptions as facts.

## Current bootstrap operations

```sh
make tools
make verify
python3 tools/sync-backlog.py --apply
python3 tools/local-runner.py status
```

Backlog publication requires authenticated `gh` access. The sync is idempotent:
stable issue markers identify existing issues. It does not open new copies on
each run or rewrite discussion history.

## Scope of this checkout

The current repository owns a public, agent-first software factory; see
[ADR 0004](docs/adr/0004-agent-first-software-factory.md). Local and cloud agents
use the factory; the core must be independent of lab paths and named providers.
FWS is the first real lab target. WAF, NAS and EdgeWall are optional dependency
examples, while Azure, AWS and other providers may integrate through qualified
adapters. Sibling repositories are reference inputs and future integration
targets; do not change their APIs or infrastructure as part of a Codevium issue.
Actual provisioning requires an admitted adapter and available capabilities.
Simulator results do not establish real provider or agent-hosting support.
