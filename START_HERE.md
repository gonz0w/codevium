# Starting research and execution

## Current execution priority

Start with [L01 #112](https://github.com/gonz0w/codevium/issues/112) in the
[single-server alpha](docs/backlog/README.md#single-server-alpha).
Build on the installed Go workflow. First pin the FreeBSD amd64 server release and
the separate worker profile and admit the bounded design. Keep Git authoritative during the trial.
Use [focused checks while coding](docs/testing/strategy.md#alpha-test-cadence)
and run the integrated rehearsal on the assembled milestone candidate.

## Production qualification backlog

The TLS and in-flight recovery tests merged in [#108](https://github.com/gonz0w/codevium/pull/108).
The following qualification work remains separate from the private pilot.

[B02 #51](https://github.com/gonz0w/codevium/issues/51) retains the
[production server tests](docs/milestones/B-production-server/TDD.md).
[B03 #59](https://github.com/gonz0w/codevium/issues/59) merged in
[#83](https://github.com/gonz0w/codevium/pull/83). Build on the
[publication and recovery evidence](docs/implementation/production-server.md)
and the [worker, restore and HTTP results](docs/implementation/production-server.md#worker-turns-local-restore-and-http-load).
The [bounded-client HTTP subset](docs/implementation/production-server.md#bounded-client-dispatch-and-sustained-reruns)
passed. The [leased-agent rerun](docs/implementation/production-server.md#leased-dispatch-recovery)
verified all 990,000 responses and passed all 60 windows after a dispatch
queue fix. The [combined local run](docs/implementation/production-server.md#concurrent-execution-and-governed-delivery)
added 1,800 real builds, signed acceptance, synthetic delivery and contention.
Two [saturation runs](docs/implementation/production-server.md#worker-fairness-and-recovery-during-drain)
each drained 400 jobs across 200 projects in under 92 seconds, including a
worker loss and API restart. Two [fault runs](docs/implementation/production-server.md#compiler-and-database-loss-during-drain)
also exercised live compiler interruption and PostgreSQL loss. A delayed
reply reproduced the TLS symptom. The original outcome remains unknown.
See [claim recovery](docs/implementation/production-server.md#resolving-claims-before-dispatch)
for the pre-dispatch boundary. The [live routing check](docs/implementation/production-server.md#live-routing-after-api-loss)
covered two client losses and API replacement under load. Both live APIs
[reproduced all 120 write receipts](docs/implementation/production-server.md#receipt-continuity-across-api-loss),
including 48 from the killed process. The [snapshot check](docs/implementation/production-server.md#client-acknowledgments-at-the-snapshot-boundary)
matched all 40 earlier scheduled acknowledgments. The [content check](docs/implementation/production-server.md#restored-content-and-quota-charges)
verified restored charges for 10 new blobs and live charges for all 90.
The [replay check](docs/implementation/production-server.md#replay-after-api-replacement)
verified all 120 keys through both live APIs after replacement. Both APIs enforced
[project revocation](docs/implementation/production-server.md#project-revocation-after-api-replacement)
on existing connections. [In-flight replays](docs/implementation/production-server.md#in-flight-replay-during-project-revocation)
on both APIs waited for the membership decision and succeeded only after
rollback. In the follow-up trial, two fresh uploads waited alongside
both replays. Committing the revocation denied all four requests and left
only the membership change. In a [separate trial](docs/implementation/production-server.md#independent-progress-during-the-membership-wait),
project B committed in 5.725 ms while all four project A requests waited.
With identical PUTs staged on both APIs, project B then received one
fresh reply and one exact replay in 7.807 ms while the same four sessions
waited. In the mixed retry trial, both APIs replayed the new receipt and
rejected changed bytes under the same key. All 34 tables matched and the
duplicate added no charge. In [three certificate expiry trials](docs/implementation/production-server.md#blocked-publication-and-replay),
the client leaf, intermediate and root expired separately while both APIs
waited on membership. Both warm connections returned 401 and all 34 tables
matched in each trial. In three further trials, valid uploads reached the
quota lock before the certificate expired. Both APIs returned 409 after
expiry and all 34 tables again matched. In the [receipt trials](docs/implementation/production-server.md#blocked-publication-and-replay),
both APIs returned 403 for historical replays and for committed and unknown
receipt lookups when the certificate expired during the database wait.
Both APIs also returned 403 for existing and missing content and project
discovery across each of the three certificate expirations. All 34 tables
matched after each trial.
With the certificate chain still valid, both APIs denied twelve blocked
requests across project charter expiry. Fresh discovery then returned
authenticated empty pages on both APIs.
Both APIs also denied blocked empty pages after certificate expiry and
blocked one-project pages when either the returned project or the next
project lost authority. Fresh requests showed only the remaining project.
With the same heartbeat key in two projects, B committed while A waited.
After A’s stale rejection and a fresh fixture lease, both APIs replayed
each project’s own receipt. Revoking A’s heartbeat permission denied A’s
lookups and replays on both APIs while B retained its original response.
Restoring access recovered both original receipts. During a
[pending revocation](docs/implementation/production-server.md#heartbeat-requests-during-revocation),
the four waiting requests returned A’s original responses after rollback
and exact denials after commit. B’s lookups and replays succeeded during
both waits. For [fresh renewals](docs/implementation/production-server.md#fresh-heartbeat-renewals-during-revocation),
commit denied both requests without a receipt. Rollback allowed one
renewal and an exact replay. See the [heartbeat trial](docs/implementation/production-server.md#same-key-heartbeats-across-projects).

One scheduled replay had no HTTP status on the
first run. The retry passed and the original cause remains unknown. Independent
restore and sustained capacity remain open under
[ADR 0016](docs/adr/0016-production-server-priority.md).

[N02 #60](https://github.com/gonz0w/codevium/issues/60) stays open under
[N01 #20](https://github.com/gonz0w/codevium/issues/20) for native FreeBSD
qualification. Read the [worker recovery map](docs/implementation/worker-recovery.md)
before selecting native inputs. The [worker packet](docs/milestones/N01-go-worker/PRD.md)
admits source work. The 6 MiB first-service budget covers planning only.

Follow the [release queue](docs/backlog/README.md#work-queue) for worker and
delivery dependencies. Neither the local demonstration nor the staged results
establish the multi-project capacity and recovery targets in BS-T01..10/CV-T17.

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
   [infrastructure](docs/implementation/infrastructure.md) implementation guides for the earlier
   kernel work. K05 remains separate from production delivery. K04 binds its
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
