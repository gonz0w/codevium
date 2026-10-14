# Local kernel contract boundaries

Status: Accepted as bounded M2 design input. Date: October 14, 2026.
Actor: Codevium research agent under the owner's instruction to begin execution
and bundle related research. Issues: R01, R02, R05, R06.
Evidence: [findings](../research/kernel-contracts/findings.md),
[executable fixtures](../research/kernel-contracts/experiments/README.md), and
[the input-bound result record](../research/kernel-contracts/results.json).

## Context

Source identity, authority, worker recovery and resource lifecycle share one
question: which exact change/effect can advance under current evidence and
ownership? Selecting them together gives the remaining research a coherent
boundary and avoids separate planning-only PRs.

## Decision

Use canonical source manifests with content-addressed blobs and stable change
identities whose immutable revisions include causal dependencies. Begin with
whole-path preimage edits and explicit conflicts. Defer patch algebra and
fine-grained semantic integration until a measured workload requires them.

Use an explicit persisted operation state machine for the single-authority M2
proof. Keep intent, attempts, provider outcome and accepted receipt distinct.
Require provider-qualified replay/reconciliation and document external fencing
limitations. Leases and epochs control work ownership; they do not cancel an
already in-flight provider request.

Model infrastructure natively as typed desired resources, observations, stable
provider bindings, capability descriptions and immutable plans. Version unknown
and secret-reference values explicitly. Preserve replacement and cleanup records
across interruption. An arbitrary program is not the declaration contract.

Enforce scoped charters and exact effect reservations at dispatch. Recheck current
authority and relevant preconditions before effects. Governing contract/policy
changes require capabilities separate from ordinary coding authority. Autonomous
normal and repair paths do not require a human approval event.

## Alternatives

The findings compare inline snapshots, path edits and patch algebra; explicit
operation state and Temporal-style workflows; and typed data, a constrained
language and arbitrary SDK programs. The chosen scope minimizes new semantics
and operational dependencies while retaining the required failure boundaries.
No external engine was benchmarked or adopted by this decision.

## Consequences

R03 must select metadata/content storage with transactional authority and recovery.
R04 must specify composition/invalidation and independent acceptance. R07 and R08
must bind authenticated protocol messages and evidence to these identities.
R09–R12 retain their platform/provider/workload/UI research scope. R13 must admit
the full M2 PRD/EDD/TDD before production implementation begins.

The follow-up bounded storage/composition/protocol/evidence selections are
recorded in [ADR 0005](0005-state-composition-protocol-evidence.md).

The fixtures are synthetic, single-driver models. They establish process-loss
and contract observations on macOS ARM64, not a product storage engine, production
API, distributed scheduler, runner sandbox, power-loss guarantee or FWS support.

## Revisit triggers

Representative workloads make whole-path conflicts prohibitively expensive;
required provider semantics cannot support the admitted recovery scope; measured
workflow/supervision requirements exceed the state-machine approach; or source,
metadata and provider lifecycle cannot share the proposed identity boundaries.
