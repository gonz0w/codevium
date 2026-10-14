# State composition protocol and evidence boundaries

Status: Accepted as bounded M2 design input. Date: October 14, 2026.
Actor: Codevium research agent under the owner's instruction to continue.
Issues: R03, R04, R07, R08.
Evidence: [findings](../research/state-composition/findings.md),
[contracts](../research/state-composition/contracts.md), and
[input-bound results](../research/state-composition/results.json).

## Decision

Apply the public, provider-neutral factory direction in
[ADR 0004](0004-agent-first-software-factory.md). The core experiments require no
lab service, model vendor or external orchestration product.

Select embedded SQLite with colocated content-addressed BLOBs for the bounded
local storage design. A single transaction owns accepted metadata, operation
intent, accounting and request identity. Require a separately admitted Go binding
and native platform evidence before implementing this choice in M2. The Python
binding used in research is not a product dependency selection.

Use independent acceptance over the actual composition. Track positive/negative
read dependencies; preserve conflicts and explicit predecessor relationships.
Unknown impact selects full validation. A candidate cannot replace its oracle.
Whole-file dependencies require explicit repair even for disjoint-field edits;
R10 must measure that cost before adopting a final source editing representation.

Use a transport-neutral command/checkpoint contract mapped to HTTP/JSON and a CLI.
Bind principal identity, task/source versions and execution epochs to mutations.
Persist recovery context and replay receipts. Child authority only narrows its
parent; cancellation retains unfinished-effect information. Product transport
authentication and credential lifecycle must be specified in M2 admission.
Local/cloud profiles discover and use the same contract; hosting does not grant
effect execution authority or make private session history authoritative.

Bind validation evidence to exact inputs and actual artifacts, typed signing
purpose, current trusted issuer epoch/scope/class, coverage and freshness. Recheck
governing policy/trust versions in the acceptance transaction. DSSE framing and
SLSA concepts are comparison/format inputs, not a certification claim.

## Alternatives and consequences

The findings compare external content storage and service-backed PostgreSQL.
Colocation reduces the first restore/GC boundary; it does not establish long-term
capacity or distributed write scaling. Split content storage or multiple writers
requires another measured design with explicit recovery and authority semantics.

The SQL, HTTP and evidence fixtures are separate experiments, not an integrated
kernel. The complete M2 design must combine them in one authoritative store,
specify transport and artifact schemas, and admit dependency/platform support.
At this decision, R09–R12 and R13 remained required before product implementation.

## Revisit triggers

Native Go binding admission fails; measured workload exceeds the local writer or
content-store budget; independent contract coverage cannot support safe promotion;
or required multi-host/provider semantics exceed these single-authority boundaries.

## Follow-up

[ADR 0007](0007-local-kernel-admission.md) subsequently admits the bounded M2
packet with native Go binding/transport evidence. K01–K05 product qualification
remains separate from the constituent experiments recorded here.
