# M2 local autonomous kernel requirements

Status: Admitted for bounded implementation; see
[the admission record](admission.md). Issue R13, implementation K01–K05.
Related: [EDD](EDD.md), [TDD](TDD.md), [budgets](budgets.json).
Admitted behavior remains unimplemented until its exact-candidate tests pass.

## Outcome

One local Go control authority owns source, work, native infrastructure plans,
evidence, release and recovery. Three deterministic agents complete the
[session/cache/status proving scenario](../../product/proving-scenario.md), detect
a behavioral conflict, repair it, recover a lost synthetic effect receipt, reject
a stale worker, release/observe/repair drift, retire temporary resources and restore
accepted state. No routine human approval, Git server, external IaC tool, external
CI service, model vendor, lab service or console is needed to complete that run.

A usable implementation exposes a versioned machine API and CLI for initialization,
source publication/materialization/history, objective/work inspection, checkpoint,
claim, proposal publication and scenario execution. The factory owns durable
state; an agent's private transcript or hosting location is not authoritative.
The CLI and synthetic local/cloud profiles use the same authenticated protocol.

## Supported scope

- Native macOS 27.0 ARM64, Go 1.27.2, Apple Clang/SDK profile pinned by
  [admission experiments](../../research/admission/README.md).
- One exclusive local authority and one SQLite database with colocated blobs.
  Local filesystems only; no shared/network filesystem or concurrent host writers.
- Retain <= 32 MiB of accepted source across the proof history; current trees have
  <= 50 files with <= 64 KiB each. The managed-state cap also includes metadata/artifacts.
- Immutable snapshot trees, stable change identity, revision dependencies and
  conservative whole-path read/write preconditions. Preserve conflicts and repairs.
- Three deterministic agents, at most eight active work items, two synthetic
  adapters and the numerical workload limits in [budgets.json](budgets.json).
- Fixed trusted service source variants and fixture executables. Arbitrary source
  bytes may be stored/materialized but cannot be compiled/executed by this proof.
  Fixture build authorization requires an exact allowlisted tree/tool manifest.
- A real compiled Go/HTTP sample service from those fixed variants, with an
  independent session-expiration/cache/status oracle outside candidate write scope.
- Synthetic adapters own independent persistent state and support declared
  operations, scoped fencing, stable idempotency, observations and failure injection.
- HTTP/JSON over loopback TLS 1.3 with mutual certificate identity. Remote/cloud
  profiles are synthetic clients of the same contract, not qualified cloud hosting.
- Backups include source/history/checkpoints/request receipts/accounting/operations.
  Restore starts fenced and does not revive copied credentials or old dispatch.

## Requirements and narrowing

| Product ID | M2 observable behavior |
|---|---|
| CV-001 | Persist objective, immutable governing contract/charter and deterministic completion criteria. |
| CV-002 | Hash exact typed source objects; retain immutable accepted revisions and recoverable reachable history. |
| CV-003 | Materialize separate scratch views, reject stale dependencies and protect the independent oracle; exact composition validation detects the session/cache conflict. |
| CV-004 | Persist checkpoints and attempts; replacement advances ownership/activation identity and resumes without conversation history; zero accepted stale effects. |
| CV-005 | Plan/reconcile create, observe, update, replace, import and retirement on synthetic resources with explicit ownership/dependencies/readiness/partial failure. |
| CV-006 | Verify exact source/composition/artifact/tool/environment/policy/trust bindings, signature/class/coverage/time and current epochs. |
| CV-007 | Advance/repair under standing charter automatically; insufficient authority, ambiguity and exhausted budgets become durable reasons, not an approval queue. |
| CV-008 | Authenticated discovery returns command schema, facility trust/capabilities and per-adapter supported operation/content versions. |
| CV-009 | Exercise the adapter boundary using two synthetic adapters only. Real FWS/service delivery remains M4. |
| CV-010 | Reserve optional API projections documented by R12; no console implementation or CV-T13 claim in M2. |
| CV-011 | Enforce identity, version/epoch, quotas, deadlines and dispatch permissions in deterministic code. Trusted fixture process controls are not untrusted-code isolation. |
| CV-012 | Backup/restore reachable source and recovery context; reject corrupt/unsupported input; keep private credential material outside source, DB backups and evidence. |
| CV-013 | Local/cloud client profiles discover, claim, checkpoint and replace using the same mutual-TLS contract and factory state. |
| CV-014 | Core completes without named providers or lab paths; missing/unauthorized capabilities fail preflight. |
| CV-015 | Source/build/acceptance/plan/release/health/drift/cleanup form one durable lifecycle; downstream failure never implies global rollback. |
| CV-016 | Enforce and report all admitted command/composition/resource/repair/recovery budgets for the declared workload; no generic scale claim. |

## Limits and authority

[budgets.json](budgets.json) is the numeric gate authority. Integer units are
synthetic effect accounting, not a cloud price estimate. Reservations and operation
identities persist across retries, cancellation and replacement. Governing oracle,
policy, trusted issuers, credentials and fixture allowlist require controller
administration authority; ordinary coding agents cannot replace them.

Initialization provisions only a private disposable project root and synthetic
PKI/provider state. It does not register a privileged host service, contact a real
provider, read cloud credentials or change sibling systems. The control authority
and trusted local test harness run as their invoking user; OS tenant confinement
and encrypted storage are not claimed. Use only synthetic/non-sensitive proof
inputs, private directories and owner-only credential files. General-source
execution and real credentials require separately admitted facilities/security.

## Completion and release

K05 must pass CV-T01–CV-T12 and CV-T14–CV-T16, including all required failure
injections and quantitative gates at one signed candidate. Run seeds 17, 29 and
43 ten times each, retain every result/failure, prove owned cleanup and restore,
and identify exact source/tool/platform/artifact inputs. Proposed or independently
passing constituent fixtures do not close the integrated gates. No performance
failure may be waived by lowering limits silently; revise the admitted budget and
record comparative evidence if it must change.

[ADR 0009](../../adr/0009-interrupted-build-resource-accounting.md) qualifies the
interrupted trusted-compiler budget through a conservative whole-host CPU capacity
interval plus available waits. Missing wait receipts cannot mean zero work. This
preserves the numeric gate and does not claim exact aborted CPU attribution or
arbitrary-source resource confinement.

[ADR 0010](../../adr/0010-governed-throughput-and-qualification-audit.md) requires
the reviewed failure-coverage audit and actual governing-promotion measurements
at the candidate. Capability CI and complete M2 qualification are distinct machine
outcomes. A three-agent/five-file fixed-fixture rate cannot qualify the admitted
eight-builder 50-file/64-KiB workload or replace its 10 accepted changes/second
target. No budget or evidence rule is weakened; K05 remains incomplete while
that workload/rate is unqualified.

## Explicit exclusions and revisit points

No real model integration, hostile multi-tenant execution, real provider deployment,
BSD support, multi-host consensus, online mirror promotion, production secrets,
remote public listener, arbitrary SQL/extension, custom DSL, Elixir/service bus or
universal semantic merge. TLS/driver probes admit this local design profile only.
R09/R11 describe later isolation/provider qualification. CV-T13 follows the actual
console slice. Production at-rest encryption/key custody and hostile restore
archives require their own design, not an implicit inheritance from macOS or FWS.

Required M2 storage, transport, state, scheduler, wire, oracle, restore and dependency
choices are fixed by the EDD, schema, budget file and ADR 0007. No required choice
is deferred to an unspecified library or operator workflow. Implementation may
refactor private package boundaries while preserving these contracts and tests.

[ADR 0011](../../adr/0011-bounded-validation-source-transfer.md) admits metadata-only validation inspection and authenticated bounded
source fetch, preserving source limits, current authority, exact proof bindings
and the unchanged governed workload/rate gate.

[ADR 0012](../../adr/0012-eight-builder-governed-fixture.md) adds an explicitly initialized fixed eight-builder/fifty-file governed
profile beside the unchanged three-agent profile. All files are 64 KiB with
synthetic comment padding; eight observable behaviors require independent proof.
This admits workload execution, not the unchanged 10 accepted revisions/s result.

[ADR 0013](../../adr/0013-current-verification-and-qualification-history.md) separates current verification from retained qualification history. Every current correctness/resource/cadence gate still applies; known unresolved observations remain input-bound full-M2 blockers across clean caches and source changes. Passing current CI does not resolve them.

[ADR 0014](../../adr/0014-bounded-batched-source-reads.md) admits bounded batched source reads with complete per-read byte/identity/tree/mirror verification, preserving current authority, stored identities and every numeric gate. Maximum-size and post-read corruption contracts remain required; query counts and exploratory profiles do not establish governing throughput.

[ADR 0015](../../adr/0015-fresh-byte-credential-derivations.md) refines execution
of CV-002/CV-006/CV-011/CV-016 without weakening those requirements. Reuse of a
pure credential fingerprint derivation requires a fresh complete private-file
read and hash; availability, permissions, current authority and commit fencing
must never rely on remembered success. Selected-profile manifests preserve exact
canonical legacy/wide policy identities and acceptance oracles. The original
quantitative gates and historical qualification blockers remain authoritative.
