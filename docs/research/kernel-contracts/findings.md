# Kernel contract findings

Date: October 14, 2026. Issues: R01, R02, R05, R06. Scope: a single serialized
control authority and synthetic providers. Reproduction: `make research`.
The [result record](results.json) binds the exact executable inputs and toolchain;
the [contracts](contracts.md) define the selected M2 design inputs.

## Source representation

The source experiment stores complete canonical trees and compares whole-path
preimage edits with a blob/manifest representation. It round-trips text, binary
bytes, executable files, an empty file, empty directories and a symlink. A rename
changes tree identity while preserving blob identity. Reordering tree entries
does not change the canonical digest. Change identity is separate from immutable
revision identity; parent changes participate in the revision digest.

Independent edits to different paths produce the same result in either order.
A dependent edit fails before its prerequisite and succeeds afterward. A stale
preimage is rejected. The fixture makes no claim about automatically merging
independent edits inside one file or establishing behavioral compatibility.

| Option | Finding | M2 consequence |
|---|---|---|
| Inline snapshots | Complete materialization is straightforward; unchanged payload repeats in the encoding fixture. | Useful baseline, but share blobs across trees. |
| Whole-path preimage edits | Explicit prerequisites reject stale updates and permit independent path composition. | Use as a conservative editing/interchange primitive; shared-file edits can require repair. |
| Patch algebra | Pijul provides a formal change-composition alternative, reviewed through primary documentation rather than executed here. | Do not adopt a new patch algebra before a workload demonstrates the need. |
| Blob manifests plus explicit changes | Complete views, content reuse and causal revision identity can coexist. | Select for the bounded M2 source model; R03 chooses actual metadata/content storage. |

For two fixture trees sharing a 64 KiB binary, inline JSON occupies 174,989 bytes;
the deduplicated blob/manifest JSON occupies 88,095 bytes with three unique blobs,
retaining the path, kind, mode and blob reference for every entry.
This is representation accounting. It does not measure a repository engine,
compression, filesystem cost, throughput, or source synchronization.

Git already separates content-addressed objects and trees; this research does not
claim that hashing is novel. Its role here is a source-storage comparison, while
Codevium's change authority and execution lifecycle remain independent of commits.
See [Git objects](https://git-scm.com/book/en/v2/Git-Internals-Git-Objects).

[Jujutsu's operation log](https://github.com/jj-vcs/jj/blob/main/docs/operation-log.md)
shows how repository views and recoverable operations can be represented separately.
[Pijul's change model](https://pijul.org/manual/why_pijul.html) supplies the patch
comparison. Neither engine was installed or benchmarked in this batch.

The proof preserves only its declared file kinds and modes. It does not qualify
hard links, ownership, extended attributes, Unicode normalization, case collisions,
or an adversarial shared materialization directory. A future Git working-tree
adapter must disclose loss of empty directories and Codevium metadata or preserve
those in a sidecar. R03 owns durability/GC and R09 owns actual workspace isolation.

## Autonomous authority

An objective can progress through ready, running, validating, deploying, observing,
and complete without a human event. Repair and reconciliation are explicit paths;
complete and cancelled objectives cannot silently resume. The transition fixture
tests adjacency; R04/R08 still define the evidence guards on those transitions.

The authority fixture rejects the wrong principal, scope, action, contract identity,
policy version, or worker epoch. Reservations are matched to the exact proposed
effect. Repeating the same reservation does not charge twice; reusing its identity
for different parameters fails. The executor's fixture quote is one action unit,
so an agent cannot provide a zero or negative cost to bypass the budget.

Revocation, changed policy, changed contract, and worker replacement each prevent
dispatch even after a reservation exists. An unstarted cancelled reservation can
be released. A dispatched operation's unknown outcome cannot be refunded before
reconciliation. These checks establish the contract shape, not cryptographic
identity verification or transactional budget enforcement under concurrent writers.
R07 owns authenticated protocol binding and R03 owns durable transaction semantics.

## Durable execution

The process experiment writes controller intent, provider effect and controller
receipt to separate complete-file stores. A parent process kills the worker at
four checkpoints: before intent, after intent, after provider success, and after
receipt. A different process increments the execution epoch, reads the stores,
and resumes. Each checkpoint run ends with one provider resource, one stable
operation identity and a durable applied receipt.

The synthetic provider associates an operation identity with its parameters and
resource receipt. A changed parameter set under the same identity is rejected.
The lease fixture uses a controlled logical clock to exercise renewal, expiration
at the exact deadline, and replacement ownership with a new epoch.

Two negative controls matter. Blindly retrying a non-deduplicating create produces
two resources; the recovery wrapper instead blocks an ambiguous result when no
safe replay contract is available. Separately, a provider with idempotency but
without fencing accepts a stale worker's distinct operation. A local epoch check
alone cannot undo an already in-flight external request.

| Execution approach | Evidence and cost | Decision |
|---|---|---|
| Explicit persisted operation state | The fixture recovers from the four process checkpoints with one control authority. Product storage, concurrency and crash-during-write behavior remain unqualified. | Use a persisted state machine for M2, with operation identity and recovery explicit. |
| Temporal-style durable workflows | Its primary documentation recommends idempotent activities; workflow durability still needs a safe external-effect contract. No Temporal deployment was benchmarked here. | Keep as an integration alternative if workflow needs outgrow the bounded kernel; do not introduce its operational surface for this proof. |

The [Temporal activity documentation](https://docs.temporal.io/activities) and
[idempotency discussion](https://temporal.io/blog/idempotency-and-durable-execution)
support the external-effect distinction. [EC2's documented client-token behavior](https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html)
is a provider-specific example of matching tokens and parameters. It does not
establish equivalent FWS behavior or universal token scope/retention.

These experiments are process-loss tests on macOS ARM64. The JSON files are
research fixtures, not a selected database. They do not qualify power loss,
parallel writers, network partitions, real provider fencing, clock skew across
hosts, or a production scheduler. Provider commits run in the worker process
against a separately persisted simulated store, not an independent cloud service.

## Native infrastructure

The fixture accepts typed desired resources and compares them with observed
resources and logical/provider bindings. It produces native create, update,
replace and delete steps without invoking Terraform or OpenTofu. Explicit import
binds an existing same-owner resource; foreign ownership and silent adoption fail.

Create order follows dependencies; deletion reverses them. Cycles and missing
dependencies fail before execution. Injected drift produces an update. Unknown
values defer planning; secret references remain opaque identifiers rather than
resolved values. Missing provider capabilities prevent planning. Changes to
observations, policy, or capability content invalidate the plan before execution.

Replacement creates a new resource, records both identities, waits for readiness,
switches the binding, and retires the old resource. Interruptions after creation
or after binding preserve recovery information. Replanning resumes the pending
replacement without creating a third resource. An unready replacement preserves
the old binding. Changing desired replacement content requires reconciliation;
deletion is blocked while that replacement is unresolved.

[OpenTofu's state model](https://opentofu.org/docs/language/state/) identifies
logical/provider bindings as a core responsibility; its
[resource behavior](https://opentofu.org/docs/language/resources/behavior/) is a
lifecycle comparison input. Codevium must own these responsibilities even when
its agent-facing declaration is concise.

| Declaration approach | Comparison | Decision |
|---|---|---|
| Typed data with a versioned schema | Deterministic inputs, tagged unknown/secret values and no declaration-time effects. | Select the semantic model; JSON is sufficient for the research fixture. |
| A constrained declaration language | Could improve expression of references and reuse, but requires language/version/tooling rules. | Defer syntax until the typed model demonstrates a concrete gap. |
| Arbitrary Go SDK programs | Familiar authoring, but evaluation can perform effects and depend on hidden state. | Keep SDKs as clients producing typed requests, without making arbitrary execution the declaration contract. |

The planner uses one coarse observation generation, deliberately invalidating
more work than a fine-grained scheme would. Replacement interruption is an
in-memory simulation, distinct from the process-kill create experiment. The
fixture has one resource kind, synthetic readiness, same-owner import and one
scope. Real credentials, eventual-consistency polling, per-effect concurrency,
provider version migrations and FWS qualification remain separate work.

## Issue acceptance and remaining work

| Issue | Acceptance evidence | Result |
|---|---|---|
| R01 | Objective transition, authority escalation, recheck and reservation tests; typed contract and concurrency limits above. | Research criteria satisfied for the bounded contract. |
| R02 | Round-trip, rename/identity, independent/dependent edit, conflict and accounting tests; model comparison and export limits above. | Recommend blob manifests with explicit changes for M2. |
| R05 | Four killed-worker checkpoints; lease tests; stale-owner and duplicate-effect negative controls; durable workflow comparison. | Recommend explicit operation state and provider-qualified recovery. |
| R06 | Native lifecycle, replacement recovery/readiness, stale plans, import/ownership, typed values and dependency tests; declaration comparison. | Recommend typed native plans with durable resource/replacement bindings. |

[ADR 0003](../../adr/0003-local-kernel-contracts.md) records these bounded design
inputs. R03, R04, R07 and R08 can now develop storage, composition, agent protocol
and evidence contracts against them. R09–R12 and R13 remain open. This batch does
not admit M2 or promote research code into a product implementation.
