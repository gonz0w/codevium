# First autonomous delivery scenario

The first proof gives three agents responsibility for a small Go HTTP service
and its synthetic infrastructure. A deterministic agent fixture must exercise
the protocol before any paid model integration is necessary.

## Assignment

Add session expiration, a session cache, and a server-rendered status page.
The independently specified contract requires expired sessions to be rejected,
the status page to reflect supported behavior, and temporary resources to be
removed after verification. The fixture deliberately makes the cache incompatible
with expiration despite edits that can be combined textually.

## Required sequence

1. Persist an objective, authority scope, starting snapshot, and acceptance rules.
2. Materialize isolated workspaces for three agent identities.
3. Record immutable candidate revisions and declared dependencies.
4. Construct a candidate composition and provision its synthetic environment.
5. Detect the incompatible cache using the acceptance contract; assign repair.
6. Terminate a worker after a provider mutation succeeds but before its receipt
   is persisted. Resume with a replacement worker and reconcile the unknown result.
7. Attempt an effect from the expired worker. The execution boundary rejects it.
8. Accept the repaired composition using evidence for its exact inputs.
9. Release to the synthetic target, verify health, inject drift, and reconcile.
10. Retire temporary resources and recover recorded state from a backup fixture.

## Acceptance

- No human approval or manual branch repair is required in the run.
- No accepted revision is lost or silently replaced.
- Stale candidates cannot reuse evidence from incompatible inputs.
- Exactly one managed resource identity remains after ambiguous-create recovery.
- No stale worker mutation is accepted after a new execution epoch takes ownership.
- Retry limits, deadlines, and budget exhaustion produce explicit durable states.
- Final runtime observations link to the artifact, composition, evidence, and objective.
- Teardown proves the absence of owned temporary resources; failures stay visible.

## Qualification boundaries

The M2 proof uses a deterministic provider and agent fixture. M3 adds real isolated
runner behavior; M4 qualifies real-provider delivery, beginning with FWS APIs
in the lab. WAF, NAS and EdgeWall are optional dependency examples, admitted only
against actual capabilities; other providers can be qualified independently.
Evidence for each milestone must identify its actual platform and provider. A model's ability
to solve arbitrary programming tasks is separate from the kernel's coordination
and recovery guarantees.

R10/R13 must extend the admitted proof with CV-T14–CV-T16: synthetic local/cloud
client profiles, provider-independent dependency/partial-failure cases, and
measured agent workload budgets. These are required design inputs, not claims
that the current research fixtures already satisfy the expanded proof.
