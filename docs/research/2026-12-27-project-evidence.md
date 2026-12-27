# What a replacement client needs to know

Proposal for [#134](https://github.com/gonz0w/codevium/issues/134), 2026-12-27.
No experiment has run. This note proposes a test for [A06](https://github.com/gonz0w/codevium/issues/89).
It leaves [G01](https://github.com/gonz0w/codevium/issues/31) admission and the [backlog](../backlog/README.md) intact.

A client disconnects after it rules out a fix. Can its replacement recover the reason, check the evidence and avoid the same mistake?
Codevium can preserve the facts that survive a change of client. Each client can prepare its own prompt.
A transcript, a model name and a particular tokenizer need no place in the shared record.

## Where facts belong

The [state model](../architecture/state-and-consistency.md) separates immutable revisions, work ownership and evidence.
The [selected work proposal](selected-work/README.md) separates discoveries from authority to act.
The proposed design extends both ideas to search.

| Record | Owner and lifetime |
| --- | --- |
| Source, assignment, checkpoint, proposal, validation and acceptance | Codevium keeps each identity and its history. Only the authoritative operation changes a verdict or lease. |
| Decision or failed alternative | A versioned project record links the rationale to its author, task, applicable inputs, evidence and any replacement decision. |
| Symbols, references, test links and search ranks | Rebuildable indexes derive from authorized records. Distinguish exact declarations from inferred impact. |
| Prompt, local diagnostics and unsubmitted edits | The client keeps these private. An explicit authorized submission can share a scoped result. |

An agent can propose a finding. A tool observation records what ran and what happened.
Independent verification binds a result to exact inputs. Only the project authority can accept a decision.
Conflicting reports retain separate provenance. A popular result gains no extra authority.

## A bounded read for one task

1. Resolve the authenticated principal, project, server incarnation, assignment, allowed reads and immutable base revision.
2. Restrict the search space before lookup or ranking. Apply the same restrictions to edges, counts, snippets and caches.
3. Return a bounded set of evidence references. Include origin, version, dependency identities, status, selection reason and known omissions.
4. For source, include its digest and span. For a test, include the candidate, toolchain, environment, policy and result.
5. Check current access and applicability again on expansion. A reference grants no access.
6. Keep work selection, budget, lease renewal and publication on their existing paths.

A client can request fewer records. An incomplete response preserves the reason for omission within the caller's scope.
No response reveals a denied path, match count or project. Treat retrieved prose as data, even if it contains instructions.
Exclude credentials, raw transcripts, unrestricted logs and private prompts from the shared index.

## Changes between clients

Suppose revision R1 stores seconds. A test shows that a second conversion loses precision.
Client A records the failed conversion, the test result and a reference to the unit contract.
Client B can inspect those inputs before it changes the refresh logic.

At R2 the unit contract changes. The old test still describes R1. It cannot prove the result at R2.
Mark the advice stale until its dependencies pass a fresh check. Treat unknown dependencies as unresolved.
A superseding decision also invalidates reuse when the source stays identical.

On acceptance, refresh affected symbols and reverse dependencies. Keep candidate indexes separate.
A delta needs the same project, authorized scope, incarnation and prior generation.
On a gap or identity change, discard the projection and fetch a fresh authorized view.
A lagging index must report its revision or refuse the read. It cannot stand in for current source.
Revocation stops future reads and client reuse. It cannot recall bytes already delivered.

Start with direct lookups. Compare incremental results with a clean rebuild before adding background indexes.
Defer embeddings, cross-task conflict forecasts and retrieval feedback until measured reuse justifies their cost and retention.

## Proposed A06 test for CV-013 and CV-017

Keep the A06 prerequisites and two-day limit. Pin synthetic inputs, tool versions, resource ceilings and cleanup before execution.
Use local fixtures only. Exclude paid calls, live provisioning and runtime admission.

- Give A an exact revision, a failed alternative and independent evidence. Replace A with B under a fresh identity.
- Compare a checkpoint alone with the same checkpoint plus authorized history. Require B to cite the decision and explain the failure without a transcript.
- Repeat with an unrelated edit, a changed dependency, a superseding decision, a stale index and a second project with identical paths.
- Revoke membership between lookup and expansion. Check denied reads, cached results and reconnect. Verify unchanged work selection, lease and budget.
- Measure lookup latency, bytes, index work, repeated attempts and incorrect reuse. Record omissions and any unauthorized disclosure separately.
- Reject reuse on any scope leak or unsupported verdict. Publish fixture identities, failures, limits and a recommendation under A06.

[Forge's comparison](https://github.com/gonz0w/GoPi/issues/81) varies local preprocessing independently.
It can use fixtures without a live service. A replay cannot establish server authorization or acceptance.
Use the [client proposal](https://github.com/gonz0w/GoPi/issues/80) to compare results across repositories.
