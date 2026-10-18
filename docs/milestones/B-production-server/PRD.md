# Production server requirements

Status: Admitted for implementation, B01, October 18, 2026. Product authority: ADR 0016 and CV-024.
This replaces the single local authority as the production architecture; the M2
packet and its incomplete results remain bounded historical evidence.

The outcome is an autonomous multi-project control server. Local and cloud
agents use durable authenticated APIs to discover authorized work, publish native
immutable revisions, recover checkpoints and receipts, and obtain independent
validation and delivery outcomes. Work survives API/worker replacement. A human
approval, external Git server, hosted CI, Terraform or broker is not a prerequisite.
The console follows the same API and suite HTML/HTMX/CSS conventions when added.

| ID | Required behavior |
|---|---|
| BS-01 | Current certificate identity, principal epoch, project membership and operation authority are checked on every request. Cross-project IDs, reads, receipts and content never bypass authorization. Revocation has a defined ordering against in-flight commands. |
| BS-02 | Multiple API processes share PostgreSQL truth. Independent projects progress concurrently without a process-wide command mutex or one global writer. Enforce project quotas, bounded pool admission and request deadlines. |
| BS-03 | Preserve canonical source identities, causal parents/dependencies and immutable bytes. Stale bases and claims reject; publishing a proposal cannot accept it. Distinct publication, governing acceptance and observed delivery remain separately counted. |
| BS-04 | A scoped request key binds the complete semantic body and durable response. Concurrent duplicates have one effect. Lost COMMIT acknowledgment is unknown until the same key resolves it; changed-body retries reject. Revocation may deny even a historical replay. |
| BS-05 | Durable worker claims carry owner, attempt epoch and database-time lease. Claim replacement fences old output and side effects. Queue fairness, per-project limits, bounded retries/cancellation and honest unresolved external outcomes survive process failure. |
| BS-06 | Verified source/artifact bytes and their authoritative references publish atomically. Reachable revisions, accepted artifacts, live claims, evidence, receipts and uncertain effects pin content. Retention cannot erase evidence needed to resolve an operation. |
| BS-07 | Independent validation binds exact source, policy, dependencies, artifact and executor identity. Governing acceptance and infrastructure operation intent commit together; providers execute outside transactions under current resource fences. No proposal or generated test self-certifies. |
| BS-08 | Restore metadata, content, receipts, epochs, evidence and intents consistently into an independently initialized server. Keep it recovering until current security and external fences reconcile. Never replay an ambiguous effect as if it rolled back. |
| BS-09 | Pass the frozen actual API/worker workload in the TDD on the recorded topology. Enforce tail latency, fairness, overload, resource, recovery and cost budgets. A direct SQL metadata probe or connection count cannot pass this requirement. |
| BS-10 | Provide installation, migration/upgrade, observability, backup/restore and credential rotation procedures. State exactly which native platforms, execution modes and providers actually passed. No automatic live SQLite migration or dual production backend is promised. |

The initial server deployment is Go API/worker binaries plus PostgreSQL and a
separately protected backup destination. Execution hosts scale separately. No
second content service, broker, extension, distributed consensus implementation
or Elixir runtime is necessary for this candidate. Any such addition needs a
measured requirement and an ADR. Actual untrusted execution/native BSD/provider
qualification remains explicit downstream work; synthetic execution results do
not grant those capabilities.

The exact [machine contract](contracts.md), [schema/role constraints](schema.sql),
[current-trust recovery protocol](recovery.md), [executable workload](workload.md)
and [machine budgets](budgets.json) are part of this packet. BS-08 specifically
requires an independently initialized activation anchor and current signed security
witness; an old application backup cannot activate itself. Admission authorizes
implementation; the admission record identifies unpassed product/platform gates.
