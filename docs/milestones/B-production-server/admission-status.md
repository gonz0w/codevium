# Production admission status

Status: Draft, October 16, 2026. Authorized actor: Codevium project agent under
the owner's continue-work instruction and ADR 0016. This is a work record, not a
request for human approval and not a completed B01 admission.

Resolved mechanism inputs: actual pooled PostgreSQL project concurrency, shared
authorization locks, conditional causal updates, unique durable receipts including
lost COMMIT acknowledgment, non-owner forced RLS, DB-clock owner/epoch claims,
colocated 32-MiB binary content with atomic references/receipts, and consistent
process-restart/dump/restore identity. All failed attempts remain in the research
record. The rejected x/text dependency and JSON-export OOM influenced the fixed
candidate and memory/security checks rather than being waived.

The PRD/EDD/TDD, draft public/Admin machine contract and machine budgets make the candidate production behavior
reviewable. Continue B01 directly by finalizing the exact typed public/Admin payloads and discovery policy, complete versioned production DDL/role grants, current-trust bootstrap
and restore activation protocol, and executable fixture/profile definition for
the actual authenticated server/worker capacity test. Record those choices and
prerequisite ADRs with packet hashes before product implementation. The experiment's
small task/head schema is evidence for transaction primitives, not a production
schema to promote unchanged.

No further database comparison or SQLite optimization is a prerequisite. No
routine human admission/merge is required. Once the remaining decisions are
explicit, the authorized project agent may admit the packet and continue B02 on
this integration branch. B02's multi-process actual APIs/workers, source/governing/
delivery lifecycle and full CV-024/CV-T17 qualification are not complete. The
candidate hardware and off-host recovery environment have not been provisioned;
listing their budgets grants no authority to create paid infrastructure.
