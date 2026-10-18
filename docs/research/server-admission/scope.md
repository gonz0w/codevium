# B01 remaining admission contract probe

Declared October 18, 2026, before execution. Actor: authorized Codevium project
agent, B01 #50 / ADR 0016, base e5a91f4. PR #52 was already owner-merged; continue
the dependent production batch on `codex/production-server-core` with one PR.

This is a targeted continuation of the original PostgreSQL experiment, not a new
comparison or capacity campaign. Of its 300 measured seconds, 125.734 were spent;
all new measured attempts together must fit the remaining 174.266 seconds. Setup
has a separate 600-second cap, uses the already pinned PostgreSQL 18.6 ARM64 image,
and permits at most 512 MiB compressed download. Reuse only the existing Podman
VM. Own a new UUID-labelled container/volume/private directory; never restart,
prune, reconfigure or mutate another workload. Require 4 GiB VM free, limit the
DB to 2 CPUs/768 MiB/64 connections and owned data to 256 MiB. Limit the Go probe
to GOMAXPROCS=4 and observed 512 MiB RSS; total new VM footprint <=1 GiB. No model
calls, paid resources, provider calls, or sibling changes. Clean owned resources
and private credentials after the probe, preserving sanitized evidence/failures.

Inputs are the complete candidate production DDL, exact probe/driver graph and
owned bootstrap scripts, copied and hashed per attempt. Execute non-owner login
roles with forced RLS. Independently assert authorized discovery, actor-specific
receipts, omitted/foreign tenant denial, composite FKs, immutable content,
restricted authorization-column grants, separate quota progress, incomplete
receipt COMMIT rollback and complete acceptance/intent linkage at COMMIT.

Exercise signed monotonic security-witness publication/replay/conflict/failure,
then dump only the application schema before revocation. Restore that old dump
into a fresh anchor and prove denial; install the independent current witness and
prove the revoked identity remains denied. Verify actual restored content hashes.
The witness uses an owned local POSIX directory; this cannot qualify off-host
storage, shared filesystems, production RPO/RTO, or a recovery controller API.
The SQL fixture is a constraint oracle, not authenticated API or execution evidence.

Retain failed attempts and exact measured durations. Stop on a resource/budget
breach; do not extend scope to fill the production qualification gap. Adopt only
supported mechanisms in an ADR/admission record, then continue B02 implementation
on the same integration branch without an intermediate merge.
