# Remaining B01 admission findings

October 18, 2026. Authorized Codevium project agent; initial source base `e5a91f4` / amended admission `c1da5d3`, exact
executed input hashes in each retained attempt. Scope was published before
execution in [B01](https://github.com/gonz0w/codevium/issues/50#issuecomment-6250780588).
All runs used new, labelled disposable resources in the existing Linux ARM64 VM.
PostgreSQL 18.6 was limited to 2 CPUs/768 MiB/64 connections, fsync/full-page writes/
synchronous commit enabled. Same pinned image and patched pgx graph as the earlier
experiment. No paid/model/provider calls or sibling modifications occurred.

The final candidate DDL applied to actual PostgreSQL. Tests connected as an actual
non-owner LOGIN role (not a runtime SET ROLE from a privileged connection) and
verified NOSUPERUSER/NOBYPASSRLS/NOCREATEDB/NOCREATEROLE. Actor-only membership
policies allowed authorized project discovery without an unrestricted tenant
scope. Missing scope hid content; another principal's same-project receipt was
invisible. Foreign writes and receipt insertion denied; composite project/blob
foreign keys rejected an otherwise present foreign blob and rolled back its tree.
API roles could not read global snapshot bodies or pending Admin-operation debt.

A deferred constraint rejected COMMIT with an incomplete public receipt and left
no row. A completed receipt rejected modification. Shared principal/membership
locks were usable with only inert-column UPDATE grants; direct authority-field
changes denied. Revocation waited for the held shared lock, then the current-state
predicate denied the principal. Separate usage updates in both projects progressed
while those locks were held. Both physical pool connections had cleared actor and
project settings. Immutable content rejected updates, quota overflow rejected,
and the global security epoch/digest pair could not refer to different snapshots.

Deferred acceptance/intent constraints rejected an orphan batch (including its
would-be successful receipt), a different accepted revision and an incorrect
operation count. Exactly one matching acceptance and one operation committed.
These are SQL-constraint fixtures with deliberately simplified policy/revision/
evidence bodies, not canonical source codec or genuine independent-attestation
tests; Go must still verify those semantics. No governing product outcome is
claimed from inserting the matching fixture.

The research witness signed canonical envelopes, verified the complete monotonic
hash chain, retained immutable epochs, and fsynced envelope/pointer/directory under
an exclusive never-unlinked flock. An injected failure after durable envelope and
before pointer publication kept SQL recovering. The same operation completed by
exact replay; conflicting/older publication, invalid signature and an unmet trusted
minimum epoch denied. A completed Admin receipt could not be modified. A backup
TOC contained only application schema, excluding the installer anchor. After
revocation, restoring that pre-revocation backup into a fresh inactive nonce denied
activation even though the application metadata said active and its old principal
was still unrevoked. Applying the independently retained current signed registry
then activating the fresh anchor kept that identity revoked. Original receipt/
content bytes survived and the undispatched fixture intent retained explicit
reconciliation-required debt. Actual HTTP identity, full registry, resource-fence
reconciliation, lost filesystem writes, shared storage and off-host RPO/RTO are
separate unpassed B02 gates.

All four attempts passed their declared assertions. Review superseded the first
schema's 32-hex resource incarnation with the existing 64-hex wire contract; the
second introduced durable pending security operations. The third schema additionally bounds controller standing charters. First API
wiring then identified current-charter discovery and receipt action metadata; the
fourth full-DDL attempt passes those tightened policies/records. Earlier passing variants remain retained,
not substituted for final-source evidence. New measured runs totaled 12.928 seconds;
combined with the earlier 125.734, the original experiment spent 138.662/300 seconds.
The final owned DB data was 77,561,392 bytes; final probe modes peaked at 9,371,648
bytes process RSS (kernel high-water mark). These small-fixture values are not
production resource/capacity measurements. All four owned containers, volumes and
private directories were independently checked absent; the pinned image remains.

Pinned module verification, vet, Staticcheck and structured source/binary
vulnerability scans passed on the exact final probe; both scans contain zero
findings. Reuse the earlier complete license/release/removal review. This dated
advisory check is neither an image OS scan nor a future safety guarantee.

The adopted [ADR](../../adr/0017-production-server-contracts.md) combines this with
the earlier actual load, COMMIT ambiguity, process/DB crash, max-content and claim
proofs. PostgreSQL documents [forced RLS and policy privilege behavior](https://www.postgresql.org/docs/18/ddl-rowsecurity.html),
[deferred constraint triggers](https://www.postgresql.org/docs/18/sql-createtrigger.html)
and [queue-oriented SKIP LOCKED](https://www.postgresql.org/docs/18/sql-select.html).
Actual execution, rather than documentation alone, supports the selected guards.
