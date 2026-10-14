# State composition protocol and evidence findings

Date: October 14, 2026. Issues: R03, R04, R07, R08. Scope: a local, single-authority
proof. [Results](results.json) record executable input hashes, actual Go/Python/SQLite
identities and passing cases. [Contracts](contracts.md) and
[ADR 0005](../../adr/0005-state-composition-protocol-evidence.md) capture the design inputs.

## Transaction and content storage

The SQLite fixture commits the accepted revision pointer, new revision, external
operation intent, budget charge and request receipt in one transaction. The
transaction rechecks accepted generation, policy epoch and issuer-trust epoch.
Content is addressed by digest and referenced with enforced foreign keys.
Successful COMMIT is the local accepted-state linearization point; it does not
mean a provider effect has completed.

Two connections competing for one base generation produce one acceptance and
one stale-view rejection, with one budget charge. Repeating the same request
returns its prior receipt; reusing its identity for another payload fails.
A missing blob aborts the transaction without moving the accepted pointer or
creating an intent. Policy/trust changed after verification also prevents acceptance.

A worker is killed before COMMIT and after COMMIT. Reopening the database yields
the old source/budget with no new intent in the first case, and the new source,
charged budget and unfinished intent in the second. Integrity checks pass.
These are actual SQLite process-loss observations, not hardware power-loss tests.

The SQLite backup API restores source bytes, source digest, budget and unfinished
intent together. Garbage collection retains blobs referenced by revisions,
unfinished operations and active-work checkpoints, while removing an unreferenced
blob. Retained revisions remain roots until an explicit retention operation removes
them; this fixture does not implement a complete revision-DAG collector.

Read-only snapshot replication validates content digests, source authority,
schema and monotonically increasing generation. It rejects substituted bytes,
replayed snapshots and changed operation parameters atomically. A mirror cannot
accept authoritative work. This is snapshot transfer between two local databases,
not online distributed consensus or authenticated network synchronization.
The transfer fixture is a read-only source/operation projection, not a complete
backup of checkpoints, request history and accounting; use the backup API for restore.

An interrupted schema migration rolls back its DDL and version marker together.
After a successful version change, the older writer/exporter rejects the unsupported
schema. No automatic downgrade or complete mixed-version migration is claimed.

| Option | Evidence and operational consequence | Recommendation |
|---|---|---|
| SQLite with colocated content-addressed BLOBs | Executed transactions, contention, process kills, backup, GC roots and snapshot transfer. One local transaction/backup boundary. | Select for the bounded M2 storage design, subject to Go binding and native-platform admission. |
| SQLite metadata plus external blob files/object storage | Requires publishing/pinning blobs before references, coordinating GC and backup manifests, and handling absent objects during restore. Not executed here. | Defer until workload measurements justify the extra boundary. |
| PostgreSQL metadata plus content store | Service-backed transactions and isolation are documented; deployment, credentials, backup and external-content coordination add responsibilities. No PostgreSQL service was installed or benchmarked. | Retain as a future option for measured authority/storage requirements. |

SQLite's [atomic commit](https://sqlite.org/atomiccommit.html),
[WAL](https://sqlite.org/wal.html), and [backup](https://sqlite.org/backup.html)
documentation describe the mechanisms and platform assumptions. Its
[corruption guidance](https://sqlite.org/howtocorrupt.html) explains why copying
an active database file without the proper backup/journal handling is unsafe.
The experiment uses WAL and synchronous FULL on local storage, not a network
filesystem. [PostgreSQL 18 isolation](https://www.postgresql.org/docs/18/transaction-iso.html)
is the service-backed comparison. Neither source establishes Codevium power-loss
or multi-host guarantees.

The fixture uses Python's standard-library binding to the pinned SQLite source
identity in [pins.json](experiments/pins.json). It introduces no product Go driver.
The Go binding's license, vulnerability posture, cgo/pure-Go tradeoff and evidence
on the declared M2 platform remain R09/R13 admission items. FreeBSD/OpenBSD
qualification is required before claiming BSD support and can be explicitly
deferred to M3 if M2 remains a macOS local proof. SQLite's own
[license](https://sqlite.org/copyright.html) does not cover a future binding.

## Candidate composition and independent acceptance

The composition fixture uses distinct source paths for session expiration and
caching. A shorter session lifetime and an eight-second cache each pass the
fixed behavioral oracle separately. Their composition accepts an expired session.
The independent oracle rejects it even when candidate-provided tests say pass.
The repair task contains the composition identity and failed requirement ID;
repair changes that identity and passes the same independent oracle.
Composition identity includes the source view and canonical member revisions;
identical source bytes from different members cannot silently reuse that identity.

Known read dependencies include path existence as well as content. A missing
path and an existing empty file have different versions. Changed reads invalidate
the candidate. Competing writes cannot silently select the last value; a later
writer needs an explicit read dependency on its predecessor. Attempts to overwrite
the governing oracle or policy are rejected.

Unknown impact widens validation to the full governing contract. The model's
impact-completeness flag represents a trusted analysis result, not an agent's
claim. The M2 default is conservative full composition validation; sophisticated
dependency discovery and selective-test soundness remain future work. The oracle
exercises modeled session behavior, not a generated/compiled application service.

The shared-file fixture gives two agents different-field edits based on the same
whole-file version. It conservatively rejects the second stale edit, then accepts
an explicit repair based on the first revision that preserves both edits. The
repair gets a new composition identity and still needs independent behavioral
validation. This establishes a safe fallback, not an efficient final editing model.

R10 must compare this fallback with finer-grained approaches under ADR 0004:

| Workload | Required measurements and correctness checks |
|---|---|
| Independent files versus disjoint fields in one file | Sweep 1, 2, 8 and 32 concurrent synthetic agents and 1 KiB, 64 KiB and 1 MiB files; count conflicts, repair attempts and preserved edits. |
| Overlapping fields and dependency chains | Measure acceptance/repair latency distributions, useful accepted changes per second, CPU, memory and bytes retained; reject stale predecessors and lost updates. |
| Behavioral conflict after textual repair | Include the session/cache oracle; measure end-to-end time and validation/repair cost until independent acceptance succeeds. |

Those are proposed workload dimensions, not executed benchmarks or numeric
performance budgets. R10 must set workload-specific budgets and report observed
results before choosing a scalable editing representation.

## Agent command and handoff contract

The in-memory HTTP fixture verifies signed envelopes before deriving the caller's
identity. It rejects impersonation, malformed/duplicate/case-aliased JSON fields,
expired requests, stale task versions and stale ownership epochs. There is no
network listener or paid model dependency.

A checkpoint stores candidate/read-set and unfinished-operation context. A new
handler loaded from disk returns a repeated request's saved response without a
second mutation. Changed parameters under the same request ID fail. After lease
expiration, a replacement agent claims a new epoch and recovers the checkpoint;
the previous owner cannot publish. Candidate and evidence-proposal publication
also require the expected source revision. Publication is not acceptance of a
candidate or verification of an attestation.

Authorized inspection exposes current versions and checkpoint/publication references
without requiring the stale mutation preconditions the caller is trying to refresh.
The replacement fixture discovers the current version before claiming the task.

Synthetic local and cloud client profiles, with distinct model metadata, discover
the same schema and command capabilities through the authenticated endpoint.
Discovery requires scope but not stale mutation preconditions. The cloud profile
cannot bypass ownership; after expiry it reloads the factory's persisted context,
claims a new epoch and checkpoints through the same command contract. Neither
profile can dispatch provider effects through this agent endpoint. Placement/model
metadata stays on the client and never becomes server authority. This addresses
CV-013/CV-T14 at the contract-fixture level; real hosting, credential isolation and
effect execution qualification remain separate R09/R13 work.

Delegation grants a registered child identity a narrower task scope and inherited
deadline. The child cannot mutate its parent. Parent cancellation denies subsequent
child mutations while preserving unfinished-operation context. Failed persistence
does not publish the proposed mutation in authoritative memory.

Select a transport-neutral command envelope with an HTTP/JSON mapping and a CLI
client. The fixture's key signatures are an authentication adapter for testing
principal binding; they are not a new production HTTP signature standard. The
M2 design should bind verified transport identity (for example registered mutual-TLS
identities) to this principal boundary using Go's
[TLS verification facilities](https://pkg.go.dev/crypto/tls#Config.VerifyConnection).
Actual TLS, credential issuance/revocation, multi-tenant routing and a product
server are not exercised here. The checkpoint file uses rename, not the SQLite
transaction path; the product design must combine these semantics in one store.

## Evidence authenticity and reuse

The evidence fixture binds source, composition, actual artifact SHA-256, governing
policy/oracle, tools, environment, adapter capabilities and trust scope. Every
changed binding invalidates reuse. Verification additionally requires a trusted
issuer key/epoch, current scope and evidence-class authorization, pass outcome,
valid time interval and coverage of all required acceptance rules.

Signed fixtures reject forgery, unknown/revoked issuers, stale issuer epochs,
artifact substitution, schema mismatch, missing coverage, future/expired evidence
and signed failure results. A simulator issuer cannot self-authorize native,
provider, independent-contract, cross-build or candidate-test evidence by changing
its label. Signature validity alone never grants those privileges.

Signatures bind the payload purpose using
[DSSE 1.0.2 pre-authentication encoding](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md).
The framing matches its published reference vector, and another payload purpose
does not verify. This tests typed signing, not a complete DSSE envelope implementation.
Synthetic deterministic test keys are not production credentials.

[SLSA provenance](https://slsa.dev/spec/v1.2/provenance) and
[artifact verification](https://slsa.dev/spec/v1.2/verifying-artifacts) inform subject
digests, trusted builder identity and expected inputs. Codevium also needs validation
class, governing contract and effect-authority bindings beyond build provenance.
The proposal does not claim a SLSA level or supply-chain certification. Signatures
authenticate an issuer's claim; runner isolation and an independent oracle still
determine whether that issuer's evidence deserves trust.

## Issue acceptance and next gate

| Issue | Evidence | Result |
|---|---|---|
| R03 | SQLite writer/restore/GC/replication/migration fixtures; transaction point and confidentiality/retention/driver limits. | Select bounded embedded storage semantics, with explicit native/driver admission. |
| R04 | Behavioral and shared-file conflict/repair, stale reads, absence, competing writers, oracle protection and explicit R10 workload handoff. | Select conservative composition validation with protected acceptance; measure repair cost before scale claims. |
| R07 | Verified principal binding, local/cloud capability discovery and replacement, restart/replay, child scope, cancellation and publication preconditions. | Select the placement-neutral command/handoff semantic contract and HTTP/CLI mapping (CV-013/CV-T14). |
| R08 | Typed signatures, trust epochs/scopes/classes, complete input bindings and artifact verification. | Select input-bound validation attestations and revalidation at acceptance. |

R09–R12 remain open. R13 must resolve the Go binding/platform and transport details,
pin the independent workload, and admit a complete M2 PRD/EDD/TDD. No product code
or schema compatibility promise is introduced by these test-only fixtures.
