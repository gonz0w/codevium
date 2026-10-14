# State composition protocol and evidence contracts

These semantic inputs extend ADR 0003. R13 must admit the integrated M2 design;
the fixture schemas and command names are not a published product API.

## Atomic state and content

One local control authority owns a transactional store. For M2, colocate immutable
content-addressed blobs and metadata in SQLite so accepted source, unfinished
operation intent, budget reservation and request receipt share a COMMIT boundary.
Recheck base generation, current policy/trust versions and referenced content
inside the transaction. External provider calls occur after intent commits and
have their own receipts/reconciliation; never hold a database transaction across
a remote call or claim it makes that call atomic.

Checkpoint/lease ownership, idempotency receipts, budget transfer and evidence
acceptance must use the same authoritative transaction boundary in the product.
The separate fixtures demonstrate constituent semantics, not their full integration.
Use namespaced request identities (principal, objective/task, request ID) and bind
each to exact parameters. Replaying a receipt is a historical response, not proof
that the current task/policy is unchanged.

Candidate revisions, active checkpoints, accepted history and unresolved effects
are retention roots. GC requires a consistent root view and explicit retention
rules; default to retaining uncertain references. Backup through the database
backup API with content included. Restore validates schema, digests, roots,
pending effects and accounting before activating any worker. Advance execution
epochs and reconcile unknown provider outcomes when restoring authority.

Snapshot mirrors are read-only and bound to source authority, schema, generation
and content digests. Authenticate the transfer envelope under the receiving trust
policy; content hashes alone do not authenticate a sender. Do not run multiple
writers against a shared SQLite file or promote a mirror by copying credentials.
Multi-host write authority, conflict resolution and consensus are later designs.

SQLite data is plaintext in this fixture. Production source/metadata/backups need
restricted identities/directories, encryption appropriate to the deployment and
keys outside exported state. Store secret references rather than resolved cloud
credentials. Retention/deletion policy distinguishes source history, operational
receipts, sensitive context and audit obligations. Migration transactions change
schema/version together; unsupported readers fail closed. R09/R13 must admit the
actual Go binding, dependency pins and native filesystem behavior.

## Composition and acceptance

A candidate records its source snapshot, immutable dependency revisions and read
versions, including absence and relevant membership observations. Composition
rejects stale reads and unresolved competing writes; dependent overwrites identify
their predecessor. An unknown footprint requires the full governing acceptance
suite. Only trusted analysis can reduce that scope.

Disjoint edits within a whole-file dependency can still conflict. Preserve both
proposals, require an explicit repair against the accepted predecessor, then rerun
acceptance. R10 measures conflict frequency, repair cost and useful throughput
before this conservative fallback becomes a final source editing choice.

Acceptance checks the exact composed view against independently versioned rules.
Candidate-provided tests are additional evidence. Ordinary coding authority cannot
replace governing policy/oracle files. Failed validation produces a repair task
bound to the composition digest, failing rule IDs and reproducing inputs. Repairs
produce new input identities and fresh evidence. Unknown behavioral interactions
must remain observable failures, not be hidden by a textual merge.

## Agent protocol

Every command carries schema, namespaced request ID, objective/task, action,
expected task/source versions, worker epoch, expiration and typed payload/reference
identities. Authenticated principal comes from the verified transport context,
not an asserted agent name. Reject unknown fields, duplicate keys and ambiguous
field aliases. Bound payload size and return stable error categories.

Map commands to HTTP/JSON with a CLI using the same client API. Discovery and read
operations expose capabilities and current versions; claim/checkpoint/publication,
delegation and cancellation use explicit preconditions. MCP can be an adapter,
not authoritative session state. Publication of an evidence reference proposes
evidence; it does not bypass verification.

Local and cloud clients discover the same schema/capabilities and use identical
authenticated preconditions. Hosting location and model vendor confer no ownership,
provider credentials or effect-dispatch rights. Authoritative recovery context
lives in the factory, not a client session (CV-013/CV-T14). Native agent hosting
and the separate scoped effect executor require their own qualification.

Persist checkpoints and request receipts so replacement agents can resume without
private conversation history. Checkpoints identify source/candidates, dependencies,
next work and pending operation IDs. Scope delegation only narrows parent authority,
deadlines and shared budgets. Parent cancellation/revocation denies new descendant
effects while retaining reconciliation context. Replaced owners cannot write at
an old epoch. Already dispatched effects require outcome reconciliation before
terminal cancellation and budget release.

The product transport must bind verified identity to the selected schema and
capabilities; its TLS/credential implementation is an explicit M2 admission item.
The fixture verifies possession of synthetic registered keys and does not qualify
TLS or the security of an agent's local credential storage.

## Validation attestations

An attestation identifies schema/payload purpose, issuer/key epoch, evidence class,
time interval, outcome, covered requirements and exact input bindings: source,
composition, artifact bytes/digest, governing policy/oracle, toolchain, environment,
provider capabilities and trust scope. Bind payload type with DSSE pre-authentication
encoding. Use a versioned Codevium validation predicate; SLSA build provenance is
complementary evidence, not a replacement for behavioral acceptance.

The verifier uses its current issuer registry and requirement set. It verifies
signature, issuer epoch/revocation, authorized scopes/classes, input equality,
actual artifact digest, time/freshness and required coverage. It does not trust an
outer key-ID hint or candidate assertion as authority. A signature cannot upgrade
simulator evidence to native/provider evidence.

Verification outside a transaction produces a result bound to policy/trust epochs.
Acceptance rechecks those versions atomically; a revocation between verification
and commit invalidates the result. Dispatch must still recheck current authority
before external effects. Independently specified acceptance and qualified runner
isolation determine what a trusted issuer is permitted to attest.
