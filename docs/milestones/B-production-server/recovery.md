# Current trust and restore activation

Admitted for implementation, October 18, 2026. Ordinary requests use PostgreSQL authority;
there is no external filesystem read for every agent request and no added broker.
The separately protected backup/recovery destination also holds a small, signed
security witness. Its operating cost is justified by a requirement a DB backup
alone cannot satisfy: restoring an old database must not revive revoked access.

The installer creates a random activation nonce in `codevium_anchor`, outside the
portable application schema. Public API configuration pins that nonce and the
recovery signing public key. Application backups include only schema `codevium`;
they must exclude `codevium_anchor`, runtime DB credentials and private signing
keys. Restore accepts only a fresh destination, initialized with a new anchor and
new login credentials. It refuses a dump containing anchor objects or an in-place
restore into a live authority. A malicious database superuser can alter authority;
this is not a claim to protect against a compromised trusted operator.

Every command locks/reads anchor and application authority, then principal,
membership and project policy in that fixed order. Application activation nonce,
security epoch and snapshot digest must match the anchor's active values. A fresh
anchor starts recovering with no matching application activation; an old snapshot
cannot satisfy it even if the old `server_meta` says active. API restart alone
never changes the anchor, nonce, task epochs or resource incarnation.

Security updates use a durable operation ID/body digest under current controller
capabilities. First commit `recovering`/pending-security state, ordered against
in-flight requests by exclusive authority-row locks. This blocks new requests on
all API replicas; it serializes rare authority changes, not ordinary commands.
Construct the complete new public registry/charters/memberships, increment its
security epoch and sign canonical bytes with the recovery issuer's separate key.
No private agent/runner/provider keys enter the snapshot. An acknowledged security
change requires the signed witness to be independently durable before activating
the corresponding DB state and receipt. If witness publication or the later SQL
commit is ambiguous, retain pending debt and remain recovering. Reconcile the same
operation against the witness; never silently roll the epoch back to resume work.

The initial witness implementation is a private, single-writer POSIX directory
on the independently protected recovery destination. It contains immutable signed
`epoch-N.json` envelopes, a digest/epoch pointer, and a never-unlinked lock file.
Under an exclusive file lock, verify the current signature/expected epoch, write
and fsync the next immutable envelope, atomically rename a new pointer, and fsync
the parent. Replays must match operation/body and exact envelope bytes; conflicting
or older publication rejects. Recovery requires the highest retained valid witness
and a configured minimum epoch, checks its digest chain/signature, and fails closed
if freshness or durability cannot be established. Storage rollback of the trusted
witness itself is outside this proof; qualify its independent protection/retention
and fail closed rather than guessing that an older valid signature is current.
No shared filesystem/HA support follows from a local fsync test. A different
conditional object-store publication protocol requires its own decision/evidence.

Recovery installs that current public security snapshot, verifies all immutable
metadata/content hashes, creates a new resource incarnation and reconciles provider
fences and outstanding intents. Unknown/partial effects and orphan cleanup remain
blocked until safely resolved. Only the authorized recovery controller may bind
the application to the new anchor and set active after those checks. A missing
witness, older DB epoch, wrong nonce, mismatched digest, unreconciled resource or
unknown newer format is a denial, not an automatic activation path. The restoring
agent operates under standing recovery authority; no routine human approval is
introduced.

B01 mechanism tests must exercise old snapshot/fresh anchor denial, restoring the
latest security state without reviving a revoked identity, monotonic witness replay
and publication failure before activation. B02 separately qualifies concurrent
APIs, controller replacement and actual independent off-host restore under load.
Local directory/process evidence cannot pass the off-host RPO/RTO gate.

The production envelope has exact fields `{schema,snapshot,signature}` with schema
`codevium.security-witness/v1`. Snapshot fields are
`{body_digest,controller_id,epoch,operation_id,previous,registry}`; previous is the
64-hex digest of the previous complete envelope, or empty string at epoch 1.
Digest is SHA-256 of actual canonical bytes; signature is Ed25519 over canonical
snapshot bytes using the independently pinned recovery issuer. JSON is the
existing canonical codec (lexicographic struct/map keys, no optional omission,
explicit nulls). Verify exact bytes, fields, signature, chain and operation binding;
do not deserialize an unbounded or alternate JSON representation as authoritative.
The simplified research envelope is evidence for these primitives, not this full
production registry codec.

Registry has exact fields `{memberships,principals,projects,roots,schema}` with
schema `codevium.security-registry/v1`. Arrays are ordered by opaque ID (memberships
by project/principal), unique, bounded by the 16-MiB aggregate canonical snapshot:

- Principals: the typed public Admin principal record, current credential epoch,
  canonical fingerprint and expiry; includes standing controller charter and
  revocation, never private key material.
- Projects: `{authority_version,charter,id,name,policy_epoch,quota_bytes,source_profile}`;
  include actual canonical charter bytes and recompute their policy ID on import.
- Memberships: `{actions,epoch,principal_id,project_id,revoked}`; validate references,
  standing delegation, epoch monotonicity and explicit retained revoked rows.
- Roots: typed public root record, canonical fingerprint, current root epoch and
  revoked flag. Validate current certificate/identity chains again at activation.

Import the entire verified public snapshot atomically and derive `project_keys`
from its current memberships/principals. Preserve older immutable snapshots/policies
and operational history; current access is exactly the imported epoch. Refuse a
quota below restored used+reserved bytes until an authorized resolution. A project
created after the operational backup may have current security but missing work;
record that lost window under the admitted RPO rather than manufacture receipts
or claim acknowledged work was rolled back. Missing content/references in the
backup itself fail verification. Unknown external operations remain explicit debt.
