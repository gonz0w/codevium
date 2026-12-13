# Fresh production authority installation

This source increment implements the fresh-install part of the admitted
[installation boundary](../milestones/B-production-server/EDD.md#installation-and-migration-boundary)
and [production security registry](../milestones/B-production-server/recovery.md).
The private installer prepares a retained identity, stages the first signed
controller/project authority **recovering**, then explicitly publishes its witness
and atomically binds the exact initial authority **active**. Actual PostgreSQL,
platform installation and independently protected storage qualification remain
open. Public first-workflow commands remain unsupported; installing their staged
source does not authorize route activation or deployment.

`cmd/codevium-install` calls the real pgx initializer and POSIX witness protocol:

```sh
codevium-install --mode prepare --config PRIVATE_INPUT --out FRESH_PRIVATE_PREPARED
codevium-install --mode stage --config PRIVATE_PREPARED
codevium-install --mode finish --config PRIVATE_PREPARED
codevium-install --mode inspect --config PRIVATE_PREPARED
```

These document the source interface; they do not authorize provisioning
credentials, running an unqualified installation or using a new recovery
namespace to evade retained evidence. `prepare` makes no connection. It generates
an activation nonce and resource incarnation, writes the complete prepared input
with exclusive creation, fsyncs it and its private parent, and refuses an existing
path. Retain that exact input on every failure. `stage` uses the retained identity
and installs recovering. `finish` is an explicit maintenance operation; ordinary
API start/restart never invokes it. `inspect` is read-only and identifies the exact
recovering or active stage even after its certificates/charters expire, reporting
`authority_current=false` without granting activation authority.

A lost COMMIT acknowledgment is **unknown, possibly active**. Inspect the exact
destination instead of repeating activation. Finish rejects an already-active
installation without filesystem writes. Missing/mismatched observations never
authorize deletion, new identities, another destination or reinitialization.

Configuration is canonical JSON, with exact fields `database`, `install`,
`schema` (`codevium.fresh-install/v1`), `witness_directory`. Database has the
existing explicit verified-TLS/SCRAM fields, using the separate
`codevium_installer` login. No ambient `PG*` routing is accepted. Install has exact
fields `activation_nonce`, `body_digest`, `issuer_public_key`, `operation_id`,
`resource_incarnation`, `schema_digest`, `witness`. The two identities are empty
strings in preparation input. The public issuer key and signed witness bytes are
base64; the schema pin is SHA-256 of the exact reviewed
`internal/server/schema.sql` bytes. The separately issued witness must bind the
independently supplied operation/body digest. No issuer or agent private key is
accepted. The already-provisioned installer DB password stays in private
configuration outside source control and portable backups.

`witness_directory` pins the absolute recovery path in the prepared configuration;
finish has no directory override. It must already be a private, owned POSIX
directory on the independently protected recovery destination. This source cannot
establish its protection, storage identity, retention or independence by testing
permissions. Changing that destination requires the applicable operational
admission; it is not a conflict-recovery shortcut. No shared-filesystem/HA or
object-store support is supplied.

The DB destination must be empty, including public objects and user namespaces.
Roles must already exist. Installer is a non-superuser, non-replicating, NOINHERIT
login without role/database creation privileges; it needs CREATE on the selected
fresh DB and explicit membership in NOLOGIN `codevium_admin`. API is a separate
NOINHERIT login; worker/admin are NOLOGIN and NOINHERIT. Those three roles must
have no memberships, elevated role flags or DB CREATE privilege. They cannot
assume the installer. The initializer owns the schema and explicitly switches to
non-owner `codevium_admin` for imports under FORCE RLS. It never creates roles,
passwords, databases or grants.

The first envelope uses the admitted production schema/signature/operation and
chain format. Principal records have exact fields `certificate_pem`, `class`,
`controller_charter`, `credential_epoch`, `evidence_public_key`, `fingerprint`,
`global_actions`, `not_after`, `principal_id`, `revoked`; root records have
`certificate_pem`, `fingerprint`, `revoked`, `root_epoch`, `root_id`. Nullable
fields are explicit. Arrays and object keys use canonical ordering. Certificates
are public PEM, fingerprints hash DER and expiry is Unix seconds. Fresh install
accepts epoch 1, no previous witness, nonrevoked records, one recovery-capable
controller, 1..8 roots, 1..32 principals/projects, and at most 32 explicit
memberships per project. Every project has explicit controller membership and a
canonical charter/quota within its controller's standing ceiling. Queue active
limit starts at 1. This is not a restore, migration or bulk Admin interface.

Staging validates signature, current certificate chains/identity, known actions,
delegation, ordering, references and ceilings before writes and against DB time.
One serialized transaction installs the exact DDL, full signed public snapshot,
roots/principals/charters, project authorities, usage/queues and derived
`project_keys`. Anchor remains inactive at epoch 0; application remains recovering
at epoch 1. No Admin receipt or subsequent-security-operation row is fabricated.

Finish locks the exact anchor then application authority and checks current role
separation, signed bytes, nonce/incarnation/epoch/digest/operation, the complete
imported authority/projections, and unused initial work/resource state. Under a
never-unlinked exclusive witness lock, it rejects unexpected entries, newer
epochs, conflicting or partial bytes and malformed pointers. It exclusively
creates and fsyncs immutable `epoch-1.json`, writes/fsyncs a same-operation pointer
candidate, atomically renames `current.json`, fsyncs the directory and verifies
readback. Exact interrupted publication can resume only with identical bytes;
conflicts are retained. File opens are nonblocking and reject nonregular files,
symlinks, shared hard links, foreign owners and unsafe modes before reading.

Only after successful witness publication/readback does finish recheck fresh DB
time and current authority, conditionally update both authority rows, and COMMIT.
Publication or synchronization failure leaves recovering state and retained
artifacts. A rejected conditional update rolls back both SQL updates. An uncertain
activation COMMIT is resolved by read-only inspection, never a second activation.
The CLI's 45-second context bounds DB/lock waits; it cannot guarantee interruption
of a kernel/storage synchronization stall. Native containment/resource/durability
qualification remains mandatory. Neither ordinary runtime credentials nor the
fixed public dispatcher is widened by this maintenance implementation.

`TestFreshInstall*` and CLI tests cover authority rejection, identity retention,
projection corruption, expired read-only reconciliation, fresh operational debt,
conditional update/COMMIT failure, immutable replay, interrupted pointers,
conflicts/newer epochs, lock deadlines and nonregular-file refusal. Temporary
private-directory tests exercise the actual flock/fsync/readback code. They do
not qualify independent storage protection or power-loss durability. The existing
opt-in PostgreSQL first-workflow driver now uses the real initializer and finish,
checks imported-key tampering before publication, withholds backend-confirmed
activation COMMIT through the existing TLS bridge and reconciles read-only before
starting the actual API/workflow tests. Its local witness remains a fixture for
that protocol, not an off-host recovery claim. Native cases were compiled, not
executed, for this source increment. BS-T01/08/10 remain open.

Codevium's PostgreSQL, authority and admitted platform execution are independent
of Suite-Standards foreground tooling and optional suite/provider integrations.
No FWS, Git forge or model provider is required by this installer.

The N02 source candidate installs schema format 2 and starts with zero worker
facilities. Format 1 is refused; upgrading existing databases/facility registration
requires separately reviewed maintenance inputs and the existing held gates. No
worker login, account, grant or execution profile is created by this source change.
