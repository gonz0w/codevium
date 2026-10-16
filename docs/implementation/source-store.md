# K01: native source store and local CLI

K01 implements immutable source storage in the candidate containing this document.
The normative [M2 packet](../milestones/M2-local-kernel/README.md) and ADR 0007
remain the admission boundary. [Recorded native checks](source-results.json) and
[the runtime advisory review](security-review.json) bind exact executable inputs;
they do not qualify the rest of M2.

K02 adds [the authenticated work protocol](agent-work.md) and the active product
record. This guide/record describe the K01 slice; protected roots now route ordinary
source operations through the machine API. Unprotected K01 projects remain usable.

## Build and use

The first supported test profile is the admitted macOS 27.0 ARM64 / Apple Clang
21 / SDK 27 with Go 1.27.2. Prepare pinned tools and build/check the real CLI:

```sh
make tools research-tools
make product
```

The binary is `.tools/codevium`. Every command requires `--root`. Commands return
JSON and fail with a nonzero exit status. Project roots are private controller
storage; source inputs must be separate, existing directories. Example commands
use disposable paths supplied by the project owner:

```sh
.tools/codevium init --root /tmp/codevium-project
.tools/codevium snapshot --root /tmp/codevium-project \
  --input /tmp/example-source --intent 'Implement session expiry'
.tools/codevium history --root /tmp/codevium-project --limit 100
.tools/codevium inspect --root /tmp/codevium-project --revision REVISION_ID
.tools/codevium materialize --root /tmp/codevium-project --revision REVISION_ID
.tools/codevium verify --root /tmp/codevium-project
.tools/codevium backup --root /tmp/codevium-project
.tools/codevium restore --root /tmp/codevium-restored --backup BACKUP_DIRECTORY
```

Use the returned immutable revision ID in later commands. Materialization returns
an allocated private `scratch/source-*` path; there is no destination-path or
execution flag. Retained scratch views/backups count against the managed-state
limit. This slice has no automatic garbage collection or service installation.

A later snapshot uses `--parent REVISION_ID`, optionally `--change CHANGE_ID` to
retain stable intent identity, `--reads path,other` for relevant positive/negative
reads (`.` selects root membership without recording environment permissions),
and `--dependencies REVISION_ID,OTHER_ID` for immutable causal inputs.
Omitting `--change` creates a new stable change and requires `--intent`.
`compose --base REVISION_ID --members REVISION_ID,OTHER_ID` stores a structural
candidate with canonical members and mandatory full-validation status. Proposals
must have parents in the base ancestry and include required causal members; a
proposal based on an unaccepted intermediate parent needs an explicit repair.
Overlapping writes and invalidated reads fail. A composition ID grants no right
to execute or accept its source.

## Persistence, paths and limits

The root contains private `state`, `security`, `scratch`, `artifacts` and
`providers` directories. Initialization refuses an existing project. All CLI
operations hold the same nonblocking exclusive lock. Opening verifies the format
read-only before writer pragmas, checks real SQLite integrity/foreign keys,
immutable object hashes, manifest/entry correspondence and causal ownership.
The embedded product DDL is an exact copy of the admitted schema; a regression
fails if those bytes differ. There are no automatic migrations or downgrades.

The pinned MIT SQLite driver is the sole runtime module. WAL, FULL synchronization,
foreign keys, immediate transactions, one connection and the 1,000-ms busy timeout
are checked. The extension entry point is compiled out. Identity uses typed,
domain-separated SHA-256 and canonical metadata, never a Git object or executable.
All accepted/history roots are retained; the store does not prune source objects.

Snapshots preserve exact bytes, 0644/0755 files, explicit 0755 directories, and
relative symlinks with format-1 logical mode 0777. macOS link permission bits
vary with umask and are not persisted; regular-file/directory modes are exact.
Unsupported regular-file/directory modes and file types fail.
The ASCII path profile rejects case collisions, traversal, missing parents,
symlink ancestors and escaping/cyclic link resolution. Descriptor-relative reads
and writes confine filesystem access. Input and governing roots cannot overlap.
All blobs/metadata are checked before allocating a materialization; failed output
is removed. Source may contain arbitrary bytes, but this CLI never starts them.
Same-UID hostile host processes and hardware power loss remain outside admission.

Applicable limits are enforced: 50 non-directory source entries per tree,
64-KiB files, 1,000 total entries, 1-MiB manifests, 32-MiB retained blob/staging
content, eight composition members, and 256-MiB managed logical bytes, including links and directory metadata.
Before transaction commit the store conservatively reserves room for the database
and WAL, so allocation may block before the exact cap. Hard links are counted
conservatively; this is enforcement, not K05's physical-storage/RSS measurement.
History is paged by immutable-ID cursor, at most 100 records.

[ADR 0014](../adr/0014-bounded-batched-source-reads.md) batches each tree's
bounded referenced-blob reads in one query. Every read still verifies the exact
canonical manifest/typed identity, all source bytes and semantic tree rules,
and the separately loaded entry-table mirror before returning content. SQL
withholds oversized and non-BLOB values; missing/oversized content rejects the read.
Empty/deduplicated files, executable modes, directories and links retain their
semantics. No verified-tree cache survives a read. The
[comparison](../research/qualification/source-read-cost/README.md) establishes
102 versus 3 database calls for the complete fifty-file tree; this is not an
application throughput claim. Final-candidate verification is recorded separately.

The refinement's signed `970498c54ad1387e10b8aab310fa50ea15b55847` recording
passed 372 Go cases across 11 race-tested packages, all thirty normal and six
interruption native lifecycles, authenticated legacy compatibility and the
38-case audit. Source/binary advisory scans reported zero findings. The
[active product record](work-results.json) binds exact executable inputs and
binary/report digests; [qualification](qualification.md) retains the unmet rate
and historical cadence gates. These full runs establish current fixture coverage,
not a controlled end-to-end speedup from the source-read change.

The internal chunk primitive implements contiguous <=32-KiB writes, full-size
staging reservations, final typed-hash validation, atomic chunk/receipt persistence,
empty blobs and changed-payload retry rejection. Incomplete content cannot be a
source reference. It is deliberately not a CLI command: K02 must invoke it inside
a currently authenticated, charter-scoped command transaction. Its test identity
is revoked and unusable; this slice installs no principal or credential.

## Recovery and acceptance boundaries

Backups use the driver's online backup API, close the snapshot, and export a
canonical manifest binding authority, format, generation, logical time and the
snapshot SHA-256 and sorted object digest inventory. Private security files and provider directories are excluded.
Source restore requires a new project, an intact standalone snapshot and valid
source/foreign keys. It preserves history, generates a fresh incarnation, and
keeps mode `recovering`. The stable lock is retained during installation.
Authority/work/credential/evidence/provider/upload/receipt rows cause this narrow
restore to fail. K02–K05 must implement full current-security synchronization,
provider fencing, orphan recovery and activation; this command cannot bypass them.

There is no CLI acceptance command. The internal accepted-head CAS primitive is
exercised with concurrent callers and a real deferred-foreign-key COMMIT failure.
K04 must recheck governing evidence and current epochs inside that transaction,
then couple promotion, request receipts, reservations and plan intents. K01 does
not claim that integration, automatic acceptance or a completed delivery.

## Implemented test traceability

| Admitted source obligation | Actual product tests |
|---|---|
| CV-002 / CV-T01 immutable source, exact filesystem and history | `TestTypedIdentityAndCanonicalRejection`, `TestFilesystemRoundTripAndDestinationSafety`, `TestPersistentSourceHistoryAndRename`, `TestCLISourceLifecycle` |
| CV-003 / CV-T01 causal identity, read/write rejection | `TestBoundsAndReadVersions`, `TestCompositionCausalIdentityConflictsAndReads`, `TestPublishRollbackImmutabilityAndForeignDependencies` |
| CV-T01 path, hash and corruption rejection before output | `TestTreeSafety`, `TestCorruptionRejectedBeforeOutput`, both fuzz targets |
| CV-T01 source CAS, rollback and writer ownership | `TestHeadCASAndActualCommitFailure`, `TestLockPermissionsAndUnsupportedSchema` |
| CV-T01 source/chunk/state bounds and idempotent storage | `TestChunkReceiptsContiguityAndIncompleteSource`, `TestSourceAndManagedStateExhaustionRollback`, `TestManagedBytesCountLinksWithoutFollowing` |
| CV-002 / CV-012 / source portion CV-T11 | `TestKilledWriterBeforeAndAfterCommit`, `TestBackupRestoreSourceAndCorruptSnapshots` |
| Admitted dependency/schema/tool profile | `TestPinnedSQLiteRuntimeAndExtensionBoundary`, `TestRuntimeSchemaMatchesAdmittedSchema`, `TestSourceLimitsMatchAdmittedBudgets`, pinned product lane |

These are native component results with the real driver and compiled CLI package;
they are not a claim that every shared CV-T01/CV-T11 acceptance/accounting/security
case passes. K02 owns current identity, command envelope, lease and receipt scope;
K04 owns governing acceptance and promotion accounting; K05 owns full restored
source/work/provider consistency and the integrated quantitative scenario.

## Reproduce evidence

`make verify` runs repository, research and product lanes. Product tests run with
the race detector and cache disabled, followed by an actual CLI build, nine compiled CLI round-trip/recovery commands, and two
five-second fuzz smoke runs. It checks formatting, vet, pinned Staticcheck and
module integrity. Ordinary CI binds dated advisory/input records offline.

For a changed implementation, run `python3 tools/product-check.py --explore`,
commit executable inputs, explicitly run the networked
`python3 tools/scan-product.py`, then `python3 tools/product-check.py --record`.
Commit evidence separately. The record names the clean candidate whose complete
executable input inventory was tested; edits/additions during execution fail.
Govulncheck v1.9.0 scans actual source/tests and the linked product binary, which
must contain the pinned cgo driver. Go scanning does not inspect SQLite C;
the unchanged admitted C/compiler/license review remains a separate input.
