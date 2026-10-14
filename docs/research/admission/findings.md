# Native dependency and transport admission findings

R13, October 14, 2026. Declared profile: macOS 27.0 / Darwin 27.0.0 ARM64,
Go 1.27.2, Apple Clang 21.0.0 (clang-2100.3.20.102), SDK 27.0. These native
mechanism probes do not implement or qualify the integrated M2 product.

## Dependency decision

Select `github.com/mattn/go-sqlite3 v1.14.52`, commit
`b0be46fa28d17ee0b65c79774ac0dad84b6db068`, for the bounded local proof.
Its Go module has no transitive runtime Go requirements. The module checksum,
Go-mod checksum and license/amalgamation SHA-256 values are pinned in
[experiments/pins.json](experiments/pins.json). cgo/Clang and the platform C runtime
are explicit build/runtime dependencies; this is not a pure-Go/static portability
claim. Compile the bundled core, not the host SQLite library, and use
`sqlite_omit_load_extension`. Effective SQL verifies extension loading is absent.

The binding is MIT; its notice is retained in
[driver-LICENSE.txt](experiments/driver-LICENSE.txt) and repository NOTICE.
SQLite's core is [public domain](https://sqlite.org/copyright.html); that does not
replace the binding's license. Codevium's source/state maintainers own upgrades,
vulnerability review, migration/restore validation and license retention.

| Alternative | Consequence / decision |
|---|---|
| Standard library alone | Provides database/sql but no SQLite driver; cannot execute the selected transactional storage design. |
| Selected cgo binding | Small Go dependency graph and actual native backup/transaction/cancellation APIs; requires admitted native compiler/SDK and per-platform tests. Select for the local proof. |
| modernc.org/sqlite | Avoids a C compiler through translated Go/C runtime support; its own docs call out the exact libc dependency. More runtime modules/tooling to admit. No comparative performance claim; retain if measured portability/operation needs justify changing. |
| Service-backed PostgreSQL or external blob service | Adds deployment/authentication/backup boundaries to a one-authority proof. No evidence that those operating costs are needed here; defer. |
| Hand-written SQLite wrapper | Would add ABI/lifetime/cancellation/backup maintenance without evidence of a missing capability; reject for this slice. |

Primary sources accessed October 14: driver
[release v1.14.52](https://github.com/mattn/go-sqlite3/releases/tag/v1.14.52),
[pinned license](https://github.com/mattn/go-sqlite3/blob/v1.14.52/LICENSE),
[security policy](https://github.com/mattn/go-sqlite3/security), and
[modernc documentation](https://pkg.go.dev/modernc.org/sqlite).
No sibling native evidence or upstream platform list qualifies Codevium BSD support.

## Version/security review and upgrade strategy

Keep Go 1.27.2. The official
[release history](https://go.dev/doc/devel/release#go1.27.2) records its October
security patch; the existing archive checksum remains the suite-reviewed pin.
The selected binding is the latest v1.14.x release observed on this review date;
its security policy supports only the latest release on that line. It bundles
SQLite 3.53.4 with the exact source ID already used by the earlier Python research.
SQLite [release history](https://sqlite.org/changes.html) also lists 3.54.0,
released October 9; driver-latest does not mean latest SQLite. Do not claim otherwise.

The upstream [CVE table](https://sqlite.org/cves.html), as retrieved for this
review, lists fixes through the relevant 3.53 maintenance line (including the
3.53.2 fixes) and is not a complete guarantee against undisclosed C defects.
M2 accepts only fixed parameterized SQL and owned synthetic data; arbitrary SQL,
loadable extensions, hostile database imports and production workloads are excluded.
The build verifies the actual core source/version instead of inheriting a host
library silently. Refresh the driver/core/advisory review before broadening scope.

[security-review.json](security-review.json) records pinned govulncheck v1.9.0,
its build-module checksums, exact Go/schema inputs, official advisory DB timestamp,
source and actual-linked-binary SBOMs and zero reported Go findings. Source/module
SBOMs omitted the cgo module in this experiment, so source success alone was not
accepted as driver coverage; the binary SBOM explicitly includes v1.14.52. Go
analysis does not analyze bundled C or certify absence of vulnerabilities. Raw
responses remain ignored local evidence with recorded hashes. The dated snapshot
must be rerun against the implemented runtime before K05/release.

The inherited Staticcheck v0.8.1 failed before analysis: its importer supports
export format 4, while Go 1.27.2 produces version 5. Select MIT
`honnef.co/go/tools v0.8.2`, checksum-pinned, instead of disabling analysis or
importing the sibling's entire tool graph. The upstream
[2026.2.2 release](https://github.com/dominikh/go-tools/releases/tag/2026.2.2)
explicitly fixes this compatibility issue. The failed attempt is part of the
record; only the new native analysis run can satisfy the gate. govulncheck v1.9.0 and its Go x/* build dependencies are development
inputs under BSD licenses, not product runtime libraries. Native research runs
format/vet/Staticcheck/race. Parser/security fuzzing and current-runtime vulnerability
scanning remain required K01–K05 qualification gates, not replaced by this spike.

Updates must change reviewed module/source hashes, regenerate native/advisory
records and rerun transaction/process-loss/backup/restore/TLS tests. Dependabot
tracks the test module, but an automated version proposal is not automatic
admission. Keep the binding behind a private state/backup adapter; replacement
requires a versioned migration/backup compatibility proof. No production DB wire
API or binding-specific type is exposed to agents.

## Observed native storage behavior

The driver reports the pinned SQLite core/source ID and effective WAL, FULL,
foreign-key and schema settings. Two database/sql connections accepting one base
produce one winning COMMIT, one stale rejection, one operation and one reservation.
Duplicate request identity returns its historical result without charging again.
Changing current trust/policy or aborting a later operation insert rolls back
source, accepted generation, accounting and receipts together. Immutable update
triggers prevent rewriting accepted source/policy rows.

A worker is killed while a write transaction is open and after COMMIT respectively.
Reopening observes old/no-operation or committed/source+reservation+intent state;
integrity/foreign-key checks pass. Actual native backup restores source bytes,
request history and unfinished operation/accounting together. Activation copies
current revocation, uses a new incarnation, clears/advances ownership and marks
dispatched work unknown. Unsupported schema is rejected by the probe's startup
guard. A long recursive SQL statement is interrupted by context deadline and the
connection remains usable. These are process-loss observations, not power-loss tests.

Publishing/fsyncing a current security journal and stopping before DB synchronization
leaves an epoch mismatch that rejects acceptance. Synchronizing the revocation
still denies the old principal; removing the journal also denies work. The full
product activation/provider-inventory workflow remains an implementation gate.
The SQL tests use fixed driver probes and simple fixture IDs, not the complete
canonical source/authority/evidence acceptance engine specified in the EDD.

## Observed native transport behavior

Ephemeral loopback TLS 1.3 uses a synthetic CA and client/server certificates.
Verified fingerprint plus exact principal URI mapping determines identity; a
forged agent header does not. Missing, foreign-CA, unregistered and mismapped
identity fail. Rotation permits a new registered fingerprint/epoch, while old
revoked credentials fail both reused and new connections. Injected wall-clock
expiry is explicitly tested on an actually reused HTTP connection. TLS 1.2 fails.

Go's [TLS configuration contract](https://pkg.go.dev/crypto/tls#Config) documents
certificate verification and connection callbacks. Request-level current registry/
expiry checks are still required because a persistent connection can outlive a
revocation. The product must also recheck scope/epoch in the authoritative command
transaction; the separate protocol, SQL and TLS probes are inputs to that integrated
gate. Production enrollment/key custody, remote cloud routing and tenant isolation
are not qualified here. Fixtures use fixed synthetic clocks and ephemeral keys,
close transports/listeners and never store private material in tracked evidence.
