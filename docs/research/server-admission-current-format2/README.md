# Current format 2 admission probe source

Continuation for #51/#59, prepared October 30, 2026. **Scoped runtime PASS**:
the exact current-format-2 Go 1.27.3 probe passed all fifteen mechanisms,
including the application-only backup, fresh-anchor denial and current-security
restore. The [Go 1.27.3 evidence](evidence/2026-10-30-go1273/result.json) binds
the reviewed execution descriptor, 1,028-file source manifest, linked probe,
PostgreSQL plan and actual result. Independent result review is CLEAR for this
bounded macOS component. The 1.089-second mechanism observation brings the
preserved cumulative total to 140.926 seconds; total attempt time was 3.686
seconds. The owned 121 process groups and listeners were independently confirmed
absent; private fixture bytes remain retained without disposal. Observed storage
and RSS bounds do not establish native resource or capacity qualification.

The required checker selects only the distinct Go 1.27.3 packet for current DDL
and requires both renewed source and linked-probe advisory captures. Both scans
are complete and PASS with zero findings/errors against the official Go
vulnerability database. Public actionable-event projections bind the complete
capture hashes without suppressing findings. Its existing native read/resource
check remains mandatory and unchanged; component evidence does not close the
full admission, repository, worker, activation or off-host recovery gates.

The [earlier October 30 evidence](evidence/2026-10-30/result.json), manifest,
original README and failed Go 1.27.2 advisory reports remain byte-for-byte intact.
Those scans reported GO-2026-6809, fixed in Go 1.27.3; scanner exit zero never
overrode their findings. Historical inputs and outcomes are not rebound to the
new result. This directory remains outside the archived admission manifest.

The executed Go 1.27.3 source manifest is
`b71d4c4bfcf0214b60a6f831dd5f5afa05438874b73899a9c12eb5b775cc005d`.
Subsequent changes are limited to this README, the existing checker/tests and
new public evidence. The updated full tree was not executed. Neither source
inspection nor credential-free Python checker tests qualify native resources.

The four `.txt` sources were copied from
[`attempt-20261018-082330/module`](../server-admission/evidence/attempt-20261018-082330/module/).
Only `main.go.txt` is amended. Original SHA-256 bindings:

| Archived input | SHA-256 |
| --- | --- |
| `main.go.txt` | `173ab88d6525a249143df2332913d616dbec1e6305b984b00c6b1a5d77429cca` |
| `witness.go.txt` | `e8f9ae08a18166cce74bc74f8f1d8d196fdb7f44b763655179255b81fe5486cf` |
| `go.mod.txt` | `529637b843e9967192a29e0f08a2987e628c9beebb7017a6f38345b2c2dd4dc1` |
| `go.sum.txt` | `c2c166df6935b51e60ddf8035751a119563efc9a6824241fb914e322a6f08ebe` |

The intended DDL is the unchanged current
[`schema.sql`](../../milestones/B-production-server/schema.sql), identical to
[`internal/server/schema.sql`](../../../internal/server/schema.sql), SHA-256
`ffd9dfa82641ae9fa82140d9ca0eeb20bbf38e4acf2b69e9ac5898f25596b606`.
No archived DDL or orchestration is copied or rewritten.

The candidate retains all 15 named assertions and the existing `init`, `revoke`
and `restore` sequence: old application-only backup, revocation and monotonic
external probe witness, fresh-anchor denial, then current-security restore with
content/receipt checks and retained recovery debt. It inserts schema version 2.
Within existing assertions it additionally checks that worker facilities,
allocations and transitions start empty and that API SELECT on those tables is
denied. It creates no worker job, facility, allocation or transition model and
does not exercise transition triggers or qualify an actual worker.

`codevium_worker` and `codevium_admin` are NOLOGIN capability roles with no
password or elevated role attributes. Only `codevium_api` receives the reused
`B01_PG_PASSWORD` from the future fixture's existing private `private.env`;
its SQL `VALID UNTIL` is at most one hour. Initialization also bounds the existing
fixture-owner `codevium_lab` login to one hour without changing its password or
bootstrap privileges. Catalog checks fail closed on missing, expired or excessive
login lifetime and incorrect API/capability role attributes. Login expiry bounds
new authentication, not the lifetime of established sessions; future execution
still requires its descriptor's process bounds and owned shutdown.

Connections use only `filepath.Join(current working directory, "socket")` with
the exact `B01_PG_PORT` and existing private password; inherited fallback hosts
are cleared. TLS is unused on this private Unix socket. The candidate adds no TCP
endpoint and makes no external transport downgrade. It requires native
Darwin/arm64, uses GOMAXPROCS=2, and interprets Darwin `Maxrss` as bytes. The
512-MiB RSS assertion is an observed soft bound, not hard resource or capacity
qualification.

The unchanged test witness remains external to the database in the probe parent
directory: `keypair()` reads `witness-key`, or generates and writes a test key if
absent; `init` creates the private witness directory and publication writes,
fsyncs and locks its chain files. These effects occurred only in the approved private fixture. They establish
no production issuer/API custody or independently protected storage. No new custody architecture is proposed.

Any further execution needs a matched, reviewed execution descriptor and
applicable fixture authority; the completed grant is not reused. This source is no permission to reuse the archived
Linux/Podman driver, create credentials/services/VMs, invoke PostgreSQL, generate
keys, delete retained fixtures or retry automatically. No new execution is
authorized by this continuation. Public activation, issuer/provider changes,
native worker/guest work, publication/protection changes and resource/capacity
acceptance remain outside scope; required checks and separate review remain open.
