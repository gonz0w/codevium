# Current format 2 admission probe source

Source-only continuation for #51/#59, prepared October 30, 2026. **Runtime NOT RUN**:
the copied source passed pinned, offline Darwin/arm64 compilation and formatting;
the probe itself was not executed. No database command, fixture, credential, key
or listener was created by this change. This directory is outside the archived admission manifest so the
historical inputs, outcomes, budgets and 15-assertion evidence remain intact.
It supplies a reviewable candidate for a future full backup/revoke/restore run;
it does not update admission or resolve the required checker's current-DDL versus
archived executed-DDL mismatch.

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
fsyncs and locks its chain files. These are future runtime effects, not effects
performed here. They establish no production issuer/API custody or independently
protected storage. No new custody architecture is proposed.

Execution needs a separately matched, reviewed future execution descriptor and
explicit fixture authority. This source is no permission to reuse the archived
Linux/Podman driver, create credentials/services/VMs, invoke PostgreSQL, generate
keys, delete retained fixtures or retry automatically. No new execution is
authorized by this continuation. Public activation, issuer/provider changes,
native worker/guest work, publication/protection changes and resource/capacity
acceptance remain outside scope; required checks and separate review remain open.
