# Source-bound server API implementation evidence

B02, October 18, 2026. [Capability and limits](../production-server.md).
The retained actual Linux ARM64/PostgreSQL TLS runs exercise two independent
API processes and a replacement. The historical directory name is retained for links. Later runs add binary
publication, durable receipts and lost-COMMIT/API-death recovery. Their scope is
content capability and component security/resource behavior, not the complete production factory or CV-T17 load.

Each run binds exact source bytes/hashes, built binaries, pinned compiler/
module/image inputs, native stdout/stderr, cgroup/disk samples and owned cleanup.
`sources.json` reconstructs each input from its recorded base commit plus
ordered line edits with exact old bytes (new files explicitly prove absence at
that base and apply one insertion into empty bytes), avoiding repeated copies of unchanged
source. The checker reconstructs every variant and verifies its pre-execution
SHA-256; current Go/SQL/module inputs must match the primary native run. Private configuration, keys, certificates, passwords,
DB dumps and live provider state are excluded.

The initial smoke run passed functional assertions. The next actual maximum-size
transfer run also passed its functional assertions, but review rejected its zero
API-RSS emitter as incomplete resource evidence. Its raw output and review note
are retained; it is not a resource pass. The corrected run requires three positive
kernel high-water measurements, per-process/aggregate caps, final owned DB size
and cgroup memory/OOM checks. Final candidate evidence is recorded in [results.json](results.json);
no broader platform, capacity, provider or off-host-recovery claim follows.

The first CI attempt failed before runtime execution because its isolated cache
contained only the historical SQLite graph. [The retained review](ci-cache-review.json)
records the failure and fresh-cache reproduction. Bootstrap now fetches only the
frozen complete runtime graph, checks both artifact and module-metadata sums, and
proves offline verification without editing tracked pins. Runtime checks remain
offline; their executable input hashes are unchanged.

The publication extension retains three rejected development attempts: the first
asserted a decoded JSON null RawMessage was a nil slice; the second corruption
fixture overwrote every newly published blob with a different length; the third
let a competing maximum GET win admission before a stalled PUT. Corrections use
an explicit null oracle, an exact corrupted-row predicate and observed HTTP
100-continue synchronization. These are failed fixture runs, not passing evidence.
The primary passing run binds the corrected implementation and independent byte,
SQL, wire and process oracles. Per-connection retained-buffer stress, operational
restore and full production load remain open.

After PR #53 was squash-merged and its branch deleted, archive indexes were
rebased onto merged main commit `1ce25fe`. Reconstructed executed bytes and
SHA-256 inputs remain identical; the base is now reachable in a fresh clone.
This avoids depending on local objects from a deleted integration branch.

The [assembled publication check](publication-qualification.json) records the signed
`089ec85` candidate: `make verify PRODUCT_CHECK_ARGS=--record` passed, including
61 Python tests, 411 Go cases across 12 race-tested packages, three fuzz targets,
all six interrupted and thirty normal native lifecycle scenarios, the 40-case
reviewed audit, and the final PostgreSQL publication/recovery lab. Complete M2
and production qualification remain false. All eleven owned attempts are cleaned.

Run `cc15eab680ba4c32b7f6aed0e2965450` on November 29, 2026 exercised the integrated source tree `5b8c870187b617643528178bbfb180f3d0535894` against PostgreSQL 18.6 on Linux ARM64. Its 185 captured files use PR head `1b325c93d76a59d72a485f0efec6c2259e72d4c0` as their reconstruction base. Container and volume lookup returned absent, and a separate guest check confirmed removal of the private directory. Earlier run records retain their original bases and results.
