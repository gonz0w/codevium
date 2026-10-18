# Source-bound read-API implementation evidence

B02, October 18, 2026. [Capability and limits](../production-server.md).
The retained actual Linux ARM64/PostgreSQL TLS runs exercise two independent
API processes and a replacement. Their scope is read capability and component
security/resource behavior, not the complete production factory or CV-T17 load.

Each run binds exact source bytes/hashes, built binaries, pinned compiler/
module/image inputs, native stdout/stderr, cgroup/disk samples and owned cleanup.
`sources.json` reconstructs each input from signed runtime commit `cfc1808` plus
ordered line edits with exact old bytes, avoiding repeated copies of unchanged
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
