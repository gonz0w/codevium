# Source-bound read-API implementation evidence

B02, October 18, 2026. [Capability and limits](../production-server.md).
The retained actual Linux ARM64/PostgreSQL TLS runs exercise two independent
API processes and a replacement. Their scope is read capability and component
security/resource behavior, not the complete production factory or CV-T17 load.

Each run binds exact source copies and hashes, built binaries, pinned compiler/
module/image inputs, native stdout/stderr, cgroup/disk samples and owned cleanup.
Historical source variants are accepted only when they reproduce the recorded
pre-execution SHA-256 inputs. Private configuration, keys, certificates, passwords,
DB dumps and live provider state are excluded.

The initial smoke run passed functional assertions. The next actual maximum-size
transfer run also passed its functional assertions, but review rejected its zero
API-RSS emitter as incomplete resource evidence. Its raw output and review note
are retained; it is not a resource pass. The corrected run requires three positive
kernel high-water measurements, per-process/aggregate caps, final owned DB size
and cgroup memory/OOM checks. Final candidate evidence is recorded in results.json;
no broader platform, capacity, provider or off-host-recovery claim follows.
