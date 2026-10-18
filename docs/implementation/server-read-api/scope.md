B02 first read-API capability, declared October 18, 2026 before actual execution.
Authority: B-production-server admission / ADR 0017, issue #51. Actual PostgreSQL
TLS plus two independent Linux ARM64 API binaries; current project/charter/source
access, persistent-connection revocation/rotation, fresh-anchor denial, source
integrity and process replacement. No source mutation, worker, throughput or full
BS-T01..10/CV-T17 gate is claimed. All negative/failed attempts are retained.

Per attempt: 180 measured seconds, native test/process group capped at 120+5 kill
seconds; setup <=600 seconds, same pinned image <=512MiB compressed. Existing
Podman VM only, new UUID-labelled B02 container/volume/private directory; no other
VM/container/service changes. DB 2CPU/768MiB/64 connections, owned data <=256MiB,
new footprint <=1GiB, free VM disk >=4GiB. Go GOMAXPROCS=4; candidate API resources
remain <=512MiB each/1GiB aggregate and control test <=512MiB, reported as sampled
where measured. No model/paid/provider calls or sibling changes. All credentials
and certificates generated solely in the private owned lab; cleanup every attempt.
Build/hash exact current inputs before execution, preserve source changes/failures,
and invalidate a run if its inputs change. This fixture's privileged SQL seeding
and authority fault injection are not a production installer or Admin controller.
