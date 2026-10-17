# PostgreSQL server admission research

October 16, 2026. B01, under [ADR 0016](../../adr/0016-production-server-priority.md).
The transaction experiment supports pooled, project-scoped PostgreSQL commands,
durable receipt replay, explicit claim fences and atomic content publication.
It does not establish production factory capacity.

- [Findings and decisions](findings.md)
- [Recorded results and all failed attempts](results.json)
- [Dependency review](dependencies.md)
- [Original scope](experiments/scope.md) and [pre-execution addendum](experiments/scope-addendum.md)
- [Production PRD/EDD/TDD](../../milestones/B-production-server/README.md)

The exact disposable program and orchestration templates are in `experiments/`,
with `.txt` suffixes to keep them out of product module discovery. Copy them to
ignored `.tools/spikes/B01-postgres/`, removing the final `.txt` from `*.go.txt`,
`go.mod.txt`, `go.sum.txt` and `*.py.txt`. Compile the module using pinned Go with
`GOOS=linux GOARCH=arm64 CGO_ENABLED=0`; run that executable inside the actual
recorded Linux VM, not merely as a cross-build. The Python lab tooling uses the
VM's native Podman CLI over its managed SSH connection and labels every owned
resource with a new random token. Run `bootstrap.py up`, `run.py`, `addendum.py`;
if reproducing the retained JSON-snapshot failure, use the corresponding historical
patch, then the final binary and `resume.py` for the bounded export correction.
Always call `bootstrap.py down` even after failure; inspect the ownership record
before retrying setup. Keep credentials and raw working files in the ignored lab.

Each evidence directory binds its actual source/binary hash, outputs, outcomes
and resource samples. Historical `from-final-source.patch.json` files reconstruct
that attempt from the final module: extract its `patch` JSON string to an ignored
file, then `patch -p1` in the module's parent. The first setup
attempt's manifest-list error is preserved separately. No raw credentials, private
keys, model transcript or real provider state is included. Generated model calls
and paid tokens were zero; existing machine operating cost is not claimed zero.
