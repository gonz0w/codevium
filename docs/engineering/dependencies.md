# Dependency policy

A runtime dependency needs a named purpose, owner, license review, security and
release-health check, platform support, upgrade path, and removal/replacement
strategy. Architectural dependencies require an ADR comparing simpler options.
Development-only tools use reviewed versions and integrity hashes.

The foundation inherits FWS's pinned actionlint, ShellCheck, Gitleaks, PyYAML,
and Python baseline. `tools/pins.json` and `tools/requirements-ci.txt` record
artifacts. These are development inputs, not selected product dependencies.
The first Go implementation issue must review the inherited Go pin and pin its
analysis tools. Reusing a suite pin is not an assertion that it is the newest release.

Updates arrive as reviewable changes with updated hashes and validation.
Dependabot covers GitHub Actions and Python requirements; add Go coverage when
a module exists. Never install an unpinned remote script as a bootstrap shortcut.

For [PR #166](https://github.com/gonz0w/codevium/pull/166), the pinned
ShellCheck 0.11.0 Darwin ARM64 executable received SIGKILL on macOS 27.4
in both the development checkout and a fresh isolated installation.
Both copies had the same SHA-256. The [0.12.0 release](https://github.com/koalaman/shellcheck/releases/tag/v0.12.0)
passed the unchanged lint command on that host. All four archive hashes
were verified, with execution tested on Darwin ARM64 only. After
`make tools`, `make test` checks the installed version and requires
SC2086 on an unquoted expansion. A killed linter cannot satisfy that check.
Keep the existing lint gate and refresh pinned tools through the bootstrap.

The [M2 admission review](../research/admission/findings.md) selects the pinned
MIT cgo SQLite binding and its exact local compiler/SDK/core profile, compares
simpler alternatives, records advisory/license evidence and fixes an upgrade and
replacement strategy. Staticcheck v0.8.2 and govulncheck v1.9.0 are development
inputs. The inherited Staticcheck v0.8.1 failed Go 1.27.2 export parsing; the tested
maintenance pin replaces it. Future product qualification repeats the advisory
scan against actual runtime code; the dated research snapshot is not a safety guarantee.

[ADR 0017](../adr/0017-production-server-contracts.md) adopts PostgreSQL 18.6,
pgx/v5 v5.11.0, x/text v0.41.0 and x/sync v0.22.0 for the direct production server.
Its [review](../research/production-server/dependencies.md) covers the exact graph,
licenses, dated advisories, operating cost, owner and replacement path. The server
links pgx without the historical SQLite driver. Actual source plus both linked
runtimes receive structured advisory scans; an empty/errored scan cannot pass.

The read-API contract lane uses the existing Podman VM as a development/CI target,
with an owned pinned PostgreSQL image and cleanup/resource limits. It does not add
Podman to the production server's runtime or qualify that image for production.
`make verify` requires the existing lab VM; it cannot silently skip actual database
checks or create/reconfigure a machine.

`bootstrap-admission.py` also populates the exact root runtime graph before the
offline lane. It verifies both module and metadata hashes against reviewed `go.sum`
in a disposable copy, refuses pin rewrites and runs offline module verification.
A clean CI cache must work; a developer's populated research cache is not a
bootstrap prerequisite.
