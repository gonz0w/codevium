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

The [M2 admission review](../research/admission/findings.md) selects the pinned
MIT cgo SQLite binding and its exact local compiler/SDK/core profile, compares
simpler alternatives, records advisory/license evidence and fixes an upgrade and
replacement strategy. Staticcheck v0.8.2 and govulncheck v1.9.0 are development
inputs. The inherited Staticcheck v0.8.1 failed Go 1.27.2 export parsing; the tested
maintenance pin replaces it. Future product qualification repeats the advisory
scan against actual runtime code; the dated research snapshot is not a safety guarantee.
