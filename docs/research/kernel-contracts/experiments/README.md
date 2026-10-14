# Executable research fixtures

These standard-library Go tests compare candidate contracts. All model code is
test-only and has no product callers. Disposable controller/provider state uses
temporary directories. Process-kill tests distinguish controller intent from
provider effect and controller receipt; they do not simulate power loss.

Run from the repository with `make research-tools research`. The runner checks
the pinned toolchain, formatting and vet, then runs tests under the race detector
with Go's test cache disabled. It writes a sanitized report under ignored
`.tools/research/`. Use `python3 tools/research-check.py --record` from a clean
fixture commit to update the tracked evidence record after changing fixture inputs.
During development, `--explore` runs changed inputs and writes only ignored reports;
it never rewrites the tracked result or bypasses the default CI digest check.
