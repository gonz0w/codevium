# Bootstrap status

As of October 14, 2026, the repository contains the product direction, architecture
research contracts, issue backlog, documentation templates, and foundation tooling.
Publication and verification results are recorded below after setup.

## Implemented scope

- Repository/documentation foundation and GitHub issue synchronization.
- Pinned local tooling, content/configuration/backlog checks, and secret scans.
- Private macOS ARM64 runner management and guarded GitHub Actions workflow.
- [K01 native source store and CLI](../implementation/source-store.md), with native
  component/process-loss/recovery tests and exact product evidence.

## Qualification boundaries

K01 provides source storage, structural composition and source-only recovery.
[K02](../implementation/agent-work.md) now provides local mutual-TLS agents,
checkpoints, leases, restart fencing and current-security/work restore. Infrastructure
planning, independent acceptance, execution isolation, production UI and FWS
deployment remain later capabilities. R11 resolved the DNS checkout
location and pinned all suite references in the qualification manifest.

## Setup evidence

Local `make verify` passes repository/link/configuration validation, the issue
dependency graph, actionlint, ShellCheck, foundation guard regressions, and
Gitleaks. Python source compilation also passes. Tool versions and archive
hashes are recorded in the repository.

Six milestones and 22 issue contracts are published in the private
[GitHub repository](https://github.com/gonz0w/codevium). The initial queue is
linked in [the backlog](../backlog/README.md); current progress lives in GitHub.
The separate `codevium-local` macOS ARM64 runner is registered and its listener
was started on October 14, 2026. It requires restart after reboot.

Each [CI run](https://github.com/gonz0w/codevium/actions/workflows/repository.yml)
identifies the exact source SHA it verifies. Current branch/tag enforcement is
observable in [repository rules](https://github.com/gonz0w/codevium/settings/rules).
The checked-in rule definitions and CI policy describe the intended protections;
the bootstrap issue records the actual API application and verification result.
