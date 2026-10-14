# Foundation tooling attribution

Foundation conventions and selected development tools derive from
[Aervium Core](https://github.com/gonz0w/aervium-core), formerly BSD Cloud,
at commit `46713e661fcd7c0588d4be3c6f7b869cfc7c38f3`.
The upstream license is BSD-3-Clause, copyright 2026 BSD Cloud contributors.
Its notice and license terms are retained in [LICENSE](LICENSE).

Reused inputs include `bootstrap-tools.py`, `check-repo.py`, `check-repo.sh`,
`check-dco.py`, `pins.json`, `requirements-ci.txt`, `.editorconfig`, commit hooks,
the repository-scoped cache pattern,
the runner archive pin, and the pinned checkout action. Codevium adapts repository
requirements, validates its own backlog, and manages a separate local runner.

Research also reuses the reviewed `bootstrap-go.py` and `go-artifacts.json`
toolchain installation inputs from the same upstream revision.

The UI direction references Aervium Console commit
`fdb5bfd84bc1ec24d04aab00bd37617b234ea396`. No production console assets were
copied; its current source defines a planned visual baseline.
