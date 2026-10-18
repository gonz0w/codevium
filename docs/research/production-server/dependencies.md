# Production dependency review

Reviewed October 16, 2026 by the Codevium project agent for B01. These are exact
candidate inputs for server admission, not a claim of a qualified deployment.

| Input | Purpose / license / review |
|---|---|
| PostgreSQL 18.6 | Durable concurrent server authority. PostgreSQL License. Official stable release and security notices reviewed; 18.6 includes role-dependent cached-plan/RLS and other security fixes. No extension selected. Official Linux ARM64 Alpine image pinned by manifest digest for this disposable lab only. |
| pgx/v5 v5.11.0 | Maintained Go PostgreSQL protocol client and bounded pgxpool, MIT. Native driver avoids writing a PostgreSQL protocol implementation and a database/sql compatibility layer around the local proof. Actual lab runs use the pure-Go Linux ARM64 build. |
| pgpassfile v1.0.0 / pgservicefile 5a60cdf6a761 | pgx configuration dependencies, MIT. Explicit server-owned connection config must override ambient service/passfile behavior; no agent receives DB credentials. |
| puddle/v2 v2.2.2 | pgxpool's connection resource pool, MIT. Pool/aggregate connection budgets remain application responsibilities. |
| x/sync v0.22.0 / x/text v0.41.0 | Pool coordination and protocol text support, BSD-3-Clause. The fixed candidate selects these exact versions; retain the rejected earlier graph separately. |
| Go 1.27.2 | Existing repository pin, BSD-3-Clause. Probe compiled for Linux ARM64, then actually executed there. Cross-builds alone do not grant any other platform support. |

The [pgx release](https://github.com/jackc/pgx/releases/tag/v5.11.0) and
[project](https://github.com/jackc/pgx) establish release/support scope, not Codevium
behavior. [PostgreSQL 18.6 notes](https://www.postgresql.org/docs/18/release-18-6.html)
and the [security index](https://www.postgresql.org/support/security/) were checked
for the selected stable series. Test exact upgrades; do not assume a major version
or a prerelease is interchangeable. Image OS packages were not independently
vulnerability-qualified; this disposable image is not an approved production base.

[Fixed license snapshots](evidence/dependency-licenses-fixed.json) retain exact text/digests
for runtime and development/test graph inputs downloaded by Go with checksum
verification. Development-only licenses include ISC (go-spew), BSD-3-Clause
(go-difflib/x packages), MIT (testify/pretty/check), and YAML's dual MIT/Apache
notice. Preserve upstream notices when distributing those inputs. No license
obligation is silently transferred into a project-wide license change.

Pinned govulncheck v1.9.0 initially reported reachable findings in pgx's default
x/text v0.29.0 dependency. JSON-mode exit status zero did **not** mean no findings.
The rejected source/binary reports retain findings and raw-output hashes. The
[normalization infinite-loop advisory](https://pkg.go.dev/vuln/GO-2026-5970) is fixed
in v0.39.0; the [PRECIS panic advisory](https://pkg.go.dev/vuln/GO-2026-6629) is fixed
in v0.41.0. Pin x/text v0.41.0 explicitly, parse all structured finding events,
and repeat source/binary scans and affected runtime checks before admission.
That repeat completed: both final structured scans contain zero findings, and
the real PostgreSQL load/fault/content/claim/restore checks passed with the fixed
graph. Module verification, complete module listing, vet and Staticcheck passed.
The initial offline `go list -m all` command also did not pass; runtime compilation
and checksum verification did. Do not infer a complete upstream test-graph check
from successful runtime compilation. The upstream vulnerability database's dated
snapshot is not an OS scan or a future safety guarantee.

The server component owns upgrades: pin module sums and database minor release,
review release/security changes, run current API/transaction/claim/maximum-content
and restore regressions, then the affected capacity/failure matrix. A critical
advisory, unsupported Go/DB version, unbounded content cost or failed project
isolation reopens the decision. Replacing pgx requires porting the concrete SQL
transactions and evidence, not adding a generic storage backend. PostgreSQL remains
the selected authority; another broker/content service/extension/runtime must
justify its measured workload and operating cost in a separate ADR.
