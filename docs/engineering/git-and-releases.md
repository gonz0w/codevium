# Git workflow and releases

Git hosts Codevium's bootstrap development. The product's native source model
is selected separately and must not inherit Git's branch/commit interface by default.

Use trunk-based development, short-lived branches, and coherent PRs after the
initial foundation commit. Titles use `<type>(<scope>): <imperative summary>`;
types are feat, fix, docs, test, refactor, perf, build, ci, chore, revert.

Canonical commits and release tags are verified/signed. Every contributor commit
has its author's DCO trailer. Use squash merging while preserving contributor
and final author sign-offs. Agents leave PRs open unless merge is authorized.
The solo repository requires checks and resolved conversations, without claiming
independent review by the same account.

Releases use SemVer-style `vMAJOR.MINOR.PATCH` tags, immutable tags, checksums,
artifact provenance, dependency/SBOM records, supported platform/provider coverage,
and upgrade/recovery notes as applicable. No binary release exists yet.
