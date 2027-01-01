# Source CI admission and recovery

The owner selected the [C01 transition](https://github.com/gonz0w/codevium/issues/56#issuecomment-6716523368)
after reviewed offline policy and actual bootstrap checks. [PR67](https://github.com/gonz0w/codevium/pull/67)
integrated the adapter; standing canary [PR68](https://github.com/gonz0w/codevium/pull/68)
closed unmerged after genuine positive/negative observations. Ordinary checks were
restored and the bootstrap freeze retired only after canonical identity, standing
proof, cleanup and separate final review. [Issue56](https://github.com/gonz0w/codevium/issues/56)
owns evidence, historical failures and remaining documentation acceptance. This
completed transition authorizes neither another bootstrap nor another PR merge.

## Standing scope and gates

Reuse the same registered macOS ARM64 executor, immutable checkout action,
read-only token, contributor gates and existing pinned tools. Its custom label is
`codevium-c01-source`; the old `codevium-local` custom label is absent. Preserve
built-ins/name/registration. Source eligibility must not also admit legacy native
selectors. Registering/relabeling a runner needs its applicable authority.

Authorized project agents/controllers may admit reviewed routine source dossiers
within standing authority and each work item's finite CI budget. No new human
decision or protected policy edit is needed per document. A dossier grants neither
merge nor native authority; existing per-PR merge rules and native holds remain.

| Job | Standing behavior |
| --- | --- |
| `repo-hygiene` | Execute source checks; accept admitted `SOURCE_ONLY`. `FULL_REQUIRED` keeps native held; `POLICY_REVIEW` needs a separate transition. |
| `pr-title` | Apply the title contract after numeric repository/owner admission. |
| `dco` | Check exact author sign-offs over base..head after verifier admission. |
| `c01-bootstrap-source` | Require exact bootstrap admission. Ordinary `bootstrap: null` fails this distinct, nonrequired job. |

Ordinary required contexts are `repo-hygiene`, `pr-title` and `dco`, from Actions
app15368. A retained bootstrap failure can coexist with three passing ordinary
gates; do not claim a wholly green workflow or substitute skipped success.
The adapter runs no `make verify`/`make qualify`, native, server or observer workload.
Push/manual/observer events fail before checkout. Product commands, budgets,
historical evidence and applicable qualification remain in force.

## Independently admitted source

Before helpers run, an inline standard-library seed reads an external owner-only
regular dossier. It rejects duplicate fields, tracked dirt, untracked input and
mismatched workflow/tool/hook/verifier bytes. The immutable verifier root must be
independently admitted; the candidate cannot exempt itself. This trusted-maintainer
boundary is not an OS sandbox against a maintainer replacing controls or tools.

The authorized controller installs
`RUNNER_TOOL_CACHE/codevium/c01/admission.json`, mode `0600`, parent `0700`.
Its closed schema contains:

- Integer `schema: 1`, numeric `repository_id` and `owner_id`.
- `trusted_revision`: independently reviewed full verifier commit.
- `expires_at`: UTC epoch, later than execution and at most24 hours away.
- `toolchain_sha256` and `executor_profile`: actual admitted tools/executor.
- `policy`: exact reviewed post-image contracts from the [manual](ci-policy.md).
- `native_hold`: nonempty existing hold; there is no native-allow flag.
- `bootstrap: null` for ordinary work. Exact bootstrap objects need a separately
  admitted PR/base/head/tree/whole-patch transition, not an old trial allowance.

The generated root `.tools` cache symlink is covered by exact `/.tools`; unrelated
untracked input still fails. Admission checks existing binary digests/artifact
markers, Python/PyYAML versions and pin-file digests without installing missing
tools. No API key, model or extra runtime is part of admission.

## Real source checks

```sh
make check lint secrets
.tools/venv/bin/python3 -m unittest discover -s tools/tests -p 'test_ci_*.py' -v
.tools/venv/bin/python3 -m unittest discover -s tools/tests -p test_foundation.py -v
.tools/venv/bin/python3 -m unittest discover -s tools/tests -p test_observer_diagnostics.py -v
python3 tools/check-dco.py <full-base-sha> <full-contributor-head-sha>
```

The audited closure includes archived B01 source-evidence integrity, not a fresh
native experiment. Selected unit modules use owned fictional fixtures and bounded
helpers. A closure change needs policy review. The adapter applies the title
contract and reinspects source/admission/tool bindings after checks. Missing,
failed/skipped results, expiry, drift or unknown cleanup fail acceptance. Each
command group has a240-second bound and owned group termination; this does not
enlarge the work item's total listener allowance.

Logs and step summaries report complete binding, commands, source outcome, route,
native `NOT_RUN`, admission `HELD` and acceptance. `BOOTSTRAP_SOURCE_ONLY` is neither
ordinary hygiene nor native qualification. Manual fixture output is not live CI.

## Run a bounded source batch

1. Select related work and a finite check budget in its issue. Review exact
   post-images under standing authority. Unknown/product inputs need stronger
   qualification; verifier/workflow changes need their separate transition.
   Group related pushes instead of testing each edit.
2. Read actual PR/base/head/composed merge/tree/workflow/verifier identities and
   independently review the dossier. A regenerated provider merge needs proved
   ordered base/head parents, exact reviewed tree and verifier bytes; a replacement
   scalar alone is insufficient.
3. Prove the existing runner offline with only source eligibility. Audit the full
   pending queue and current legacy selectors. Install only the owned short-lived
   external dossier with `bootstrap: null` for ordinary work.
4. Queue the selected source event while offline, then audit actual jobs, labels,
   source and expiry. Reenable alone does not replay disabled events. Start the
   listener with an independent finite deadline after admitting the exact queue;
   stop on unknown work/effects.
5. Inspect genuine required checks and app/source bindings, actual commands and
   truthful native holds. Expiry, failure or exhaustion never renews an attempt or
   justifies a synthetic status.
6. Stop only owned work within its allowance; prove process-group absence and
   offline/nonbusy state, remove/expire only the owned dossier, then verify the
   final queue and selected controls. Retain source eligibility and leave the
   listener offline between batches. Preserve failures and unknown cleanup;
   never cancel unrelated work or remove its artifacts.

## Control changes and recovery

C01 used a distinct temporary required context for one exact approved squash,
restored the freeze first, verified full canonical author/trailer/signature/tree
and sole parent, then qualified standing hygiene before restoring ordinary gates
and retiring the freeze. Before main publication, the owner explicitly accepted
the observed canary attribution and its listed target/message/source differences;
this was not a provider guarantee. Canonical readback was a consistency check,
not first discovery of the author's identity.

Future verifier/workflow, required-check, permission, freeze, selector or merge
changes need actual authority and reviewed transition/rollback. A content dossier
or completed activation supplies none. Source results cannot clear native failures.

A routine source-check failure stops its run without changing repository controls.
For an admitted control transition's failure or uncertain provider effect, use its
approved freeze-first recovery, pause admission and reconcile only owned work.
Prove offline state before native-eligibility restoration; do not reactivate an
old full workflow while native work is held. Restore captured writable settings
only under recovery authority and verify them. Unknown mutations need
reconciliation, never blind retries. Source reverts need checks/authority; force
pushes, forged passes and history rewrites are not recovery shortcuts.

## Isolated runs for the title fix and agent documentation

The [bounded owner decision](https://github.com/gonz0w/codevium/issues/171#issuecomment-8290284732)
covers #177 and #172 only. Leave `CODEVIUM_C01_TARGET` absent outside admission.
Its format is `pr-<number>-<full-base-sha>-<full-head-sha>`. Check the remote
source, independent review, toolchain and actual merge before execution.
A matching variable alone cannot authorize work.

For an owner-authored, same-repository first attempt to main without the product
label, an exact binding selects the dedicated repository runner. Its only
custom label is `codevium-c01-isolated`. Never add the shared or product labels.
Use fresh private caches and the existing C01 admission format. Keep this
runner offline until all four jobs match the one selected event and no other
job is eligible. Limit the listener to 20 minutes and cleanup to two minutes
per PR. Preserve unrelated runs, including pending main pushes.

- For #177 only on base `2bea91846af48a1f25ab6ca02c5dd6bc1a8cd61e`, separately
  review and admit the complete candidate verifier and binary patch. Require
  the external bootstrap object to match PR, base, head, tree and patch digest.
  Both hygiene and the separate bootstrap job run the existing bootstrap
  verifier. Require both to pass, along with title and DCO. This is a
  one-time policy transition. It leaves the standing classifier unchanged.
- After verifying the signed canonical merge, update #172 to that base.
  Recheck the reviewed document bytes and pin their exact hashes. Use the
  canonical verifier, ordinary standing hygiene and null bootstrap. The
  separate nonrequired bootstrap job must refuse absent bootstrap admission.

Inspect the actual job results and bindings. Keep native checks held. On drift,
unexpected eligibility, failure or expiry stop the affected run. Verify the
owned listener has stopped and is offline, then retire its admission, binding
and registration. Preserve other controls. Reverting the workflow requires
a separate reviewed transition. No standing activation or repeat is granted.
