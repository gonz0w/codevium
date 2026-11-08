# C01 activation and rollback candidate

Status: unpublished source for review, not activated. The owner selected this
[workflow/rollback preparation](https://github.com/gonz0w/codevium/issues/56#issuecomment-6715321100)
after the approved [offline policy](ci-policy.md). Main still uses its original
[CI contract](ci.md); this document grants no execution or control change.

## Proposed first activation

Keep the checkout pin, existing registered macOS ARM64 executor, read-only token, contributor
title/DCO rules and full product commands in the Makefile. Add no dependency,
hosted runner, model/API call or status writer. Source jobs reuse existing pinned
tools; missing tools fail instead of installing them.

The scoped cache is attached as the generated root `.tools` symlink. The exact
`/.tools` ignore rule covers that link and an ordinary cache directory. Checkout
hygiene still rejects unrelated untracked input; do not add a broad exemption to
make an unexpected file disappear.

## Source selector decision — preparation only

On 2026-11-07 the owner [selected bounded isolation fix preparation](https://github.com/gonz0w/codevium/issues/56#issuecomment-6715900160).
This replaces the earlier fixed-custom-label candidate choice: the four source
jobs request `self-hosted`, `macOS`, `ARM64` and `codevium-c01-source` on the same
registered executor. The proposed source admission removes `codevium-local` while
that executor is online, so the frozen legacy native selectors cannot match it.
Adding the source label without removing the old custom label is insufficient.

The earlier paused-workflow attempt stayed queued with matching labels and was
cancelled without executing jobs. Its positive case was not run. This observation
does not prove the scheduling cause. Selector isolation permits a later admitted
source trial with the workflow enabled; it does not renew the failed trial.

This selection authorizes source/tests/docs/review only. Live runner labels,
workflow state, source publication, new trials, main rules and merge remain outside
this preparation. A new source head/tree needs a new reviewed verifier root and
dossier; old source or attribution evidence is not silently rebound to it.

| Job | Proposed behavior |
| --- | --- |
| `repo-hygiene` | Execute source checks; accept only admitted `SOURCE_ONLY`. `FULL_REQUIRED` retains its native hold. `POLICY_REVIEW` cannot approve itself. |
| `pr-title` | Existing title contract, with numeric repository/owner admission. |
| `dco` | Existing exact-author base..head check, after verifier admission. |
| `c01-bootstrap-source` | Distinct source-only boundary bound to one PR/base/head/tree/patch. Execute for every PR and fail other candidates, instead of returning a skipped required success. |

This first activation admits **no native or observer execution**. Product changes
still need full real qualification and cannot merge with the held result. The
unchanged `make verify`/`make qualify` commands are not run by this adapter. Native
authority, budgets and executor wiring remain separate work. Push and manual
dispatch fail before checkout, including the distinctly named observer job. This
initial restriction is part of the proposed owner decision; it renews no budget.

## Independently admitted source

Before repository helpers run, an inline standard-library seed reads an external,
owner-only regular admission file, rejects duplicate JSON keys, and compares the
complete workflow/tool/hook/verifier root with an admitted immutable commit. It
rejects tracked dirt and untracked inputs. All three helper jobs use the same seed.
This preserves the existing trusted-maintainer model, not an OS sandbox against
a maintainer who can replace the workflow, cache or security settings.

An authorized operator/controller installs
`RUNNER_TOOL_CACHE/codevium/c01/admission.json`, mode `0600`, parent `0700`.
Its closed schema contains:

- Integer `schema: 1`, numeric `repository_id` and `owner_id`.
- `trusted_revision`: independently reviewed full source commit.
- `expires_at`: UTC epoch seconds, later than execution and at most24 hours away.
- `toolchain_sha256`: actual admitted existing executables and source-pin digest.
- `executor_profile`: admitted executor identity.
- `policy`: exact reviewed post-image contracts from the offline manual.
- `native_hold`: existing nonempty hold reference; there is no native-allow flag.
- `bootstrap`: null, or exact `pr_number`, `base`, `head`, `tree`, `patch_sha256`.

This patch installs no admission. The private proposal provides a deliberately
expired draft until the owner selects its window and provider-assigned PR. Routine
dossiers may be admitted by an authorized project agent/controller within standing
scope; no human approval or protected policy-file edit is required per document.

The adapter binds provider metadata, actual checkout/merge composition, workflow
root, complete diff, content contracts, existing tools and expiry. Before merging,
the coordinator must independently read current PR/base/head and required checks.
There is no HTTP adapter, control writer or merge client in this patch.

## Real source checks

```sh
make check lint secrets
.tools/venv/bin/python3 -m unittest discover -s tools/tests -p 'test_ci_*.py' -v
.tools/venv/bin/python3 -m unittest discover -s tools/tests -p test_foundation.py -v
.tools/venv/bin/python3 -m unittest discover -s tools/tests -p test_observer_diagnostics.py -v
python3 tools/check-dco.py <full-base-sha> <full-contributor-head-sha>
```

The audited closure includes archived B01 source-evidence integrity, not a fresh
native experiment. The selected tests use owned fictional Git/provider fixtures and
bounded harmless helpers. A closure change requires policy review. The adapter
also applies the title contract and reinspects input/admission/tool bindings after
checks. Missing/failing/skipped outcomes, expiry, drift or uncertain interrupted
cleanup fail acceptance. Source command groups have a240-second bound and owned
group termination; interruption never becomes a successful cleanup assertion.

The job log and step summary contain JSON with complete binding, source outcome,
route, actual command observations, native `NOT_RUN`, admission `HELD`, hold and
acceptance. Bootstrap output says `BOOTSTRAP_SOURCE_ONLY`; it never supplies native
qualification or ordinary hygiene PASS for its own policy change. Offline tests
and local checks do not demonstrate live GitHub enforcement.

## Proposed control order

The private proposal binds exact source, workflow/patch hashes, captured controls
and writable payloads. Subject to separate owner authority and fresh checks:

1. Keep main frozen and runner offline. Capture the current full label set,
   workflow, protections and pending work. Pause the existing workflow before
   publishing the exact newly reviewed head to the existing bootstrap PR under
   its separate authority. Do not cancel unrelated work or emit an unapproved run.
2. Establish full final squash author identity before main publication admission.
   The earlier disposable [PR66](https://github.com/gonz0w/codevium/pull/66) is one
   observed operation, not a guarantee or exact-source proof for a changed head.
   Explicit API email alone does not prove its name. Bind the complete author and
   matching trailer, account/contributors, selected operation and accurate message;
   obtain explicit acceptance of relevant changed conditions. Do not rerun the
   earlier probe or infer native evidence from it. Uncertain identity holds main.
3. Read actual current PR/base/head/merge/tree/workflow identities and separately
   review the short-lived admission at the new verifier root. GitHub can regenerate
   a preview merge on unchanged-head reopen: revalidate ordered base/head parents,
   exact tree and verifier bytes, then bind actual event/workflow identities.
4. While runner is offline, add `codevium-c01-source` and remove only its old
   `codevium-local` custom label under explicit label-transition authority. Preserve
   the three built-ins, registration, name, tools and permissions. Read back the
   complete expected set; audit current pending and known native selectors before
   startup. Any legacy native request that could match this set stops admission.
5. With a newly selected finite allowance, enable the workflow and queue only the
   exact PR run while the source-isolated listener is offline. Enabling alone
   replays no event: use a separately admitted exact source push or close/reopen
   the unchanged-head PR, never an extra commit or held manual dispatch. Audit
   actual queued work before admitting the existing listener. Leave the workflow
   enabled while observing the admitted source jobs; stop on unknown work. Require
   real negative/positive bootstrap binding results and title/DCO from app15368.
   Ordinary hygiene truthfully fails `POLICY_REVIEW` on this policy patch.
6. Stop owned jobs/listener within the selected budget and prove offline/process
   cleanup before restoring native eligibility. Restore only the captured custom
   labels: add the original label and remove the owned source label while offline.
   Read back exact state. Retain every failed/unavailable result. Restore a paused
   workflow only with safe queue/offline checks; expired admission grants nothing.
7. Only after real source proof and a separate main decision, replace hygiene's
   required context in main ruleset25105730
   with `c01-bootstrap-source`. Preserve all other rules/no-bypass actors. Recheck
   exact PR/head/base/tree/author/checks/queue, then briefly disable only update
   freeze25500336 for that one approved squash. No ordinary product merge, admin
   bypass, forged status or force push is allowed.
8. Immediately restore the freeze; verify canonical tree/sole parent, full author
   and trailer, signature, required checks and controls. Unknown responses mean
   freeze first and reconcile, never blindly retry. Preserve the contributor
   branch until canonical-root admission is installed with bootstrap null.
9. Prove standing hygiene on one admitted inert canary and its negative case,
   without merging them. Restore only the original three required context names
   after real standing execution. The main freeze remains active until an explicit
   owner decision ends it. Stop the owned listener after admitted jobs finish.

A temporary trial restores its captured offline label set. Durable source CI
needs an explicitly admitted standing source-selector configuration; a passing
trial or source merge does not choose it. Authorized agents/controllers can then
operate within standing budgets without a new human decision for each document.

## Rollback

First assert/reapply the active no-bypass main freeze. Disable new workflow
admission, reconcile only owned jobs/listener, and preserve failures/unknown
effects. Prove the executor offline before restoring original custom labels;
never restore native eligibility on an online runner. Restore captured required-context and other touched writable fields;
read back exact settings. Keep workflow disabled and runner offline if restoring
old source could otherwise queue native work. A source revert requires its own
checks and authority; rollback is not a force push or passing synthetic status.

No control mutation program is included. Private payloads cannot be applied until
source, window, PR, author evidence and authority are complete. Ruleset updates
are not atomic head locks: strict checks, the freeze while preparing and immediate
stop on drift are required. No speed, spend, support or live-enforcement claim
follows from this prepared source.
