# C01 activation and rollback candidate

Status: unpublished source for review, not activated. The owner selected this
[workflow/rollback preparation](https://github.com/gonz0w/codevium/issues/56#issuecomment-6715321100)
after the approved [offline policy](ci-policy.md). Main still uses its original
[CI contract](ci.md); this document grants no execution or control change.

## Proposed first activation

Keep the checkout pin, existing four executor labels, read-only token, contributor
title/DCO rules and full product commands in the Makefile. Add no dependency,
hosted runner, model/API call or status writer. Source jobs reuse existing pinned
tools; missing tools fail instead of installing them.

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

1. Keep main frozen and runner offline. Reconcile every pending job before any
   runner admission: an old queued workflow could run its original native lane.
   Disable the existing workflow before publishing qualification/bootstrap
   branches. Do not cancel unrelated work without specific authority.
2. Prove full deterministic squash author identity before a main publication
   window. Explicit API email alone does not prove the name. Proposed bounded
   canary: one disposable target from exact frozen main, one PR using the exact
   contributor head, one squash with selected identity/message conditions while
   the runner stays offline. Read full author/trailer, signature, sole parent and
   tree. Owner-accepted parity conditions must justify the final main operation;
   uncertain attribution stops it. No canary is executed by this preparation.
3. Publish the reviewed bootstrap PR while workflow is disabled and freeze active.
   Read its assigned PR/merge identities; complete and separately review the exact
   short-lived external admission. Do not change the reviewed source.
4. With no older runnable jobs, enable the existing workflow and admit the existing
   runner for bounded source checks. Close and reopen only the exact bootstrap PR
   at the unchanged head to generate the existing `pull_request: reopened` event;
   enabling a workflow alone does not replay an event from its disabled interval.
   Recheck the same PR/base/head/tree. Do not use a new commit or held manual
   dispatch as a substitute. Ordinary hygiene truthfully fails this
   policy patch. Require actual bootstrap/title/DCO checks from Actions app15368;
   prove a bad candidate fails before opening the publication window.
5. While frozen, replace only hygiene's required context in main ruleset25105730
   with `c01-bootstrap-source`. Preserve all other rules/no-bypass actors. Recheck
   exact PR/head/base/tree/author/checks/queue, then briefly disable only update
   freeze25500336 for that one approved squash. No ordinary product merge, admin
   bypass, forged status or force push is allowed.
6. Immediately restore the freeze; verify canonical tree/sole parent, full author
   and trailer, signature, required checks and controls. Unknown responses mean
   freeze first and reconcile, never blindly retry. Preserve the contributor
   branch until canonical-root admission is installed with bootstrap null.
7. Prove standing hygiene on one admitted inert canary and its negative case,
   without merging them. Restore only the original three required context names
   after real standing execution. The main freeze remains active until an explicit
   owner decision ends it. Stop the owned listener after admitted jobs finish.

## Rollback

First assert/reapply the active no-bypass main freeze. Disable new workflow
admission, reconcile only owned jobs/listener, and preserve failures/unknown
effects. Restore captured required-context and other touched writable fields;
read back exact settings. Keep workflow disabled and runner offline if restoring
old source could otherwise queue native work. A source revert requires its own
checks and authority; rollback is not a force push or passing synthetic status.

No control mutation program is included. Private payloads cannot be applied until
source, window, PR, author evidence and authority are complete. Ruleset updates
are not atomic head locks: strict checks, the freeze while preparing and immediate
stop on drift are required. No speed, spend, support or live-enforcement claim
follows from this prepared source.
