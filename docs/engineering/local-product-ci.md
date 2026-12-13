# Local product check

The product controller runs `make tools` and ordinary `make verify` on the
reviewed merge of an open Codevium PR. For required PR checks, the maintainer labels the reviewed
PR `codevium-product` before its next PR event. Actions then runs the controller
inside the existing `repo-hygiene` job on the product runner. Its exit status is
the required check result for that PR. The same worker validates the conventional
title and runs the target base's DCO checker against the actual contributor
range. Ordinary source jobs keep their source runner. Manual dispatch from
main remains available as a separate diagnostic. [Integration issue #78](https://github.com/gonz0w/codevium/issues/78)

## Before the first dispatch

Activation requires a separate reviewed decision. Register a repository-only
macOS ARM64 runner named `codevium-local-product` with the sole custom label
`codevium-product`. Keep it offline between admitted runs. The documentation
runner retains its source-only selector. Use a dedicated local account with
no maintainer keys, saved GitHub login, cloud credentials or signing-agent
access. Keep its home, checkout parent and temporary storage private to the account.
Start the listener with a 0022 creation mask inside that home so Git materializes
ordinary source files as 0644 and executables as 0755. The controller creates
admissions, logs and receipts under 0077 and runs the two make targets under
0022 so source fixtures retain their qualified modes. The account needs the reviewed Python, Xcode SDK/compiler, Git, gh,
Podman CLI and access to its already-running local test VM. The reviewed
source may execute as that account. This lane is for trusted maintainer code.

Independently review the whole proposed tree, verifier changes, workflow on
main, required native inputs and resource budgets. Verify signatures and DCO.
Check AC power, free space for a fresh tool/build cache and evidence, the VM's
4 GiB reserve, and custody of any prior work. Tool bootstrap needs access to
the repository's pinned package and image sources. The existing qualification
budgets still apply.

## Check a product PR

Install the signed, independently reviewed control checkout at
`RUNNER_TOOL_CACHE/codevium/product-controller`, outside the Actions workspace.
Verify its signature, clean working tree, and the exact workflow blob against
the PR test merge before enabling the listener. The product label selects a
worker. The external approval selects the precise code that may run.

Keep the runner offline until the maintainer's PR event is queued. Inspect its
run ID, first attempt, three required jobs, selectors, exact merge and parent
identities. Apply the admission, deadline, inspection and recovery procedure
below. For a PR job, set `binding.workflow` to the GitHub merge SHA,
`binding.event` to `pull_request`, and `binding.controller` to the full
installed control checkout SHA. Use the PR job's run ID. A manual dispatch
approval is invalid for a PR job. Read back the three GitHub Actions conclusions
on the current PR head and preserve the receipt with the work item.

## Queue and admit a manual run

1. Leave the listener offline. Dispatch `local-product.yml` on `main` with the
   decimal PR number in `pull_request`. Inspect the resulting Actions run ID,
   first attempt, workflow revision, PR author/repository, head, base and
   proposed merge. The merge must have ordered base/head parents and the head's
   exact tree. The base must be current main.
2. Independently establish and install the JSON below in
   `RUNNER_TOOL_CACHE/codevium/product-ci/<run-id>/admission.json`, outside
   the checkout. Both the `product-ci` directory and run directory are private
   to the worker (0700) and the file is 0600. Substitute actual reviewed values.
   Use an integer UTC epoch expiry at most 40 minutes ahead. The controller
   checks the current PR through GitHub both before and after the command.

   ```json
   {
     "binding": {
       "repository": "gonz0w/codevium",
       "pr": 54,
       "base": "<current main commit>",
       "head": "<reviewed PR head>",
       "merge": "<GitHub test merge commit>",
       "tree": "<reviewed tree>",
       "workflow": "<reviewed dispatch commit on main>",
       "run": "<Actions run ID as a string>",
       "runner": "codevium-local-product"
     },
     "expires_at": 0
   }
   ```

3. Audit all jobs eligible for the product selector, including the workflow
   bytes that will run before the controller. Start the listener for this one
   job only after confirming the exact queue. Apply an independent 45-minute
   outer deadline and stop the listener on expiry or unexpected work. The
   controller uses the shorter admission expiry to bound its command group.
4. Inspect `commands.log`, the product and PostgreSQL evidence and
   `completed.json` in the private run directory. The controller requires a
   fresh checkout, actual successful execution, valid observations and live
   absence of the owned container, volume and guest directory. Successful
   completion releases the worker slot. Verify the runner is offline and idle.
   Keep the compact receipt with the issue and retain private logs under the
   work item's storage budget.

## Interruption or rejection

An exclusive `active` file reserves the worker before execution. A per-run
`started` marker prevents reuse. Cancellation, expiry, command failure,
changed PR identity or uncertain cleanup after reservation leaves the slot
held. Keep the run directory, checkout and VM state. Stop the listener,
inspect actual child processes and guest ownership, then reconcile the original
run before releasing its slot under recovery authority. Never clear another
run's marker or launch a retry just because the Actions job ended. A changed
candidate requires fresh review and a new dispatch. A recorded completed run
qualifies only the bound product check. PR promotion, throughput and full M2
qualification have their own gates.
