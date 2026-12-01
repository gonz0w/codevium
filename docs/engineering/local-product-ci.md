# Local product check

This proposed workflow runs `make tools` and ordinary `make verify` on the
reviewed merge of an open Codevium PR. A maintainer dispatches it from current
main. The Actions run belongs to that main commit. Its receipt identifies the
tested PR, both parents and the merge tree. The three required PR checks keep
their existing source workflow and issuer. [Integration issue #78](https://github.com/gonz0w/codevium/issues/78)

## Before the first dispatch

Activation requires a separate reviewed decision. Register a repository-only
macOS ARM64 runner named `codevium-local-product` with the sole custom label
`codevium-product`. Keep it offline between admitted runs. The documentation
runner retains its source-only selector. Use a dedicated local account with
no maintainer keys, saved GitHub login, cloud credentials or signing-agent
access. The account needs the reviewed Python, Xcode SDK/compiler, Git, gh,
Podman CLI and access to its already-running local test VM. The reviewed
source may execute as that account. This lane is for trusted maintainer code.

Independently review the whole proposed tree, verifier changes, workflow on
main, required native inputs and resource budgets. Verify signatures and DCO.
Check AC power, free space for a fresh tool/build cache and evidence, the VM's
4 GiB reserve, and custody of any prior work. Tool bootstrap needs access to
the repository's pinned package and image sources. The existing qualification
budgets still apply.

## Queue and admit one run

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
