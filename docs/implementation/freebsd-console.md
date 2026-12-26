# Inspect a private service from a browser

[L05 scope](../milestones/L-single-server/README.md#l05--read-only-workstation-console) ·
[Private service](../../packaging/freebsd/README.md) ·
[Import a snapshot](git-snapshot.md) · [Agent workflow](freebsd-agents.md)

Run `codevium-client console` on the **workstation** with its own existing
role profile and SSH tunnel. Only the browser and CLI need to run locally.
The FreeBSD host keeps the existing loopback mTLS API. There is no public
web listener or server-side browser account.

## Start a session

Use a private directory, a fresh random password and an absolute profile
path. Set `inc` to the trusted incarnation from installation. Compare it
with the result of `codevium-client projects --config "$profile"`.
Do not adopt a different incarnation automatically.

```sh
umask 077
session=$(mktemp -d)
openssl rand -hex 32 >"$session/password"
codevium-client console --config "$profile" --incarnation "$inc" \
  --password-file "$session/password"
```

Open the printed 127.0.0.1 URL in a private browser window. Use username
`owner` and the password from the file. The name is local to this process.
Only the mTLS identity determines which projects and receipts are visible.
The browser uses HTTP Basic on local IPv4 loopback only. Never share the
URL and password, expose the port through a proxy or forward it to another
machine. Close the private window, stop the process and remove the
temporary password file when finished. Generate a new password each time.

The list shows up to 32 projects per page. Select a project to view the
work supplied at startup. To open a specific Git import, start a new session
with the following options. Use the original work JSON, the project ID
and the exact Git pin. Omit `--import-commit` for non-Git work.

```sh
codevium-client console --config "$profile" --incarnation "$inc" \
  --password-file "$session/password" --project "$project" \
  --work "$work" --import-commit "$commit" --receipt "$request"
```

* For active tasks omit `--receipt` or use the issuing role's request ID.
  Use `--revision` to inspect a specific proposal. Once accepted, the
  objective's accepted revision takes precedence. For Git imports the diff
  compares file names and blob identities against the verified seed tree.
  Without a pin the view shows only the revision's write set. Source
  contents and arbitrary checkpoint summaries stay out of the browser.
* For a conflict use the controller profile and compose receipt. Check
  the repair assignment before following its CLI action. A completed
  objective shows the conflict as repaired. There are no browser writes.
* For signed results use the verifier profile and publish-evidence receipt.
  Keep the original private `requests/<id>.json` and enrolled
  `verifier.crt` beside the profile. The browser checks the envelope,
  issuer, scope, composition and API receipt. Use `local verify-acceptance`
  for independent source, member and artifact verification. An unavailable
  journal or unknown outcome is not evidence of a failed mutation.
* Each view is a snapshot. Refresh before acting. A new request always
  discovers projects again. A stale deployment or failed discovery hides
  previous data. A disconnected browser can still display an old page.
  Use the timestamp and reconnect before relying on it.

## Optional local HTMX

All links work with scripting disabled. The console owner can add
`--htmx /absolute/path/to/htmx.min.js` to refresh the snapshot without
leaving the page. The client accepts only the exact minified distribution
from `htmx.org@2.0.8` (0BSD). SHA-256 is
`22283ef68cb7545914f0a88a1bdedc7256a703d1d580c1d255217d0a50d31313`.
No script is fetched by the product. The console maintainer owns the pin.
Review license, published advisories, browser compatibility and the digest
before upgrading. Omit the flag to remove the enhancement. Script
evaluation and local history caching are disabled in HTMX. The manual
refresh link remains outside the replaced region to preserve keyboard focus.

## Focused results · 2026-12-24

On the #115 branch at `9aeafe3` plus this change, used the matching
workstation console against the unchanged FreeBSD 15.1 amd64 guest service
from #115. Installed the single-project bundle with PostgreSQL 18.7 on a
private QEMU TCG guest. No cloud, public listener or data migration.
The Linux ARM64 build and HTTP check images used Go 1.27.5.
[Input and result identities](freebsd-console-run.json) include the exact
client, service bundle, Git pins, proposals, receipts and verified evidence.

1. Follow the [L04 fixture procedure](freebsd-agents.md) for the six-file
   service. Select main.go for both agents. Change health and add readiness
   in separate proposals. Before composition, compare the task ID, owner,
   epoch, proposal revision and changed path against the CLI. The console
   showed the verified before and after blob IDs for main.go.
2. Validate both members. Check the controller's conflict request. The
   browser showed overlapping writes, the same repair ID and a claim
   command. Status had no acceptance. Publish the combined repair and
   validate the single member against both HTTP checks. Compare the
   verifier view with the CLI receipt and verified source and members.
   The earlier controller view then marked the conflict repaired and
   removed the claim action.
3. Use a second commit with the same inventory and disjoint main.go and
   docs/brief.md edits. Omit the readiness route. The verifier view showed
   the signed failure for the ready check, no accepted revision and a
   repair action. Stop here for this deliberately failing case.
4. On both signed submissions the first response was unresolved. The
   original receipt was unknown and status was validating. Replaying the
   exact saved publish-evidence command under the verifier profile before
   expiry succeeded. No new request or composition was substituted.
   This remains a manual recovery path. No timeout cause was established.
5. Exercised Brave 158.0.8127.42 in a temporary browser profile with
   Playwright Core 1.56.1. Tab and Enter reached project links, HTMX
   refresh retained focus, a 360 px dark viewport had no horizontal
   overflow and a JavaScript-disabled view exposed the same receipt.
   Foreign project links returned 404. A mismatched incarnation and a
   stopped service hid the project list. After service restart the
   acceptance receipt compared byte for byte and browser verification
   passed again. The guest synced disks and exited zero.
6. Go fixtures covered blank discovery, simulated membership removal on
   direct and fragment reads, anonymous and wrong-password denial, escaped
   text, restricted methods, stale scope, repair state and tree identity.
   Live grant revocation was outside the single-project exercise.
   Client and serverclient package tests, client vet and Staticcheck,
   18 harness tests and make check passed. The [PostgreSQL/TLS
   check](server-read-api/evidence/8a9553ccecd14b5fb6266f64bd3e2fbc/result.json)
   ran in 16.44 seconds on Linux ARM64, including the embedded assets in
   the source inventory. Its owned resources were removed and the developer
   Podman VM stopped. Full milestone rehearsal remains with L06.
