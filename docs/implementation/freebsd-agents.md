# Two agents on a private FreeBSD service

[Service and SSH forwarding](../../packaging/freebsd/README.md) ·
[Import a Git snapshot](git-snapshot.md) ·
[L04 design](../milestones/L-single-server/README.md#l04--two-agents-and-recovery)

Use the single-project installation for this exercise. The workstation
operator runs the matching client, controller and verifier. Keep the
installation record and their profiles in a private directory named by
`state`. Preserve the project and incarnation. Adjust endpoint and absolute
certificate and key paths for the tunnel as in the service guide. Each
agent gets its own private role profile and copy of the imported work
file. Use separate OS accounts for mutually untrusted agents. Private
directories under one login do not isolate their owner.

## Agent sessions

Start with identical verified baseline directories from the import guide.
Keep them unchanged. Edit a separate copy named `src` within the assigned
paths. In each private directory set `role` to `agent-a` or `agent-b`,
`profile` to that role's absolute configuration path, and `project` and
`inc` to the pinned project and incarnation. Run the following independently.

```sh
set -eu
umask 077
set -- --config "$profile" --project "$project" --incarnation "$inc" \
  --agent "$role" --work "$PWD/work.json"
codevium-client local task-status "$@" --as "$role"
codevium-client local claim "$@" >claim.json
codevium-client local checkpoint "$@" --resume-claim "$(jq -er .receipt claim.json)" \
  --progress "Prepared edit, ready to publish" >point.json
codevium-client local propose "$@" --resume-claim "$(jq -er .receipt point.json)" \
  --source "$PWD/src" --baseline "$PWD/base" >proposal.json
```

Keep the profile's sibling `requests/` directory. A checkpoint saves a
non-secret progress summary, advances the task version and leaves the
30-second lease unchanged. Retain edited files separately. Supply
`--reads` with additional comma-separated source dependencies when needed.

After an interruption, inspect task status and check any uncertain
mutation by its original request ID with the issuing profile.

```sh
codevium-client receipt --config "$profile" --project "$project" --request "$request"
```

An unknown receipt leaves the outcome unresolved. Do not issue a new
mutation on that basis. For a committed publication run
`codevium-client local recover-proposal "$@" --receipt "$request"`.
Before publication, use the latest live claim or checkpoint receipt.
For your own expired lease use `codevium-client local claim "$@" --expired`
and pass its **new** receipt to propose. Three attempts exhaust a task.

## Compose, repair and verify

On the operator workstation use an independently prepared ordered HTTP
check file and the trusted [worker inputs](../../tools/local-vm-image.py).
Keep the verifier key outside all source trees and guest images. Set
`a` and `b` to the returned proposal revision IDs. Use absolute paths.

```sh
set -- --state "$state" --work "$PWD/work.json"
validate() {
  codevium-client local validate --state "$state" --work "$PWD/work.json" \
    --checks "$PWD/checks.json" --qemu "$qemu" --kernel "$kernel" \
    --images "$images" "$@"
}
members="$a,$b"
validate --members "$members" >selection.json
```

For overlapping writes the result gives a conflict, repair task and
objective version. Inspect the decision with `local status`. Give the
assigned agent the repair ID. In that agent's session append
`--repair "$repair"` to the task-status, claim, checkpoint and propose
commands above. Prepare a single reconciled tree from the same baseline.
Use the returned repair proposal revision as the only member.

```sh
members="$repaired"
validate --members "$members" --version "$(jq -er .version selection.json)" >accepted.json
```

For a clean composition use the successful selection directly as
`accepted.json`. If worker inputs are missing, restore the trusted inputs.
After composition use `validate --composition "$composition"` with unchanged
checks and inputs. Resolve any uncertain upload or evidence receipt first.
Never substitute a different composition to retry a lost reply.

After reconnect, check the evidence receipt as the verifier and compare
the signed result with the independently expected tree and members.

```sh
request=$(jq -er .receipt accepted.json)
codevium-client receipt --config "$state/verifier.json" --project "$project" --request "$request"
codevium-client local verify-acceptance "$@" --revision "$(jq -er .revision accepted.json)" \
  --receipt "$request" --source "$PWD/expected" --expect-members "$members"
```

## Focused FreeBSD evidence, 2026-12-23

The [run record](freebsd-agents-run.json) binds all three Git pins,
baseline and proposal IDs, check bodies, signed evidence IDs, verified
artifact hashes, client and VM inputs, and before/after receipt hashes.
This was a disposable QEMU TCG FreeBSD 15.1 amd64 service with PostgreSQL
18.7. Two concurrent shell processes invoked the installed workstation
client with separate private profiles, source copies and request journals
under one Mac login. The controller and verifier used separate identities.
The worker built with Go 1.27.5 in Linux ARM64 QEMU and booted a separate
test image. The expected HTTP results and signing key stayed on the Mac.

The first two objectives ran the installed bundle from `8da42c9`.
For the third, stopped the service, checked and installed the summary
fix binary (`newserver`) and restarted against the same data. The bundled
server and that replacement predate the separate project-creation error
fix on #118. That path was unused. The final focused checks included the
owner fix and formatting edits. This exercise covers operator recovery.
Native worker execution and custody remain with [#60](https://github.com/gonz0w/codevium/issues/60).

### Reproduction and observations

1. Copy `examples/first-go-service` into a new private Git repo. In the
   fixture only, default the address to `127.0.0.1:0`, use `net.Listen`,
   print the bound address and call `server.Serve`. The guest supplies
   an empty environment. Make three commits with identical trees, using
   empty commits for the last two. Import each separately. Use the same
   six-file inventory throughout, with independent git-plan checks.
2. Assign `main.go` and `docs/brief.md`. Change the health response to
   `updated` plus newline and document it. Checkpoint both. Let A expire,
   observe version 3, reject a stale resume, then reclaim at version 4,
   epoch 2. A delayed checkpoint had an unknown receipt and left the
   fence unchanged. B published from its checkpoint. A missing kernel
   stopped validation before any compose request was saved.
3. The first real build returned an uncertain 5,439,648-byte upload.
   PostgreSQL logged an idle transaction timeout. The verifier queried
   the upload receipt repeatedly through expiry. It remained unknown.
   Resuming the exact composition with the same inputs succeeded. No
   timeout was extended. The underlying cold upload risk remains open.
4. Assign `main.go` to both agents. A changes health and B adds
   `GET /ready` returning `ready` plus newline. Observe overlapping writes,
   objective version 2 and no accepted revision. Resubmit A's old-fence
   publication through the public mTLS API under fresh request and
   change IDs. HTTP 409 `stale-owner`, unknown receipt and byte-identical
   status confirmed rejection. Claim and checkpoint the repair, combine
   both routes, validate the single member, then verify. Supplying both
   superseded members instead failed verification as required.
5. A status request during validation initially failed. After the fix,
   repeat the disjoint edits but require both endpoints. B's first
   publication response was unresolved. An unknown receipt prompted
   replay of the exact saved command within the original lease using
   `workflow --command-file`, followed by `local recover-proposal`.
   Status showed `validating`, version 2, with no acceptance. The missing
   endpoint produced signed failed evidence, no revision, and a ready
   repair. Use version 3 from `local status` for this repair. The agent
   could claim the replacement slot and publish both routes and the
   documentation. Both checks passed. Signed failure and successful
   completion freed capacity. A worker that never returns evidence can
   still hold slots until the composition is resolved. A VM startup
   error alone cannot authorize a source repair.
6. Run `service codevium restart` after the overlap and again after the
   final repair. In new processes repeat status, receipt and verification
   for every accepted objective. Compare each proof and receipt with
   `cmp`. All matched. The original conflict receipt still identified the
   same repair. The VM synced and exited zero. The SSH tunnel closed.

Focused package tests covered the client, server client, wire status and
server workflow, including rejection of task reads while validating.
Client vet, repository Staticcheck and the separate [PostgreSQL/TLS
contract](server-read-api/evidence/5ce06bcefb25431289d59dacfd5a5dde/result.json)
passed. The contract ran on Linux ARM64 in 14.28 seconds and confirmed
lab cleanup. The developer Podman machine stopped. No physical host,
provider, full qualification or L06 rehearsal was involved.

See the [read-only workstation console](freebsd-console.md) for browser inspection.
