# FreeBSD private alpha rehearsal

## Frozen plan · 2026-12-24

Use only the local developer Mac and a disposable FreeBSD 15.1-RELEASE
amd64 QEMU TCG guest. No cloud, host mounts or external listeners. Use
PostgreSQL 18.7. Allow one running guest, two vCPUs, 3 GiB RAM, 16 GiB
virtual disk, 105 minutes total operation and 512 MiB per project. Run
the two Linux ARM64 build and test guests separately with the L04
Go 1.27.5 toolchain. Keep the original repository untouched. Copy
examples/first-go-service and apply the [L04 fixture adaptation](freebsd-agents.md).
Keep the Git copy and an independent bundle on the Mac during recovery.

Verify both commits with git verify-commit. Candidate
`19945b0953dd3f559495095317d78b721af1d686`, predecessor
`9aeafe36fa0861eab84c9b34e6d660808973bf82`. Use clean detached checkouts.
For each run `GO=/absolute/path/to/go sh packaging/freebsd/build.sh "$archive"`.
Retain each archive and digest separately. These are builds from signed
source. There is no signed FreeBSD update channel in this exercise.

## Installation and recovery procedure

1. Install the pinned packages from the read-only disk. Power down and
   freeze a clean OS-only base for the two successive writable overlays.
   In the primary guest unpack both trusted archives in root-private
   directories. Install the candidate using `cd /root/current && sh install.sh --projects`.
   Verify repeat installation. Use the [owner protocol](../../packaging/freebsd/README.md)
   to create a second project, grant and revoke a role and retain every
   completed epoch off guest. Use separate profiles for the two agents.
2. On the original project follow the L04 same-file repair protocol and
   [L05 browser comparison](freebsd-console.md). Compare CLI receipt and
   signed evidence, export to a new directory, independently compare the
   expected merged source and keep the manifest. Preserve a second
   project's independent work. Stop the Admin listener and all writers.
3. Time `service codevium restart` through authenticated discovery (120 s).
   Time `shutdown -r now` through automatic authenticated recovery (300 s).
   Require a changed boot time. Recheck the same acceptance and exports.
4. Stop the service, verify the database is down, and stream a cold archive
   of the private state, root issuer, configuration inventory, binaries and
   rc script to private storage outside the guest. Limit the compressed
   archive to 512 MiB. Keep its digest and the operator's last signed epoch
   independently. Require zero lost acknowledged work at this checkpoint.
   No writes after the checkpoint. Power off and confirm QEMU exit. Exclude
   the old overlay from the replacement's drives and prohibit its restart.
5. Boot a fresh OS-only overlay. Recreate the service account with matching
   numeric IDs. Verify archive and authority against the independent copies
   before enabling service. Restore only to absent paths. Compare the
   installed bundle, repeat verification, and time recovery through the
   authenticated checks (600 s from replacement launch). This is an
   offline same-identity recovery. It cannot prove a new incarnation fence
   or survive loss of the physical Mac.
6. Rehearse a local binary rollback and upgrade. With the API stopped and
   no writers, select /root/previous for rollback or /root/current for
   upgrade. Require matching installer and rc scripts. For each of the
   four bundled executables use `install -o root -g wheel -m 555 "$file" "/usr/local/bin/$file"`.
   Run `sh install.sh --projects` from the selected bundle, then
   `service codevium start`. Verify all receipts, exported bytes and
   current access before proceeding. If interrupted keep the service down
   and reinstall the full last verified set. Never replay old authority.

Hold if any comparison fails, a budget is exceeded, old authority can
return, or independent recovery evidence is missing. No bulk migration,
GitHub retirement or project cutover is authorized.

Preflight found that only the client changed between the two frozen builds.
Add signed `2fb4bb8ce43e89a856221e0598e71100ee7a6c8e` as /root/older
for a real server change after testing /root/previous. The server and wire
diff is limited to read-only status during validation and its tests.
Schema, installation, rc and storage are unchanged. No validating job may
be outstanding at rollback. Return to /root/current after both checks.

## Repeat the continuity check

For the next rehearsal, use the [offline comparator](../../tools/check-alpha-continuity.py)
at each checkpoint. The December run used manual comparisons. Its published
hashes alone cannot reproduce the original captures.

On a private workstation outside the server failure domain, set `umask 077`.
Use a fresh directory per capture, outside Git. Keep all files stationary
during comparison. Use ordinary files and directories without links.
Prepare a protected `reference` directory before restarting the service.

* Save successful, independently checked CLI stdout verbatim under the
  names below. Keep diagnostics separate. Pin the same project, incarnation,
  request IDs, client versions and output options for subsequent reads.
* Put the latest completed signed witness from the [owner protocol](../../packaging/freebsd/README.md)
  in `epoch`. Populate `tree/` from the independently expected repair source,
  without Git metadata. Keep the reference read-only and separate from
  the server and every capture.

| File | Output |
| --- | --- |
| `projects`, `second`, `status` | Owner discovery, second project task and first project workflow status |
| `proof`, `export` | Verified acceptance with expected members and source, then the [Git export manifest](git-snapshot.md) |
| `import`, `agent-a`, `agent-b`, `conflict`, `receipt` | Committed receipt reads for import, both proposals, conflict and final acceptance |

For each stage, repeat those ten reads into its own directory. Export the
accepted files to its fresh `tree/`. Obtain `epoch` from the server's current
witness after checking the active epoch. As the revoked agent, GET the
known second-project blob through mTLS. Save the HTTP status digits in
`revoked-status` and raw response body in `revoked-body`. Require the exact
403 scope error. Separately check discovery and task denial as above.

From the repository root run the following for each stage as it completes,
starting with `initial`, then `restart`, `reboot`, `restore`, `previous`,
`older` and `current`. Set `private` to the protected parent directory.

```sh
stage=initial
python3 tools/check-alpha-continuity.py "$private/reference" "$private/$stage" || exit 1
```

Stop on any error. Keep the failed capture private. Record the returned
digests and counts with stage, elapsed times and candidate. The check
compares reply and witness bytes by SHA-256 and length, and compares file
paths, executable flags, lengths and hashes. It cannot authenticate captures,
verify signatures, prove freshness or fencing, or authorize cutover.

## Outcome · 2026-12-24

**Local rehearsal passed. Hold private server cutover.** The
[measurement record](freebsd-rehearsal-run.json) identifies the inputs,
projects, checks, accepted revision, receipts and comparison digests.
All three source signatures verified. The host ran the FreeBSD guests
sequentially with restricted networking and loopback SSH. OS preparation,
primary and replacement ran for 155, 295 and 132 seconds respectively.

### Work and recovery of unconfirmed requests

* Installed twice, checked rc enablement and used the owner API through a
  separate tunnel. Agent B started with no projects. Created tools, granted
  B access, read a known file and task, revoked access and granted B local
  only. Checked signed authority changes through epoch 5 and closed Admin.
* Cloned the disposable Git bundle independently and compared source bytes.
  Two concurrent CLI processes under one Mac login used distinct mTLS
  identities, work trees and journals. Both changed main.go from the same
  local baseline. A's publication was unconfirmed and B's receipt was
  initially unavailable. Queried receipts, replayed the journaled requests
  within lease and ran local recover-proposal for both. Overlapping writes
  produced a repair task with no accepted revision. A submitted the merged
  file as the sole repair member against an independent expected tree.
* The 5,439,648-byte artifact upload remained unconfirmed through expiry.
  Checked its receipt twice, then resumed the same composition with
  `--composition 4cce79f93273e4a4d659c7613f89329817d3b4401dcb1ea25028f61fd1e81c09`.
  When evidence publication was unconfirmed, checked the unknown receipt
  and validating status with no acceptance. Replayed the original signed
  verifier command before expiry via
  `client workflow --config "$config" --project "$project" --command-file "$journal"`.
  Never infer failure from a lost reply. Stop if the lease, request
  identity or current state cannot be established.
* Isolated build and test produced both expected HTTP responses.
  `local verify-acceptance --source "$PWD/fix" --expect-members "$repair"`
  verified source and membership. Brave 158.0.8127.42 with Playwright
  1.56.1 checked the conflict and repair instruction, then matched accepted
  evidence and revision to the CLI. Checked keyboard, HTMX 2.0.8, narrow
  dark display, foreign project refusal and operation without JavaScript.

### Continuity

Elapsed wall seconds from each operation to authenticated discovery and
to completion of the comparisons, including replacement boot for restore.

| Operation | Discovery | Compared |
| --- | ---: | ---: |
| Initial reference | 0 | 3 |
| Service restart | 2 | 5 |
| Guest reboot | 33 | 38 |
| Clean restore | 47 | 51 |
| Previous client | 9 | 13 |
| Older server | 9 | 14 |
| Candidate again | 9 | 13 |

Compared discovery, tools task, local status, proof, export and five
committed receipts byte for byte with the initial reference. Independently
checked six exported paths, executable bits, sizes and SHA-256 values
(1,610 bytes total). At every stage the owner could still read tools,
B saw only local, the known tools blob returned HTTP 403 with no content
and task access was denied. The signed epoch matched the off-guest copy.
No sampled acknowledged work was lost.

Reboot changed the boot time and started one service automatically.
Cold backup through shutdown request took 23 seconds. After checking
that PostgreSQL had stopped, streamed the archive over SSH to owner-only
Mac storage. Confirmed QEMU exit, removed access to the old disk and
booted only a new overlay on the clean OS base. Matched UID/GID 1002/1002,
verified the archive digest on both sides and compared restored authority
before startup. Checked installed server hashes and native CLI discovery
across both downgrades and the upgrade. Final state occupied 71,068 KiB
with 39% disk use. Service and database stopped, all guests exited cleanly
and tunnels closed. Removed disposable disks, profiles and browser packages.
Retained the checked archive (contains private keys), Git bundle and signed
epoch outside Git with owner-only permissions.

### Release decision

* [#35](https://github.com/gonz0w/codevium/issues/35) needs recovery with
  independent physical backup storage, retention and upgrade qualification.
  The Mac holds both guest and backup. This rollback covered compatible
  binaries only, with no schema migration.
* [#51](https://github.com/gonz0w/codevium/issues/51) still needs sustained
  multi-project PostgreSQL measurements and recovery under load. The guest
  reused the same incarnation under manual exclusion. This does not qualify
  distributed fencing or automatic recovery of unconfirmed requests.
  Linux workers do not qualify native FreeBSD execution under #60.
* [#36](https://github.com/gonz0w/codevium/issues/36) remains a separate
  comparison and migration decision per project. Keep Git authoritative.
  Repeat on the selected physical server with independent backup and
  demonstrated exclusion of the previous instance before reconsidering.
