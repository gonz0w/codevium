# Try a Git snapshot on Codevium

[FreeBSD setup](../../packaging/freebsd/README.md) ·
[Scope and test plan](../milestones/L-single-server/README.md#l03--reversible-git-snapshot-pilot) ·
[History and migration follow-up](https://github.com/gonz0w/codevium/issues/33)

Keep Git authoritative throughout the trial. Pick an ordinary local SHA-1
checkout, one full lowercase commit ID and a private workstation directory
outside the checkout. Install trusted Git and Gitleaks 8.30.1 outside the
selected repository. Build the client from this branch with Go 1.27.5.
Use the controller's mTLS profile for import and the verifier's separate
profile for accepted export. No Git executable is needed on the server.

## Preview

Run from the private directory. Use physical absolute paths throughout.
Replace the example values with the reviewed commit and local paths.

```sh
set -eu
umask 077
repo=/absolute/path/to/service
commit=0123456789abcdef0123456789abcdef01234567
scanner=/absolute/path/to/gitleaks
set -- --repo "$repo" --commit "$commit" --gitleaks "$scanner"
codevium-client git-plan "$@" > plan.json
```

No API connection is made. The reader uses a temporary empty Git directory
and the local object store. It ignores the source checkout's Git config,
hooks, index, remotes, working edits, untracked files and replacement refs.
No history, tags, authorship, credentials or branch settings are imported.
Use a complete object store without alternates. Linked worktrees, bare
repositories, lazy fetch and SHA-256 repositories are outside this profile.

Inspect `files`, `file_count`, `total_bytes`, `excluded` and `blockers`.
The digest is SHA-256 over the compact JSON array of files sorted by path.
Each record contains path, Git mode, byte count and SHA-256 in that order.
For supported ASCII paths the following reproduces the digest.

```sh
python3 -c 'import hashlib,json; print(hashlib.sha256(json.dumps(json.load(open("plan.json"))["files"],separators=(",",":")).encode()).hexdigest())'
```

A blocked preview exits nonzero. Unreadable objects or failed tools also
stop the operation. Require a root go.mod, regular files with Git modes
100644 or 100755, supported paths without case collisions and the existing
local source limits (4,096 entries, 2,048 files, 8 MiB per file, 64 MiB
total). Symlinks, submodules, LFS pointers, reserved credential paths and
detected secrets block the whole copy. Default Gitleaks rules run on blob
bytes with inline suppressions disabled. Scanning cannot identify every
secret. Review the selected files and keep sensitive projects out of this
pilot. No automatic exclusions or redaction of tracked source occur.

## Import and inspect

Use the project and incarnation from authenticated discovery. After
reviewing the preview, use its exact digest and choose task scopes.

```sh
digest=$(python3 -c 'import json; print(json.load(open("plan.json"))["inventory_sha256"])')
work="$PWD/work.json"
codevium-client local git-import "$@" --inventory "$digest" \
  --config "$controller" --project "$project" --incarnation "$inc" \
  --paths-a main.go --paths-b docs/brief.md --work "$work" > import.json
baseline=$(python3 -c 'import json; print(json.load(open("work.json"))["baseline"])')
codevium-client local checkout --config "$controller" --project "$project" \
  --incarnation "$inc" --work "$work" --import-commit "$commit" \
  --revision "$baseline" --out "$PWD/baseline"
```

Import rescans the commit before upload. The publication intent records
the Git commit and inventory digest. Keep `import.json` for the original
publication receipt and work IDs. The initial revision belongs to a separate
seed objective, selected by `--import-commit`. The normal work file then
drives [task operations](../../packaging/freebsd/README.md#workstation-commands).

Keep the controller's private `requests/` journal and repeat the **same**
command after a lost response. Project, service incarnation and commit
determine the identities. The first selection pins paths and deadline.
Unchanged requests replay the original receipts. Different paths, a
different inventory, a damaged journal or an unrelated work file fail
closed. Do not discard the journal to retry an uncertain effect. Inspect
receipts before recovery. An expired uncommitted operation can require
operator reconciliation. This is a single-controller trial.

For two-agent editing and recovery see [the workstation procedure](freebsd-agents.md).

## Export an accepted revision

After signed acceptance, use the original verifier profile. Keep its
`verifier.crt` and saved `requests/<receipt>.json` alongside the profile.
Use a new directory name under a private parent. The output path must
not already exist, even if empty. Save the manifest **outside** that path.

```sh
codevium-client local git-export --config "$verifier" --project "$project" \
  --incarnation "$inc" --work "$work" --receipt "$receipt" --revision "$revision" \
  --gitleaks "$scanner" --out "$PWD/export" > export-manifest.json
```

The verifier checks the committed receipt and signed acceptance evidence
for this objective, baseline and composition. The client verifies the
revision, tree and blob identities, screens the accepted copy before
writing and rereads the exported tree. Success returns project, revision,
receipt, tree and a fresh file inventory. A failed write can leave partial
output. Retain it for inspection and choose a fresh path. No branch is
created and no Git remote is updated. To abandon the trial, stop using
the copy, retain any needed receipts and continue in the original checkout.
Server-side retention and cutover are separate decisions.

## Focused evidence, 2026-12-23 local workstation time

[Recorded file inventories and receipt identities](git-snapshot-run.json)

Tested on the #112 branch from `ca675a6` with Go 1.27.5, Apple Git 2.54.0,
Gitleaks 8.30.1 and the [L01 guest profile](freebsd-service.md).
The freshly built FreeBSD archive SHA-256 was
`d85c7c1e2f357a97fde5c4db8524d241e15b0ddf09dc6c958cdc1a20367e9fda`.
The server used PostgreSQL 18.7 over TLS. The workstation used a loopback SSH
tunnel and separate generated role profiles in one private disposable lab.
The local acceptance harness needs controller and verifier access together.
Ordinary agents do not need the verifier's files.

1. Initialized a separate Git fixture from `examples/first-go-service` plus
   executable `scripts/check` containing a shell shebang and `exit 0`.
   Pinned `d60f65bb1cb73aaff19c0e801919b88b1591f249`. Configured an inert
   remote, a hook sentinel, an uncommitted edit and an untracked file.
   Independently read the committed index with `git ls-files -sz` and
   `git cat-file blob` and computed SHA-256 in Python. All seven paths,
   1,416 bytes and modes matched the preview and retrieved baseline.
   Inventory `deb25e8e000e7155c2c8a1b0468fad50fb622c712f468cca8f52c1f79598ebd4`.
2. Initial checkout against the work objective failed. Selecting the
   seed objective fixed it. First validation failed with test VM EOF.
   The sample requires CODEVIUM_LISTEN but the isolated worker supplies
   an empty environment and expects a printed loopback endpoint. A second
   objective could not claim a slot after that failure. Its receipt was
   unknown and its task still ready. Preserved the first state, stopped
   that service and used a fresh private cluster on the same guest.
3. Repeated the original import and got byte-identical responses. Baseline
   `5ebc7153e5ace5a964e46c2a1185f27258bdc266b01252058f1faca810484597`,
   publication receipt `382c8354bca1a68237f0fa5530eb51b5`. Agent A's
   proposal used a 127.0.0.1:0 fallback, printed the bound address and
   served that listener. Agent B documented GET /healthz. The Linux
   ARM64 QEMU worker built and tested the composed Go service with a
   trusted GET /healthz check for HTTP 200 and the bytes `healthy\n`.
   The FreeBSD guest hosted the API and database only.
4. The first artifact upload returned an unknown outcome. Receipt lookup
   was unknown twice. PostgreSQL also logged an idle transaction timeout.
   A separate transfer of the same 5,439,648-byte artifact completed in
   3.55 s. Resumed the same composition
   `7da0dd6d58eda3401a7f9e20ba067923c6ab43c2634a284f6850c9e0b5a894d3`
   via `local validate --composition`. Signed acceptance receipt
   `024cfa1ae3f427d16fdfdfab3bcdc2fa` identified revision
   `b0058ffc3107961d758eeab36257af612ad95cfa432838df5d7ddac1239a362c`.
   No automatic recovery or timeout fix is claimed.
5. Independently staged both expected edits in another Git index. Compared
   all seven exported files, modes, byte lengths and hashes. Export inventory
   `f3932b624439d5b8e11332098185919b8913928ae79085d6145cdfa2f7778d43`.
   Repeated to a second fresh path, got identical manifests and verified
   both members, source and artifact with `local verify-acceptance`.
   A different receipt and occupied destination failed. A second commit
   with the same content tested exact import replay with nine retained
   upload records. A mismatched task scope was refused.
6. A negative fixture reported a submodule, symlink, space in path, LFS
   pointer, credential path and synthetic secret. Blocked import made no
   journal changes. The hook never ran. Checked branch, HEAD, index, remote,
   working edit and untracked file. After powering off the guest, committing
   the preexisting edit in Git produced child
   `a62743af67c5f293596f694844dc14f0f1e71ee9` of the original pin.

The disposable guest synced and exited zero. The focused Go tests cover
scanner failure, selection, metadata and refusal before materialization.
The final CLI message edits and regression fixtures were checked locally.
No full history, untrusted execution qualification, physical FreeBSD or
milestone rehearsal is claimed.

The final client, Git reader and server-client package tests, vet and
Staticcheck passed. The separate [source-bound PostgreSQL/TLS check](server-read-api/evidence/ef98c48ee0004c78b4081483059d06ac/result.json)
ran on Linux ARM64 in 14.64 seconds. The owned container, volume and
private directory were absent afterward. The developer Podman VM was
stopped and the disposable FreeBSD disks, keys and downloads were removed.
