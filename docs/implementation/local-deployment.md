# Install and use Codevium locally

The local distribution runs one foreground server and one private PostgreSQL
cluster with four mTLS identities. The installer creates the database roles,
stages the signed initial authority, writes the witness, and activates the
project. The controller, verifier and two agents have separate client profiles.
All services bind to loopback. Keep the state directory private.

The current configuration requires Apple Silicon macOS, PostgreSQL 18.6 and
QEMU with Apple Hypervisor. Worker builds use an offline Go 1.27.5 Linux ARM64
module with a root verifier executable. The ordinary build uses vendored or
standard-library dependencies. Additional package builds can use an offline
module proxy embedded in the trusted build image.
The service prints its loopback address as the first line of stdout. The
build and artifact-only test guests have separate memory state, no host mounts,
and no virtual NICs. The verifier holds the signing identity on the Mac.

The local source budget is 64 MiB across 2,048 files, with an 8 MiB limit per
file and a 96 MiB worker frame to accommodate base64 and tree metadata. This
budget is selected by the private `--local-state` server and local CLI. The
existing staged production source profile retains its 32 MiB total, 1 MiB
file and 1,024-file bounds.

## Install and start

Use the repository's pinned Go 1.27.5 compiler. Supply PostgreSQL's
`bin` directory and an unused private state path with a short absolute path.

```sh
make local-build GO=.tools/go/bin/go
BIN="$PWD/.tools/local-bin"
STATE="$PWD/.tools/local-instance"
"$BIN/codevium-install" local --state "$STATE" --postgres-bin "$(brew --prefix postgresql@18)/bin"
"$BIN/codevium-server" --local-state "$STATE"
```

The installer prints the project ID and client profile paths. The server prints
its HTTPS address. On a normal stop, the server closes the API and its local
database. Start the same command against the same state directory to restart.
Use a fresh directory for a separate installation.

## Verify one reviewed Go proposal

Use the [N03 contract](../adr/0020-reviewed-go-tests.md) for a non-service
Go module. Review the complete source, test harness, controller test and
local Linux arm64 image first. Require an offline module cache and native
dependencies in that image. The first line of `go.mod` must declare the module.
Use a trusted local Docker engine on `/var/run/docker.sock`. Exclude hostile
code. An in-process test cannot defend against a candidate that spoofs it.

Start with a clean export and one allowed path. Use a fresh private work
file and an ordinary agent A proposal. Keep all private inputs outside source.

```sh
"$BIN/codevium-client" local onboard --single-go --state "$STATE" --work "$WORK" \
  --source "$BASE" --paths-a "$EDIT"
"$BIN/codevium-client" local propose --state "$STATE" --work "$WORK" \
  --agent agent-a --baseline "$BASE" --source "$EDITED" --intent "$INTENT"
```

Use the returned revision as `MEMBER`. If the result is uncertain, stop.
Use `local recover-proposal` with the original agent and publication receipt.
Never resubmit an unresolved claim or publication.

```sh
"$BIN/codevium-client" local checkout --state "$STATE" --work "$WORK" \
  --revision "$MEMBER" --out "$REVIEWED"
```

Compare this export to the reviewed change. Supply a private mode 0600 Go
test file of at most 64 KiB with one synchronous `TestCodeviumContract`.
Choose its module-relative package directory. Leave
`zz_codevium_contract_test.go` absent there. Use absolute physical paths.
Set `IMAGE` to the reviewed local image ID with its `sha256:` prefix.

```sh
"$BIN/codevium-client" local validate --state "$STATE" --work "$WORK" \
  --members "$MEMBER" --reviewed-source "$REVIEWED" --docker "$DOCKER" \
  --go-image "$IMAGE" --go-package "$PACKAGE" --go-check "$CHECK"
```

The verifier mounts only a read-only copy with the added test. It runs
`go test -json -count=1 -mod=readonly -timeout=45s ./...` without network
access. Require the named pass, successful exit and confirmed cleanup.
The output limit is 4 MiB. A failed run leaves the composition on hold.
Inspect the original journal and status. Do not resume or select a repair.
For success, retain the accepted revision and the evidence receipt.

```sh
"$BIN/codevium-client" local verify-acceptance --state "$STATE" --work "$WORK" \
  --revision "$ACCEPTED" --receipt "$RECEIPT" --source "$REVIEWED" \
  --expect-members "$MEMBER"
```

The signed artifact binds a transcript digest, manifest and source tree.
It contains no executable. Single-task work grants no release permission.

## Onboard, publish and accept

Give each agent a separate source directory from the same repository snapshot.
Use a clean source export, such as `git archive HEAD` extracted into a new
directory. The publication captures actual source bytes in the supplied
directory, so exclude repository metadata, credentials and build outputs.

```sh
"$BIN/codevium-client" local onboard --state "$STATE" --source "$BASE" \
  --paths-a policy.go --paths-b cache.go --work "$STATE/work.json"

"$BIN/codevium-client" local propose --state "$STATE" --work "$STATE/work.json" \
  --agent agent-a --source "$AGENT_A" --baseline "$BASE" --intent "Update bulk quota"
"$BIN/codevium-client" local propose --state "$STATE" --work "$STATE/work.json" \
  --agent agent-b --source "$AGENT_B" --baseline "$BASE" --intent "Cache quota by tier"
```

The B02/K04 objective-status release adds a read-only command for the
objective named in the work file.
It returns the objective ID, state, current objective version and accepted
revision. The CLI sends an authenticated `inspect` command with payload
`{"kind":"objective","id":"<objective ID>","offset":0}`. The ID must match
the command’s objective. A completed objective retains its accepted revision
across restart.

```sh
"$BIN/codevium-client" local status --state "$STATE" --work "$STATE/work.json"
```

Each proposal command claims its scoped task and publishes the source from
that agent's directory. It prints a revision ID. Use `--reads` to report
additional comma-separated source dependencies.

The K02/K04 successor client can also claim an ordinary agent task before
editing. This lets an agent confirm which baseline it owns and how long its
lease lasts.

```sh
"$BIN/codevium-client" local claim --state "$STATE" --work "$STATE/work.json" \
  --agent agent-a
```

Keep the returned `receipt`. Pass it to `local propose --resume-claim`
while the lease is live. The deployment's initial task lease is at most
30 seconds, so the expiration in `lease_until_unix` matters.

The K02/B02 successor client can resume an ordinary agent task if its
claim committed and the client stopped before sending the publication.
Use the original claim request ID from the deployment's saved commands.

```sh
"$BIN/codevium-client" local propose --state "$STATE" --work "$STATE/work.json" \
  --agent agent-a --source "$AGENT_A" --baseline "$BASE" \
  --resume-claim "$CLAIM_REQUEST_ID" --intent "Update bulk quota"
```

The client checks the committed receipt and inspects the current task
before publishing with the original owner epoch and task version. An
expired or replaced claim fails. For an already-sent publication, query
the receipt for its original publication request ID. Repair tasks use the
separate `--repair` flow below.

With the B02/O02 client, recover a proposal whose publication was sent
but whose revision ID was lost. Use the sending agent's identity and the
original `publish-revision` request ID. The client includes this ID when
a saved publication encounters a submission error. For a repair, include the same
`--repair "$REPAIR_TASK"` argument as the original publication.

```sh
"$BIN/codevium-client" local recover-proposal --state "$STATE" \
  --work "$STATE/work.json" --agent agent-a --receipt "$PUBLISH_REQUEST_ID"
```

Keep the original private command file in the deployment’s requests directory.
Recovery reads that command, the committed receipt and the dependency bytes, then recomputes
the immutable revision ID. It works after the claim lease has expired.
An unresolved receipt does not establish that publication failed.

Prepare the build and test images with the official Go 1.27.5 Linux ARM64
archive. The image builder checks the archive against its pinned SHA-256.
Supply a trusted Alpine ARM64 virt kernel as `KERNEL` and a trusted QEMU
aarch64 executable as `QEMU`.

```sh
make local-vm GO=.tools/go/bin/go GO_LINUX_ARM64_ARCHIVE="$GO_ARCHIVE"
"$BIN/codevium-client" local validate --state "$STATE" --work "$STATE/work.json" \
  --members "$REVISION_A,$REVISION_B" --checks "$CHECKS" \
  --qemu "$QEMU" --kernel "$KERNEL" --images "$PWD/.tools/local-vm"
```

`CHECKS` is an independently authored JSON array of HTTP checks. Each check
contains `id`, `method`, `path`, `status`, and the exact response `body`.
The validation command prints the composition, artifact, evidence and receipt IDs.
It returns the accepted revision or the single repair task. If a composition
was already selected, use `--composition ID` with the original checks and VM
inputs to resume validation. Saved mutation envelopes are under
`$STATE/requests`; query an unresolved mutation by its original receipt ID.

To require additional offline builds before the verifier runs its HTTP
checks, pass a comma-separated list of explicit project-local package paths
as `--packages`. For Codevium these are
`./cmd/codevium-client,./cmd/codevium-install,./cmd/codevium-server`.
Prepare the build image with `make local-vm GO_MODULE_PROXY="$MODULE_PROXY"`
and the Go archive argument above. `MODULE_PROXY` is a trusted local Go file
proxy with the pinned `@v` module metadata and archives. Go checks the module
hashes against the project’s `go.sum`. The signed tool identity includes the
package list and build image digest. The test guest receives the root verifier
executable and the independent HTTP requests.

If both agents change the same path, `local validate` reports
`overlapping-writes` with a `repair` task ID, its committed `receipt`, and the
new objective `version`. Create a fresh copy of the baseline and resolve the
overlap there using both agents' submissions. Publish that copy through the
repair task, then pass only the resulting repair revision to validation.

```sh
"$BIN/codevium-client" local propose --state "$STATE" --work "$STATE/work.json" \
  --agent agent-a --source "$REPAIRED" --baseline "$BASE" \
  --repair "$REPAIR_TASK" --intent "Resolve overlapping quota edits"
"$BIN/codevium-client" local validate --state "$STATE" --work "$STATE/work.json" \
  --members "$REPAIR_REVISION" --version "$REPAIR_VERSION" --checks "$CHECKS" \
  --qemu "$QEMU" --kernel "$KERNEL" --images "$PWD/.tools/local-vm"
```

Use the same checks and VM inputs for the repair. The repair checkpoint records
both original proposal IDs and the validation manifest. Acceptance requires a
new VM result and the verifier's signature over the repaired composition.

With the K02/G02 client, a repair agent can claim the repair task and
publish from another process while the original lease is live. Use the
same agent identity and the claim receipt from the first command.

```sh
"$BIN/codevium-client" local claim --state "$STATE" --work "$STATE/work.json" \
  --agent agent-a --repair "$REPAIR_TASK"
"$BIN/codevium-client" local propose --state "$STATE" --work "$STATE/work.json" \
  --agent agent-a --source "$REPAIRED" --baseline "$BASE" \
  --repair "$REPAIR_TASK" --resume-claim "$CLAIM_REQUEST_ID" \
  --intent "Resolve overlapping quota edits"
```

The B02/K04 successor also supports repair when one agent declares a read
with `local propose --reads` and the other changes what that agent read.
Pass `--repair-changed-reads` on the initial two-proposal `local validate`.
A `changed-read` result supplies the repair task, receipt and objective
version. Recompute the dependent change against the updated input and use
the single-revision repair flow above.

Retrieve the accepted revision into a fresh output directory. Local checkout
uses the same source bounds for transfer, materialization, and tree readback.

```sh
"$BIN/codevium-client" local checkout --state "$STATE" --work "$STATE/work.json" \
  --revision "$ACCEPTED" --out "$STATE/accepted"
```

With the B02/K04 successor client, check a retained acceptance and its
artifact without starting a VM. Use the work file and the receipt from
the original validation. The client needs the deployment's verifier
profile, enrolled certificate and saved acceptance submission.

```sh
"$BIN/codevium-client" local verify-acceptance --state "$STATE" \
  --work "$STATE/work.json" --revision "$ACCEPTED" --receipt "$RECEIPT"
```

The result identifies the accepted revision, signed tree, proposals and
required checks. The client fetches the artifact and verifies both its
Codevium blob ID and its SHA-256 digest against the signed evidence.

The K02/K04 successor adds `--source DIR` to the same command. Point it at
a clean checkout to also verify its source tree, including file contents,
names and executable modes. A matching directory returns
`"source_verified":true`. A changed or additional file makes verification
fail.

With the K02/G02 client, add `--artifact-out "$PRIVATE_DIR/artifact"`
to `local verify-acceptance` to save the signed artifact bytes. Supply a
fresh absolute filename in an existing private directory outside the
checkout being verified. The exported file has mode `0600`. An existing
destination or a failed source or evidence check prevents the export.

To require the exact proposals you intended, supply `--expect-members` when
verifying acceptance. The order of the two IDs does not matter. For a
conflict repair, supply only the repaired proposal ID. A membership mismatch
fails verification before the CLI exports an artifact. When the expected
set matches, the CLI returns `"members_verified":true`.

```sh
"$BIN/codevium-client" local verify-acceptance --state "$STATE" \
  --work "$STATE/work.json" --revision "$ACCEPTED" --receipt "$RECEIPT" \
  --expect-members "$REVISION_A,$REVISION_B"
```

This distribution covers one local project, a controller, two agents, and one
independent verifier. Real host-loss qualification remains a separate test lane.

### Inspect and pin a signed release before installation

The B02/O02 installer can verify a candidate bundle using the local
deployment's enrolled verifier certificate. Inspection works with the
server stopped. Use the returned `release` value to pin the exact bundle
when installing. The `--expect-current` value comes from `local-release-status`.

```sh
"$BIN/codevium-install" local-release-inspect --state "$STATE" \
  --bundle "$BUNDLE" --revision "$ACCEPTED"
"$BIN/codevium-install" local-release --state "$STATE" --bundle "$BUNDLE" \
  --revision "$ACCEPTED" --expect-release "$INSPECTED_RELEASE" \
  --expect-current "$ACTIVE_RELEASE"
```

## Verified local deployment

On November 29, 2026, a fresh Apple Silicon macOS 27.3 installation used
PostgreSQL 18.6, QEMU 11.1.1 and Go 1.27.2. The project was a separate
`quota-service` Go repository exported from Git commit
`ab9f98684025e72b9ba0fbcea69fd25160e7a18f`.

| Observation | Result |
| --- | --- |
| Agent A claimed and published a lower bulk quota in `policy.go` | `22919961517ff1a14b59ff1cd8ebbb6113193df8bb604df08a6bdfc7efb4eda1` |
| Agent B claimed and published an account-and-tier cache in `cache.go` | `386c8d517caf68c510065c81134f5bfeb1900b485a5c960788435b800d04804b` |
| Composition of both same-baseline proposals | `e21b70df49a170c638c7904734ef39f191c1228f09df0091a61f2bcf8ca852d5` |
| Independent artifact checks in QEMU | Four HTTP 200 responses with expected quota values, exercising standard-before-bulk and bulk-before-standard on distinct accounts |
| Validated artifact | `f6a4e70aab949814f4df47880a21672934b8f3ae766bf8550e88c1709aa49670` |
| Signed verifier evidence | `18ed8d3d9cea0bf257c36877340dc9db401f71783d4d49eb226bc8db15647c22` |
| Accepted revision | `57c1fc1d6454624e6083cd68c62f36df77e10b792a4733a6a7f246244a45321f` |
| Exact acceptance receipt | `bbf0bb0b424e7964be31615e237f4fd6`, committed with HTTP status 200 |

The first server exited normally and its PostgreSQL process logged a clean
shutdown at 19:22:51 UTC. The same installation came back on the same API
address with a new PostgreSQL process ready at 19:22:59 UTC. Fresh authenticated
reads returned the same revision ID, tree ID, installation incarnation and
byte-identical committed receipt. All five checked-out files matched the
pre-shutdown checkout. The two changed files matched the agents' independent
submissions byte for byte, and the other three matched the original baseline.
The two proposals composed directly. The separate
[two-agent acceptance record](../milestones/B-production-server/two-agent-acceptance.md)
covers the earlier conflict and recovery cases.

The production research check still requires a native read-API run against the
current source. Its archived native run used a different source snapshot.

## Verified overlapping-edit repair

On November 29, 2026, a separate installation of the same local stack imported
the same `quota-service` Git commit. Both agents independently edited
`policy.go` from one stored baseline. Agent A proposed lowering the standard
quota to 7. Agent B proposed lowering the bulk quota to 2.

| Observation | Recorded identity |
| --- | --- |
| Shared baseline | `107cb3c6de69103aec49dec4826715d74d566e7d2c08b67d90aa70ba750f1fe8` |
| Agent A proposal | `90308df0bbde1a657d3cf24d33e99e884600471fc2fe063920f7692d8c48e5c2` |
| Agent B proposal | `1752757c8a1c1f98bd05fb67060fc01b4526a10673780e8def6a106f60c0d583` |
| Overlap repair task | `6a6667a8ec59cb6cac07027cb4726a79` |
| Conflict receipt | `7db5e160dbec43032d9bd4a43a899753` |
| Agent A's repair proposal | `3a1e408a7163c4293e34f3fc79636d34eae7430d773a6e90fd796f811bcfc1b6` |
| Repaired composition | `c50c4761be79db77b2ddcf568b52c3a9bf616252155faf22a483991e8d8a70da` |
| Signed verifier evidence | `d1af71660a6d4dc586f70f3e351cda4f5c6cbfa8176c7018dab5cc55ecaae7fc` |
| Accepted revision | `1f73eab9b8f920e522abe15b291500d6988580d3ca69406c68e5800b006c9f86` |
| Acceptance receipt | `93d38595763173d865e6537fcb88ff50` |

The earlier installed server rejected the original selection without a committed
repair receipt. After the workflow was updated, the same persisted proposals
returned `overlapping-writes` and enqueued one repair. Replaying the exact
overlap command returned the original committed receipt and task. Agent A
claimed the repair and preserved both intended quota changes. The verifier
built it in QEMU and passed four HTTP checks. An independent Ed25519 signature
check using the verifier certificate passed, and the signed predicate matched
the repair proposal, composition, tree and retrieved artifact.

PostgreSQL logged clean shutdown at 19:35:00 UTC and readiness under a new
process at 19:35:09 UTC. A fresh CLI checkout returned the same accepted
revision, tree and incarnation. The complete source tree, committed receipt
and artifact matched the pre-restart copies byte for byte.

## Codevium working on its own source

On November 29, 2026, two agents used the installed local CLI to claim
separate work under the [canonical backlog](../backlog/backlog.json).
The assignments were bounded parts of K01 and K04, with CV-T01 and
CV-T02/CV-T08 coverage from the
[admitted local kernel test design](../milestones/M2-local-kernel/TDD.md).

| Task | Agent's change | Proposal revision |
| --- | --- | --- |
| K01 | Reject malformed causal revision IDs in `source.NewDependencies` while preserving valid preimages, ordering, and deduplication | `ff24caba91bd724eaf3beb4641b2a4aa2b439756c4ef5edfb5a18bd44167e46e` |
| K04 | Copy mutable inputs to `validation.NewGoHTTPManifest` so caller mutations cannot change the governing identity | `7f6b6e0a2b3f78685e77b5192b0c45e6f4f5a8919d1dc4262f3aa4ba0bcf9e86` |

The first composed snapshot exceeded the installed VM client's 2 MiB raw
source limit. The retry preserved both patches and the exact governing checks.
It used a 244-file snapshot of the current working tree, whose Git HEAD was
`39dbbf3468088513ae4f028b350464886ef8d816`. The snapshot retained the runtime
source, examples and backlog and omitted ancillary documentation and history.
It included a pilot-only HTTP probe and Go vendor metadata for the probe's
standard-library dependency closure. The probe called the actual
`internal/source` and `internal/validation` packages. The controller fixed
four checks before the agents edited their files. On the baseline, the valid
inputs passed, malformed causal IDs reached downstream validation instead of
being rejected at construction, and caller mutation changed the manifest ID.
The combined revision passed all four checks in the isolated QEMU worker.

| Record | Identity |
| --- | --- |
| Native shared baseline | `884724d34a026eeb452810a9df47e1a318be5f857dd8cc7f56ca541ac4cd6f7b` |
| External HTTP checks SHA-256 | `052cb41f0b7fa58988b7131da5dbe8a84b1d9fa9e046e7beb008f26eb13d69a3` |
| Composition | `7750ddc5cc8ab2db387885135014c796af6542774c44e24d8becf6a341bcff77` |
| Signed verifier evidence | `3f8f088bb38e3505a4158db2c0facf0a1bbb8d02ae82983de1fc8f34a126b247` |
| Accepted revision | `32a2a76d4c3652c1341de7a2bd0a9befd64fbbe2f2eb9c3007ca86e8a46e4728` |
| Committed acceptance receipt | `1372b1582c3ab41c0c3cba5269bb922a` |
| Validated probe artifact | `3f6ff568e2b1c4a637bf1a1aab33191cae556b42e994ee6cd9960dcd9684f6f2` |

An independent Ed25519 verification matched the signed evidence to both
proposals, the exact tree and the downloaded artifact. The CLI checkout
matched the baseline plus the two assigned patches byte for byte. The four
accepted source and test files were copied into the ordinary working tree
after checking their original bytes against the baseline. This run provides
source-to-acceptance evidence for S01. Building and operating a Codevium
release remain separate qualification work.

## Full-repository build on the accepted local upgrade

On November 29, 2026, the existing local CLI signed the bounded source and
offline worker upgrade. The three macOS executables and the Linux ARM64
worker images were built using the accepted changes. The accepted installer
provisioned a fresh private PostgreSQL cluster. The new server and CLI then
imported the complete tracked and pending source tree as one native baseline,
including historical evidence files and the independently authored verifier
probe. The export excluded Git metadata and local tool, build, and deployment
state.

The two agents received separate assignments from the canonical
[K02 and K03 backlog entries](../backlog/backlog.json).

| Story | Change | Proposal revision |
| --- | --- | --- |
| K02 | Reject malformed work-reply request IDs, incarnation IDs and negative versions before emitting a success envelope | `4fdb90b2010a681704639bde8dbaf2f163717f47de0da90bbd481d79b4e1fcef` |
| K03 | Give successful infrastructure plans their own copies of mutable input so plan identity survives changes to caller data | `f4da0f398bae9b257d02e8cdd5f98debf81e9c893e45c3efae07cfd3de206fb9` |

The build guest compiled the Codevium installer, server and client offline
from the full composed tree. Six independently authored checks ran in the
separate artifact-only guest. Four checks exposed the two bugs on the
unmodified baseline, and all six passed on the combined revision. Independent
verification matched the Ed25519 evidence to both proposal IDs, the full tree,
the ordered package list, the build image, the effective offline proxy and the
downloaded verifier artifact. The complete checkout contained 1,095 files
and 45,074,890 bytes, including the verifier probe. The accepted story files
were copied into the working tree only after comparing the original files
to the immutable baseline.

| Record | Identity |
| --- | --- |
| Signed source and worker upgrade | `c10f26f1a29eef0ad5d28fec6044173ca01160a332c01d4528d44f1517521d9f` |
| Upgrade receipt | `337532aafdcdc1899e91d7c8193bcf21` |
| Full shared baseline | `6f21bd1abc2b333d23f26f4ae24ba0a5e9a25da5fc131abf55e3ba548428070b` |
| Full composition | `26849607b9dc03905b3c1da1bb9cfa055406306c068aa3df67337c4a71abb6f6` |
| Full signed evidence | `e2d422ae8dfdfaa3bbd1a4c2c80ccc626e9968bdc2a653f7785918dd2fd425e5` |
| Accepted two-story revision | `490249f74f8af47d2335bfc38f2dcf6e6f94ffe558cd4bfb168b76a82ea1c9c7` |
| Committed two-story receipt | `417a21d80876b601dd921238c71c78e1` |
| Signed checkout readback fix | `bd7075d663bc7f44bf301bad095cc975e24f77068a3a4a835d467a33b3bb3fdd` |

An earlier full build passed its functional checks with a manifest that
misstated the proxy setting. The recorded result above comes from the
corrected, reinstalled build, whose signed manifest and guest share the
build-mode selection. The first full checkout materialized the tree but
failed readback under the smaller production bounds. The separately signed
checkout fix gives materialization and readback the same local bounds. The
already accepted full revision then checked out successfully through the
installed CLI, with its exact tree ID and committed receipt. After a normal
restart of the installed server and PostgreSQL, a new full checkout and
receipt matched the pre-restart copies byte for byte.

## Build and install a signed local release

The local release path covers the Codevium client, installer, and server on
Apple Silicon macOS. It uses the accepted revision and its original
acceptance receipt. The CLI checks the committed receipt and signed
governing evidence, retrieves the exact accepted tree, and cross-builds the
three native commands in the networkless VM using the file proxy in the
trusted build image. The release signature binds the accepted revision,
tree, original evidence, deployment, build inputs, and binary digests.

```sh
"$BIN/codevium-client" local release --state "$STATE" --work "$WORK" \
  --revision "$ACCEPTED" --receipt "$ACCEPTANCE_RECEIPT" --out "$BUNDLE" \
  --qemu "$QEMU" --kernel "$KERNEL" --images "$IMAGES"

"$BIN/codevium-install" local-release --state "$STATE" --bundle "$BUNDLE" \
  --revision "$ACCEPTED"
```

Use an image built with the offline Go module proxy described above. Supply
an unused absolute bundle path under a private directory. The installer
verifies the bundle against the deployment's enrolled verifier certificate.
It stages and reads back all three binaries before changing
`$STATE/runtime/current` atomically. Run the following command on the next
normal server start. The install command leaves prior version directories
available for explicit reinstallation and keeps the existing PostgreSQL
state and client profiles.

```sh
"$STATE/runtime/current/codevium-server" --local-state "$STATE"
```

This is the local G02/O02 release lane and a step toward S01 self-hosting.
It uses Codevium's own release signature and the enrolled local trust root.

### Signed upgrade and two-story run

The first local bundle was built from the exact accepted K02/K03 revision
`490249f74f8af47d2335bfc38f2dcf6e6f94ffe558cd4bfb168b76a82ea1c9c7`.
The installer rejected a copy with an altered executable and then activated
release `3174bcd45d46097f97c09eb38370e34f2ac74afa4db1625af64288e04633ca2a`.
The restarted native server used the original PostgreSQL state, address, and
incarnation. The installed client returned the original byte-identical
acceptance receipt. Its older checkout used the previous readback limit, so
the later readback client performed an independent full checkout through
that same running server and obtained the original tree byte for byte.

Two agents used the running signed release to claim and publish separate
backlog tasks from a shared full source baseline.

| Story | Verified behavior | Proposal revision |
| --- | --- | --- |
| G02 | Bundle verification rejects extra, missing, duplicate and aliased file names | `451b68774b7c1e8ce198e92d46350954a37b0a14791a8e8b91ec03c2658a9e7b` |
| N01 | A short VM frame header returns an error before any payload is written | `a640555cbf62b435289ff40f5fff05285992795fd37da9fe3905934cc4c0b0d6` |

The three Codevium commands built offline and all four independent checks
passed in the worker. A separate signature and artifact check bound the
receipt to both proposals and the 1,099-file checkout. The exact approved
story files were copied into the working tree.

| Record | Identity |
| --- | --- |
| Shared baseline | `3d456040eab0c3b6cecb4311ef4d759cd90335e0c0b6c1f12c79856770caad8f` |
| Composition | `4daafbab8e9033ca992e51644038d6fd286349def331b215fc298f80d5859c56` |
| Signed evidence | `587ae18aa82c877e8076f4c801ed7e6e233e812b74b205a66fd6ce012fd37257` |
| Accepted successor revision | `13552b5ce1f666b76e7fc01ce9d9f30f67bfca5e61f281804d3d95296250e8a0` |
| Committed receipt | `fd5befb663d09cb830ab5f00205b7e42` |
| Successor release | `f6ce0e5455fbd89edf4168d8481ea91a85d5cc92dae792bb7ffb556a149f29f1` |

The successor's installer rejected a correctly signed bundle containing an
extra file and left the active release pointer intact. Reinstalling its
unchanged bundle returned the same release and activation path.

After restarting on the successor, its own CLI checked out the complete
accepted tree and returned the same committed receipt. It then rebuilt all
three native binaries byte for byte in QEMU and signed a fresh bundle. Its
own installer verified and activated that bundle as release
`9725292aae47537653ce9a69dc49bfb13eac49e4812898d89744d3d27295710d`
against the same deployment.

### Verify a rollback and restore

Keep a known signed installer path when selecting an older release. The
older K02/K03 binaries can serve the existing deployment, and the retained
G02/N01 installer can select either signed bundle. Use the release ID for the
bundle directory and the accepted source revision for `--revision`.

```sh
"$RETAINED_INSTALLER" local-release --state "$STATE" \
  --bundle "$STATE/runtime/releases/$RELEASE_ID" --revision "$REVISION"
```

After each selection, stop the running server normally and start
`$STATE/runtime/current/codevium-server --local-state "$STATE"`. Verify
each expected acceptance receipt and check out its exact source revision.

On November 29, 2026, at loopback port 55639, the installed G02/N01 release
`9725292aae47537653ce9a69dc49bfb13eac49e4812898d89744d3d27295710d`
was rolled back to K02/K03 release
`3174bcd45d46097f97c09eb38370e34f2ac74afa4db1625af64288e04633ca2a`
and then restored to the original G02/N01 release. The two server restarts
used the same PostgreSQL data and the same deployment incarnation. The
retained release installer verified the signatures and binary digests
before each activation.

Both installed clients returned the same committed receipts before rollback,
while running K02/K03, and after restoration. The two exact source revisions
also matched their original trees byte for byte at all three points. During
rollback, the retained newer client fetched the full trees through the
older running server because K02/K03 predates the large-checkout readback
fix.

| Source retained across rollback and restoration | Committed receipt |
| --- | --- |
| `490249f74f8af47d2335bfc38f2dcf6e6f94ffe558cd4bfb168b76a82ea1c9c7` | `417a21d80876b601dd921238c71c78e1` |
| `13552b5ce1f666b76e7fc01ce9d9f30f67bfca5e61f281804d3d95296250e8a0` | `fd5befb663d09cb830ab5f00205b7e42` |

With a status-capable installer, verify the selected release and its
installed bytes without changing the selection.

```sh
"$INSPECTION_INSTALLER" local-release-status --state "$STATE"
```

The command reports the selected release ID, accepted source revision, and
active path after verifying the signed manifest and command digests. If
activation changes the pointer during verification, it reports the
interruption so the operator can inspect again.

The restored G02/N01 release assigned and ran two more stories from one
full source baseline.

| Story | Verified behavior | Proposal revision |
| --- | --- | --- |
| O02 | Inspect the selected signed release, source revision and binary bytes through `local-release-status` | `308a03274ff93110d8208dc6da39215c678c9509ba9ac9d83b91f562c38e5e6c` |
| K04 | Reject nonempty expected bodies for HEAD, HTTP 204 and HTTP 304 before starting a build | `bfbb948b25ef8be9b08550d399f39aef847b40c85831402b91c9e360c77c8422` |

The three Codevium command packages built offline and eight independent
checks passed in QEMU. The accepted revision
`53dc788e13988b28ce458c2d0989c24cbfd50650ce16931837c3fd56e39c2add`
returned committed receipt `77e4c2e55b25cce411bdac5ec9be13e5`.
Independent verification matched the evidence signature and artifact to
both proposals and the exact 1,101-file checkout.

The restored CLI built signed inspection bundle
`7b9ec32b0eb7ad1393991d8c5801722498697cf8ba8cc97455abb0cd6ef29e59`
from the accepted story revision. Its installer ran the new read-only
status command on the real restored deployment. It reported G02/N01, and
the active pointer, retained release inventory and file digests matched
before and after the inspection. G02/N01 remained the selected release.

### Install O02/K04 and retain accepted history

The signed O02/K04 inspection bundle
`7b9ec32b0eb7ad1393991d8c5801722498697cf8ba8cc97455abb0cd6ef29e59`
was subsequently installed on the same deployment. After a normal server
restart, the installed `local-release-status` command returned that release
and its source revision. All three installed executables matched the
verified bundle byte for byte.

The installed CLI retrieved all three earlier accepted source trees from
the running server. The full trees, revision IDs, tree IDs, deployment
incarnation and receipt bytes matched the retained observations.

| Accepted revision | Committed receipt |
| --- | --- |
| `490249f74f8af47d2335bfc38f2dcf6e6f94ffe558cd4bfb168b76a82ea1c9c7` | `417a21d80876b601dd921238c71c78e1` |
| `13552b5ce1f666b76e7fc01ce9d9f30f67bfca5e61f281804d3d95296250e8a0` | `fd5befb663d09cb830ab5f00205b7e42` |
| `53dc788e13988b28ce458c2d0989c24cbfd50650ce16931837c3fd56e39c2add` | `77e4c2e55b25cce411bdac5ec9be13e5` |

Two agents used the installed O02/K04 release to claim separate tasks from
the same full-source baseline,
`6b86d2dd5c6d86b17578ace7d1be4f4afad339ed715ea97b21d02a780b03807c`.

| Story | Verified behavior | Proposal revision |
| --- | --- | --- |
| G02 | Verify executable permissions on the same descriptor used to check signed binary bytes | `4fa576d1eff57c0d44f6c27c263ae248f6c0dff51c6d021b01df04f87d090c65` |
| B02 | Upload only new blob IDs when publishing against a verified baseline, and continue uploading the tree and dependency records | `0b0b8a40839f74e7d2841ac3bb06207801f323a1e81f261cd05d878ccdaaa863` |

The installer, server, and client built offline, and six independent
checks passed in QEMU. The accepted revision
`8c80a9b66a5fd4d48518f0830eea38f1f50dc26ef41f4f66991607cff0645d16`
returned committed receipt `0f81c034d524b6971d8e51ca477c5b62`.
Independent verification matched the signed evidence, artifact and full
1,101-file checkout to the exact two proposals.

Signed bundle
`1e3f97d29b9c26fec87f37fab6d80f1bb7c68b129d9235ee500f05ae40e900c8`
provided native test binaries. In an isolated copy, removing owner
execute permission made status reject an otherwise byte-identical signed
binary. In a disposable local deployment, the accepted CLI published a
rename, a copy, and one changed file against a verified baseline. The
read-only receipt audit counted three uploads for the proposal, one new
blob plus its tree and dependency records. The scratch server shut down
normally. O02/K04 remained selected on the original deployment.

### Install G02/B02 and retain accepted history

The signed G02/B02 bundle
`1e3f97d29b9c26fec87f37fab6d80f1bb7c68b129d9235ee500f05ae40e900c8`
was installed and the server restarted on the existing deployment. Its
installed status command returned the same release and accepted revision
as the activation result. Each installed executable matched the signed
bundle. Through the running server, the installed client retrieved all four
earlier source trees and receipts. The revision IDs, tree IDs, deployment
incarnation, source bytes and receipt bytes matched the retained originals.

| Accepted revision | Committed receipt |
| --- | --- |
| `490249f74f8af47d2335bfc38f2dcf6e6f94ffe558cd4bfb168b76a82ea1c9c7` | `417a21d80876b601dd921238c71c78e1` |
| `13552b5ce1f666b76e7fc01ce9d9f30f67bfca5e61f281804d3d95296250e8a0` | `fd5befb663d09cb830ab5f00205b7e42` |
| `53dc788e13988b28ce458c2d0989c24cbfd50650ce16931837c3fd56e39c2add` | `77e4c2e55b25cce411bdac5ec9be13e5` |
| `8c80a9b66a5fd4d48518f0830eea38f1f50dc26ef41f4f66991607cff0645d16` | `0f81c034d524b6971d8e51ca477c5b62` |

With a guarded installer, retain the release ID returned by
`local-release-status` and pass it back as the expected current release.

```sh
"$INSTALLER" local-release --state "$STATE" --bundle "$BUNDLE" \
  --revision "$REVISION" --expect-current "$ACTIVE_RELEASE_ID"
```

The installer checks the selected release under its activation lock. If the
expectation is stale, it returns an error before staging a version or
changing the active pointer.

The installed G02/B02 release ran two stories from the same full source
baseline `052222830da499fedc3d5adfb23a34d7b5ff5aa5a2b4e5734038b8d57433be60`.

| Story | Verified behavior | Proposal revision |
| --- | --- | --- |
| O02 | Require the selected release to match `--expect-current` while holding the activation lock | `9518e3f4724cbf904e56fcc5b29f34a9348eac9c7dd78967a92f8fd978747c30` |
| N01 | Reject unknown fields in typed VM JSON messages and continue rejecting trailing JSON and oversized frames | `0046a08c4dda5759a1654505db0209ecc4fe52e06b757b9b3313d726fbc0408e` |

The three Codevium commands built offline, and seven independent checks
passed in QEMU. Independent signature and artifact verification matched
both proposals to the 1,102-file checkout. The accepted revision
`57875bcb0856c0a11c18d28e1b88a21c36ac79b6fe46f9cf27ace560aaf5df98`
returned committed receipt `09c64fb4517314766009a1ef14494cac`.

Signed bundle
`b036dcaa3fbe8483b9c4f1ff5b010e087abf0daa3bad84c7081cea091b0ba059`
provided the native guarded installer. In a detached copy, it rejected a
stale expected release without changing the release inventory, then activated
the verified bundle when the expectation matched. The original deployment
continued to report G02/B02 as active.

### Install O02/N01 and accept filename conflict and release compiler checks

The local installer activated signed O02/N01 release
`b036dcaa3fbe8483b9c4f1ff5b010e087abf0daa3bad84c7081cea091b0ba059`
on the existing PostgreSQL deployment. After a normal restart,
`local-release-status` reported that release and source revision
`57875bcb0856c0a11c18d28e1b88a21c36ac79b6fe46f9cf27ace560aaf5df98`.
The installed server, client and installer matched the bundle byte for byte.

The installed CLI retrieved K02/K03, G02/N01, O02/K04, G02/B02 and O02/N01.
For all five, the full checkout, file modes, revision ID, tree ID, deployment
incarnation and committed receipt matched the retained originals. Each
receipt's evidence signature also verified against the enrolled verifier.

Two agents published from baseline
`5a0131351bd6236de200cca1df3ad97dfd17319d3caf7f597a841222215ff7d9`,
an export of O02/N01 with the current operator guide and an independent test
service. Agent A recovered its first claim by request ID. After that lease
expired, it claimed the same task with the observed version and epoch and
published through the installed CLI.

| Backlog slice | Behavior | Proposal revision |
| --- | --- | --- |
| B02 | Route parallel additions such as `Readme` and `README` to conflict repair. A single case-only rename remains valid. | `3388a9b18bd62703973678b32f55f5cf8695e730ede9de8fb93e09e9033826f8` |
| G02 | Require each release command's embedded compiler version to match the local profile's `go1.27.2` pin at signing and bundle readback. | `f0babd06dd8492935911c9f050dcfa684940c12cc0ee2f6630adc0722b4d1190` |

All three command packages built offline and eight checks passed in QEMU.
The installed server accepted revision
`4836d13e89c7491dec1959b4d8c1fbd3f2315d16061f9f13c976bbc5d22b0a68`
with committed receipt `81cb163472f5c2e78a782b36afb9846f`. Independent
verification bound both proposals, the artifact and the complete 1,102-file
checkout to signed evidence
`57f67794b667ccca56bdb518e09984567b4c5412d360f2c2f3d36197c92952ba`.

The signed successor bundle is
`8752356c05bf87c3413dff32512cb9918d6324758dc612eef751799fc7cbb3a1`.
Its server and client ran in a disposable local deployment. Two proposals
added `Readme` and `README` separately. Composition returned
`overlapping-writes` and opened repair task `cbe4e1a3496b7ab79345feb07c118bda`.
After restarting that deployment, the controller retrieved the same repair in
committed receipt `78e0fbbee014e6b17f10b76c617c568d`.

The accepted signing code signed the three original native commands with
an ephemeral test key. Changing only the compiler field in a copy of the
client to `go1.27.3` made signing fail. The predecessor had signed the same
altered input. O02/N01 remained active on the main local deployment.

The full Go suite and `go vet` passed in a copy of the accepted checkout
with its pinned toolchain. The repository-wide `make verify` gate still
stops at the historical read-API check because the current source and
module graph differ from the archived native execution.

### Install B02/G02 and accept claim resumption and directory conflict repair

The guarded installer selected signed B02/G02 release
`8752356c05bf87c3413dff32512cb9918d6324758dc612eef751799fc7cbb3a1`
from the expected O02/N01 predecessor. After a normal server restart,
`local-release-status` reported the same release and accepted source
`4836d13e89c7491dec1959b4d8c1fbd3f2315d16061f9f13c976bbc5d22b0a68`.
All three installed executables matched the signed bundle byte for byte.

Through the restarted server, the installed CLI retrieved all six source
trees and committed receipts. Their revision IDs, tree IDs, deployment
incarnation, files, modes and receipt bytes matched the retained originals.
All six evidence signatures verified against the enrolled verifier.

| Accepted work | Committed receipt |
| --- | --- |
| K02/K03 | `417a21d80876b601dd921238c71c78e1` |
| G02/N01 | `fd5befb663d09cb830ab5f00205b7e42` |
| O02/K04 | `77e4c2e55b25cce411bdac5ec9be13e5` |
| G02/B02 | `0f81c034d524b6971d8e51ca477c5b62` |
| O02/N01 | `09c64fb4517314766009a1ef14494cac` |
| B02/G02 | `81cb163472f5c2e78a782b36afb9846f` |

The next two agents published from shared baseline
`89dbcaaf9039018d3a1373405035de07ac19cb827fca55ea5b3d137c8d42dc5f`,
the B02/G02 checkout with the updated operator guide and independent
acceptance fixture.

| Backlog slice | Behavior | Proposal revision |
| --- | --- | --- |
| K02 | Resume a confirmed, live claim before publication using its receipt and the current task observation. | `31a93ee3c4ed242fc9ab1c923cc81ccd8cb37ea3f7fa6f72f13d9249bdd3ea72` |
| B02 | Open a repair task when a proposal adds a child beneath a directory another proposal removed or replaced. | `6429935f6374013b547e9d7965acc7d71755381e4f65391075c4b7978fe5f8ba` |

All three command packages built offline and ten checks passed in QEMU.
The server accepted revision
`08c3685fdfd53423831cc7776744169037eb86f0395721ac8bf5b78f912f5277`
and returned committed receipt `b85b3781e07bf2520d142a06dccc49f1`.
Independent verification bound both proposal IDs, the artifact and the
1,106-file checkout to the signed evidence. The resulting signed bundle is
`3607acfa328aaf4d28f90f97ac74d4a61b1e26e7c488f44d47844f303055edd9`.

That bundle ran a second pilot on a disposable local PostgreSQL deployment.
One CLI process claimed agent A's task and exited. A fresh client used
`--resume-claim` to publish at the original task version and epoch 1.
The saved commands showed one claim. Agent B's attempt to resume A's
claim was rejected. Agent A removed `docs` while agent B added
`docs/guide.txt`. The server opened repair task
`cbf418d4b2204639e66e6ccab00ca730`. The repair moved the guide to the
repository root. The VM served the preserved guide, the signature verified,
and the repaired checkout matched its committed acceptance receipt
`43d3daf6243290e1758edb798402b0e0`.

The full Go suite and `go vet` passed on a copy of the accepted Codevium
checkout. The repository-wide `make verify` gate still stops at the archived
read-API native source comparison. The disposable server shut down, and
the main deployment continued to report B02/G02 as active.

### Install K02/B02 and accept changed-read repair and acceptance verification

The installer activated signed release
`3607acfa328aaf4d28f90f97ac74d4a61b1e26e7c488f44d47844f303055edd9`
with B02/G02 as its expected predecessor. After the server restarted,
`local-release-status` returned that release and revision
`08c3685fdfd53423831cc7776744169037eb86f0395721ac8bf5b78f912f5277`.
All three installed binaries matched the signed bundle.

The installed CLI retrieved the seven accepted checkouts and committed
receipts for K02/K03, G02/N01, O02/K04, G02/B02, O02/N01, B02/G02
and K02/B02. Revision IDs, tree IDs, incarnation, files, modes and receipt
bytes matched the retained originals. The seven evidence signatures
verified against the enrolled verifier certificate.

Two agents published from baseline
`eeabc18a071b58cc05945f344d88c7c45009f09da8539bb3a2ba1f51a9aeab52`,
the K02/B02 checkout with its updated operator guide and an independent
test service.

| Backlog slice | Behavior | Proposal revision |
| --- | --- | --- |
| K04 | Verify a committed acceptance and the actual artifact through a read-only CLI command. | `9d15e09198339aecae4a1ce2ac61e8c5031b87d9ed1a70c550515f94fd78e352` |
| B02 | Let a controller opt into one repair when a second proposal invalidates the first agent's declared read. | `4f500d5ae4afef27061193d35f9435768bb010fd73a0387886e9a39cf3c56265` |

The installer, server and client built offline, and ten checks passed in
QEMU. The combined accepted revision is
`5f8e88a2274106c24c84b3d4ccfe7b4f952035cfa43ba1d0c2137335cba4d212`
with committed receipt `f3dc6b2fe4a070ae922f3221e251c69a`.
Independent verification matched the two proposals, artifact and complete
1,111-file checkout to signed evidence
`59da8dda03c620a8fe97aaa3d67aa4bf89c14d6083d4ef39c3c001082ab04189`.

The resulting signed successor bundle is
`595eebdf68aebf778f8c78315fe75347571205d68295a78b4e2f09515935862f`.
Its `verify-acceptance` command retrieved and verified all eight committed
acceptances and artifacts through the running K02/B02 server. A receipt
paired with the wrong revision failed, and the saved mutation request
inventory stayed unchanged.

In a disposable deployment running the signed successor, agent A published
a quote based on a declared read of `rate.txt`. Agent B changed the rate
from 10 to 20. With `--repair-changed-reads`, the server returned
`changed-read` and opened repair task `4d147fe631d63d07260df4c04beaa4cd`.
Replaying the original compose request returned the same task and receipt.
The repaired service served the quote at 20 in the test VM. Its accepted
checkout retained both the new rate and the updated report. The new CLI
verified the repaired artifact and receipt `492cd8f3c8d856cfb994baf0eba7c930`.

The Go suite and `go vet` passed on the accepted Codevium checkout with
the pinned toolchain. Repository-wide `make verify` still stops because
the current read-API source and module graph differ from the archived
native run. The disposable server shut down. K02/B02 remained active on
the main local deployment.

### Install B02/K04 and verify eight historical acceptances

The guarded installer activated signed B02/K04 release
`595eebdf68aebf778f8c78315fe75347571205d68295a78b4e2f09515935862f`
from the expected K02/B02 predecessor. After a normal restart on the same
PostgreSQL deployment, `local-release-status` reported that release and
accepted source `5f8e88a2274106c24c84b3d4ccfe7b4f952035cfa43ba1d0c2137335cba4d212`.
The installed server, client and installer matched the bundle byte for byte.

The installed CLI retrieved and verified K02/K03, G02/N01, O02/K04,
G02/B02, O02/N01, B02/G02, K02/B02 and B02/K04. For every acceptance,
the revision, tree, incarnation, complete source checkout and committed
receipt matched the retained originals. The installed `verify-acceptance`
command verified all eight artifacts and their signed evidence, and an
independent Ed25519 check verified each evidence signature.

Two agents used the installed CLI to publish from shared baseline
`bfc78e8db872b96a07eeba6baf3bb8e3ce57f08c8a348d51be9458cefd3328c9`.
The baseline was the B02/K04 checkout with the current operator guide and
a test service that exercised the two new behaviors.

| Backlog slice | Behavior | Proposal revision |
| --- | --- | --- |
| K02 | Claim the assigned ordinary task before publishing and return the receipt, baseline and lease. | `ceb0f14f6cd33c99b4cfe79096424fe412870c10e0fc5db1ce1273c0895060b1` |
| K04 | Compare a complete local source directory against the tree recorded in a signed acceptance. | `1575c40b2acfb910db6365ffceeca40c09a4100897b1c62dfbc0212164aa9adc` |

The installer, client and server built offline, and all twelve governing
checks passed in QEMU. B02/K04 accepted combined revision
`ada43ed3e30235991de22b863e1adf4127b204aaa6fbafd62ebb141488a74299`
with committed receipt `3824fee14610ef62b54995e6b496858f`.
Independent verification bound both proposals, the artifact and the complete
1,115-file checkout to signed evidence
`cb6134dff4e487606e47ca6b746e944b7389819fbcd8116e341baea2e0967f83`.
The signed K02/K04 bundle is
`311eb5484c0d67b0c55c155f6c34703d772eed627b36808e65935162e47d9284`.

The successor client verified all nine source directories against their
signed acceptances and retrieved all nine artifacts from the main deployment.
In a disposable local deployment, each agent claimed its task, edited its
own copy of a Go capacity service and published with the original receipt.
Both used epoch 1 and task version 2. Attempts to claim a swapped assignment
or repeat an existing claim produced no new mutation requests.

The combined service returned `large 4` in the VM and earned committed receipt
`1189098757d08fad26b1acd7c8d54aa6`. The new CLI verified its checkout,
then rejected copies with edited content, a changed executable bit or an
extra file. The disposable server shut down normally.

The full Go suite and `go vet` passed on a copy of the accepted Codevium
checkout. The repository-wide `make verify` gate still stops at the archived
read-API source and module comparison. The main deployment continued to
report B02/K04 as active.

### Install K02/K04 and accept repair claim resumption and artifact export

The installer switched from B02/K04 to signed release
`311eb5484c0d67b0c55c155f6c34703d772eed627b36808e65935162e47d9284`. After a normal restart on the same PostgreSQL state,
`local-release-status` reported that release and revision
`ada43ed3e30235991de22b863e1adf4127b204aaa6fbafd62ebb141488a74299`. The three installed binaries matched the signed bundle.

The installed client retrieved all nine earlier revisions and their committed
receipts. Each receipt matched its retained bytes. Each fresh checkout's tree,
file contents and modes matched the historical checkout. The client verified
each artifact and source tree against its signed acceptance, and an independent
Ed25519 check verified all nine signatures against the enrolled certificate.

Two agents published from shared baseline
`15133189126ded6311128a1b7aacdcf49a271ea82999ad7f8926d742305f0e70`, built from the accepted K02/K04 checkout
with the current guide and a frozen HTTP test service.

| Backlog slice | Accepted behavior | Proposal revision |
| --- | --- | --- |
| K02 | Claim a conflict repair and resume publication with its original receipt and live owner fence. | `409b2f78ee39adfef33b9406616daaeb63b093b03fdd6767e566a7c4e8e38ee3` |
| G02 | Export verified artifact bytes privately to a fresh file after checking the signed acceptance and any requested source tree. | `86af05ad0887f5cb0200610d1afd66f59650bdac74245e3fe78720d67445a135` |

The QEMU worker built the installer, server and client offline. Its test
guest passed 12 HTTP checks. K02/K04 accepted the combined revision
`8a815cfdf765715778392a9008a83bfede58853fb3bd9ee3e8b9b2ced428adf6` with committed receipt `35c7789c623c0b8d48948a06abaa8c09`.
Independent checks bound both proposals, the full checkout, and the artifact
to signed evidence `9286de4e839fccfaf9182e11bce73af25c35f96cebeb208dc34ded7c1d747672`. The signed K02/G02 bundle is
`8c5466edb846f66920133129ecd09da59fc0352de47262add58f9188876a6cff`.

In a separate local deployment, both agents edited the same Go service
label. The server detected overlapping writes and opened repair task
`88909331c7ca253835248761ff4b3ef2`. Agent A claimed it in one CLI process
and published the combined label from another using the same receipt.
The deployment recorded exactly one claim for the repair. Attempts to use
an ordinary task as a repair, repeat the claim, resume as the wrong owner,
or resume against the wrong task failed before a new mutation.

The repaired service returned `ready and online` in QEMU and received
signed acceptance with receipt `c916f87603611f504a6a82b495f30e08`. The
successor verified the checkout and exported 5,374,112 artifact bytes,
which matched both the server blob and its signed SHA-256. Existing files,
a symlink, a destination inside the verified tree, a changed source tree
and an unrelated receipt were rejected. The disposable server shut down.
K02/K04 remained active on the main deployment.

The full Go test suite and `go vet` passed on the accepted checkout with the
pinned compiler. All 61 foundation tests, repository and backlog checks,
lint and secret scanning passed. The repository-wide `make verify` gate
still stops at the comparison between the current read-API source and module
graph and the archived native run.

### Install K02/G02 and accept proposal recovery and release inspection

The guarded installer activated K02/G02 release
`8c5466edb846f66920133129ecd09da59fc0352de47262add58f9188876a6cff`. After the main server restarted on its existing
PostgreSQL state, `local-release-status` reported that release and source
revision `8a815cfdf765715778392a9008a83bfede58853fb3bd9ee3e8b9b2ced428adf6`. All three installed binaries matched the signed bundle.

The installed CLI retrieved all ten earlier checkouts. For each revision,
the tree, file contents, modes, deployment incarnation and original receipt
matched the retained record. The CLI verified the signed source and exported the
artifact to a fresh mode-`0600` file whose SHA-256 matched its signed digest.
An independent Ed25519 check passed for all ten acceptance signatures.

Two agents used the installed CLI to publish from the K02/G02 source with the
current operator guide and an independently specified HTTP test service.
Their shared baseline was `1ff98767639442f59a76051406c23f2a0771140b0c8aa2a07fe118270146a3f6`.

| Backlog slice | Accepted behavior | Proposal revision |
| --- | --- | --- |
| B02 | Recover a proposal from the sending agent's original publication receipt. | `739cd46af0a60baac2eebb0234b7910721caf8aac7a4b5138fe325e9a1b8e0df` |
| O02 | Inspect a signed candidate bundle and require that exact bundle ID at installation. | `76224d2bb59cc39b0458ef000ad7d33579622b87d054fa224c5d59419c0db907` |

The worker built the installer, client and server offline and passed
12 governing HTTP checks in QEMU. K02/G02 accepted revision
`5b28a997be0aaf6f4c03459fd6370ae976d4c822ec1c9f5f923cfea70271e8a2` in committed receipt `822fda4671f8d55f6df44bc1ef0e5ffc`.
The full checkout, both proposals and the artifact matched signed evidence
`29ae05e3635edbd24a76a8afc5ba57b922dfcea8a520facd3002a856bfe075e0`. The signed B02/O02 bundle is
`6046a4eb17a74252fc89b98197ff70f1dfbf881cf2b311ecf71e7c25788bdd50`.

After acceptance, the successor client recovered both proposal IDs from their
original publication receipts, `e7acd83cec871e08a8dc0058aa4b1a80`
and `9e696e3c5789cfa9eece5c7ae2d760c2`. A claim receipt and the other
agent's task selection failed for each proposal. The main deployment's
saved mutation inventory stayed unchanged.

The successor installer verified the active and candidate bundles. It rejected
an incorrect revision and a modified binary. In an isolated installer state
containing the deployment's installation metadata and public verifier certificate,
the installer also inspected a second valid signed release of K02/G02 from the
same accepted revision and receipt. Pinning the original bundle rejected the
reissued bundle before any runtime directory was created. A later mismatched
target pin preserved the existing release selection and inventory.
The correct predecessor and target pins installed B02/O02 there. The main
deployment continued to report K02/G02 as active.

The full Go suite and `go vet` passed on a copy of the accepted source.
Repository and backlog checks, all 61 foundation tests, lint and secret
scanning passed. Repository-wide `make verify` still stops because the
current read-API source and module graph differ from the archived native run.

### Install B02/O02 and accept objective status and exact proposal verification

The bundle signature and three executable digests verified before activation.
The installer inspected B02/O02 and pinned both the predecessor and target
during installation. After the server restarted against the same PostgreSQL
state, `local-release-status` reported release
`6046a4eb17a74252fc89b98197ff70f1dfbf881cf2b311ecf71e7c25788bdd50` and revision
`5b28a997be0aaf6f4c03459fd6370ae976d4c822ec1c9f5f923cfea70271e8a2`. All three installed binaries matched the bundle.

The installed client retrieved all eleven previous revisions and their
byte-identical committed receipts. The fresh checkouts matched the
original trees, content and file modes. Each exported artifact matched its
signed digest. All eleven signatures passed an independent Ed25519 check
against the enrolled verifier certificate.

Two agents published from shared baseline
`e8ffc7097742670efaba28efb238168db1bb76d06630b745de9c29c9e8b89358`, the accepted B02/O02 source with the
current operator guide and a frozen HTTP test service.

| Backlog slice | Accepted behavior | Proposal revision |
| --- | --- | --- |
| B02 | Read the authorized objective's state, version and accepted revision through the control API and CLI. | `114c4db3d07befe34034ef42b8c032a057f8b902f4100c44c4a23f2aa155ae62` |
| K04 | Verify exact proposal membership against signed acceptance before artifact export. | `e34703fb003cb37ac10b9d0bd0876a07eab7e752a2908f43c48607359ee0e636` |

B02/O02 built the server, installer and client offline and passed
15 governing HTTP checks in QEMU. Combined revision
`7cfd8075188c2f6fe4290cfa56e4f5b39f416da3e72adeddc22c188007db8725` earned committed receipt `18cf82f4a4ab13f060aeef4aa424cc00`.
Independent checks matched both proposals, the checkout and artifact to signed
evidence `a2ac8cbabf66dfb9f533e6b69b528bfba2fa72d2e68238b53df62c9023962eba`. The signed successor release is
`07b2b32c0c2d0e86e8a53ecbc0cdd280fcb96a2beb5ae6acd7fda0bdb34b7145`.

The successor client verified the combined receipt with the two proposal
IDs in reverse order. Submitting a partial, repeated, unrelated or empty
selection failed without writing the requested artifact. In a separate
local PostgreSQL deployment, two agents changed the same label in a Go service.
The server opened repair task `4258d6014dbd51885f1c833f40da0584`. Status reported
`ready` at version 1, then `running` at
version 2 during repair. Both observations returned
a null accepted revision.

The repaired service served `open green` in QEMU and received committed
receipt `a9b7505bdff7a71be4de622aba6a68b1`. Status reported `complete` at
version 4 with the repaired revision
`65b715a8f039130401ab0b17060fb62757a4e9398cb9efec3d243e978632e76e` before and after restart.
The repaired proposal alone matched the signed acceptance. The superseded
pair failed membership verification. Status reads created no saved
mutation requests. The main deployment continued to report B02/O02 as active.

The full Go suite and `go vet` passed on the accepted checkout. Repository
and backlog checks, all 61 foundation tests, lint and secret scanning passed.
Repository-wide `make verify` still stops at the comparison between the
current read-API source and module graph and the archived native run.

The 1.27.5 installer verifies signed local bundles built with Go 1.27.2, 1.27.4 and 1.27.5. New releases and worker builds require the current compiler. Regenerate the worker images with the pinned Linux ARM64 distribution before starting a new validation. Existing signatures, receipts and manifest IDs retain their original compiler identity.

On November 29 the patched worker detected overlapping edits, validated the repaired Go service, and returned signed acceptance for revision `9e994b9f05af02aae7ac273bdf031936a50deae3408b302b2a56184383e53f0a`, receipt `641396af072cfeb61658691bf7c72e7d`. The exported artifact reported Go 1.27.4. A separate worker release build used previously accepted Codevium revision `7cfd8075188c2f6fe4290cfa56e4f5b39f416da3e72adeddc22c188007db8725`. In an isolated installation the patched installer activated release `9e0e87e02ef771382897ec47ea8646e28495f0a2fdb8c6e637e54a9bfa8b0c05` (1.27.4), rolled back to `07b2b32c0c2d0e86e8a53ecbc0cdd280fcb96a2beb5ae6acd7fda0bdb34b7145` (1.27.2), and restored the 1.27.4 build. Each activation checked the signature, expected release ID and all three embedded compiler versions.
