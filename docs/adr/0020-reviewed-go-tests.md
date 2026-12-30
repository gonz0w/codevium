# 0020 · Verify one reviewed Go revision without a service

Admitted on 2026-12-29 by the owner-assigned Codex lead for
[#154](https://github.com/gonz0w/codevium/issues/154) and
[#155](https://github.com/gonz0w/codevium/issues/155). Scope is the local
N03 increment under N01. Preserve [ADR 0017](0017-production-server-contracts.md),
L04 and all qualification holds. No new release authority.

## Decision and PRD

At cfe3937 L04 builds a root service and observes HTTP responses. Extra packages
do not remove that build. GoPi 5fc07f2 has no root package. Its
[offline worker](https://github.com/gonz0w/GoPi/pull/148) proves the dependency
image can run the full suite. The worker cannot authorize its own result.

N03-1. Accept one reviewed Go proposal only after a verifier runs an independent
regression and the full offline suite on the exact proposed tree. Keep the
existing two-task and repair protocols. A dummy HTTP service would check a
different program. A worker transcript cannot replace verifier execution.

## Engineering design

N03-2. Use a distinct work schema and a single root task at onboarding. Require
that task's current owner, epoch, base and publication event. Reject selection
after a job or repair. Never take a subset of a two-task objective.
Bind the operator's reviewed tree digest, test package, test source digest,
fixed command, Linux arm64 image ID, Docker executable digest and verifier
toolchain to a new manifest. The controller owns the image and test.
Select one fresh composition. Preserve the existing authority, expiry,
signature, immutable artifact and receipt checks. No release or automatic retry.

N03-3. Use only a trusted local Docker daemon and an operator-reviewed image
with offline modules and native libraries. The verifier materializes the checked
tree in private scratch and adds one reserved test file without replacement.
Only this copy enters the container, read-only. Keep client state, signing
material and the Docker socket outside. Deny pulls and container networking.
Limit execution to two CPUs, 2 GiB, 90 seconds, 45 seconds per package and
bounded output. Clean up the owned container before any signature. Retain a
compact result bound to the run, never raw output. A failed or uncertain
check leaves the composition unaccepted. Resolve its original journal first.

The reviewer must exclude code that fakes test output, bypasses the oracle
or alters the test harness. In-process Go tests cannot isolate an oracle from
hostile code in its own process. Exclude unreviewed source, remote daemons,
arbitrary commands, native BSD claims and general delivery. Revisit for
hostile candidates or a separately isolated external observer.

## Test design

* N03-T1 covers N03-1. A fresh GoPi export must fail an independently
  supplied diagnostic regression on a known bad edit and pass on its correction.
  Check the single member, artifact, receipt and exact source after restart.
* N03-T2 covers N03-2. Reject changed contract inputs, multiple members,
  wrong source, stale selections, mismatched checks and invalid evidence.
  Keep HTTP validation and historical manifest tests green.
* N03-T3 covers N03-3. Reject a skipped, absent, duplicate, cached or truncated
  test, command failure, cleanup debt and invalid package paths. Record the
  exact host, tools, bounds, independent controls and teardown. Require
  the repository checks and separate isolated product CI before integration.

## N03-T1 control record

On 2026-12-30 UTC the controller ran the [local procedure](../implementation/local-deployment.md#verify-one-reviewed-go-proposal)
on macOS 27.3 arm64, PostgreSQL 18.6 and the local Linux arm64 Docker
engine. The staged source tree was `34cdd32b20b469ee4e06a7da77b820607dc33bf1`
before this record. The operator used `make local-build` with Go 1.27.5.
Both work files came from separate installations. Each used a fresh export
of GoPi `5fc07f2` with 558 files. Only `internal/codevium/metrics.go`
could change. No model, worker results or existing publications entered
either control.

The first edit added a comment and preserved the incorrect outcome. The
second added a manual control to classify an incomplete required check
before claim. The separate test called `measure` with a private error.
It required `stopped_before_claim` for the incomplete check, `unconfirmed`
for passed or absent checks, the same error and no private text in JSON.

The first proposal failed the controller regression. Its journal had no
evidence request. The objective remained in validation without an accepted
revision after restart. The second passed the regression and full suite.
After restart, recovery returned the original proposal and the committed
acceptance verified its sole member, source and artifact. Both journals
remained byte-identical through recovery.

| Input or output | SHA-256 or content ID |
| --- | --- |
| Client and embedded verifier | `babda0431e346026baaa03b884c4d7c98be66dbd101a676d5dcca41e9739d947` |
| Server | `9e2f7238353b688c02413e73a3a2a463546a8ff65c478496212b900732af3e9b` |
| Installer | `1b7e881ae59245612260e8d270b3f258318fb6868d9e366cb6429cc7539d5fb6` |
| Go 1.26.12 image | `bff91cfc2837e7dc72ae6a934bc02e54687359212520a94517bc1e0f44093f12` |
| Controller test | `5815de969b2ac43e2f63bda5e3fe99933ef6a0eb9aa0fabf7c2c55fb2193ca65` |

The operator verified teardown within the 20-minute limit. The manual
controls confer no acceptance on a later GoPi assignment.

After #156 merged, the server tests changed. The verifier and application
sources stayed identical. To compare both revisions without Git stamps,
the operator used Go 1.27.5 and the following build on each tree.

```sh
go build -buildvcs=false -trimpath -o "$OUT/" ./cmd/codevium-client ./cmd/codevium-server ./cmd/codevium-install
```

The outputs matched byte for byte across revisions. Use these SHA-256
digests for the reproducible darwin/arm64 build.

| Tool | SHA-256 |
| --- | --- |
| `codevium-client` | `af40d8691cf15e8ac4046d850ad28415019a063f608729c18e9caa94e411c05c` |
| `codevium-install` | `d750a5b5eb32b012eca785b006e0e8457a2b1c22a734b669cc3e3c610f53a59b` |
| `codevium-server` | `8a0a2183613652ecc198b4aabc998fad3032994c40e5840dd90726db1fa769bc` |
