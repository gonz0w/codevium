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
