# Fixed eight-builder governed workload

[ADR 0012](../adr/0012-eight-builder-governed-fixture.md) adds a separately
initialized workload profile. It keeps source storage, work, compiler/oracle,
proof, promotion and synthetic delivery on the same authenticated control API.
Default initialization retains the original three-agent/five-file profile.

```sh
.tools/codevium init-authority --root /tmp/codevium-eight \
  --synthetic-adapters alpha,beta --fixture-go "$PWD/.tools/go/bin/go" \
  --fixture-profile eight-builders/v1
.tools/codevium serve --root /tmp/codevium-eight
```

Owner-local initialization selects trust once. The profile cannot be changed by
an ordinary agent, request option, source manifest or checkpoint. Unknown profiles
and missing/altered governing markers reject execution/activation. Existing
format-1 manifests keep their canonical bytes and oracle identity; no authority
is automatically upgraded. New format-2 manifests require the explicit profile.

Creating the objective produces eight ready tasks within the existing active-work
cap and three registered agent identities. Fixed clients prepare independent
expiration, cache, status and five HTTP feature changes from one immutable base.
They upload only changed source blobs; baseline bytes already belong to published
history. Each of fifty files is exactly 64 KiB. Most bytes are deterministic
comment padding: this is controlled source pressure, not a complex real project.

The controller admits exactly eleven trees, with only combined negative/repaired
trees as governing targets. The verifier retrieves and validates every referenced
source byte using the existing bounded API, then builds with fixed pinned Go and
checks eight behaviors through an independent HTTP oracle. Candidate tests and
feature claims cannot replace those checks. Missing features, changed padding,
arbitrary commands, other tree combinations and broader dependency fetching
remain outside execution authority.

The negative cache proof retains all eight member revisions and creates an
immutable failed-composition/evidence repair binding. The new repair is validated
again before atomic source/proof/receipt/reservation/infra-intent promotion. Eight
proposals and one repair still yield one distinct accepted revision. Full elapsed
time includes preparation, queue, both builds, oracle, upload and observation.

The native qualification harness pauses eight owned client processes at a launch
barrier, verifies their kernel state and unclaimed tasks, and releases them in
seeded order. It records client identities, timings, candidate writes, exact
composition membership, complete source transfer and proof bindings. The native
observer registers proposal and repair clients as control roots, accounts their
RSS/CPU/exit tails, and requires a wait receipt for every exact registered PID.
Failure cleanup kills/waits owned clients even while paused. No launch-barrier
command is added to the runtime API.

Thirty normal full lifecycles and six interrupted compiler schedules use this
profile. A separate authenticated legacy lifecycle and existing legacy tests
preserve the original profile. [Recorded results](work-results.json) bind the
signed source and complete normal/interrupted report digests; the coverage audit
requires executed profile/barrier/source/causal and compiler-time evidence, not
dimensions alone. Synthetic source/profile dimensions and the unchanged numeric
throughput target are reported separately. K05 and M2 remain unqualified while
the 10 distinct accepted revisions/second gate is unmet. No arbitrary execution,
real provider, native BSD/cloud hosting, steady-state SLO or production-scale
claim follows from this fixture.

## Recorded execution

Signed source `9b3c45219aa44bbed885bfc7afe1f6c33dafc164` passed all thirty normal and six
interruption schedules, 382 Go cases across 11 race-tested packages and the
40-case coverage audit. The independent audit reports executed workload true;
all 30 runs fetched fifty full source blobs in 100 authenticated chunks and
validated eight candidate edits at the launch barrier. An actual legacy profile
lifecycle also passed; its recorded resource measurements satisfy the same caps.
Source/binary advisory scanning reported zero findings. Detailed bounds and
sampling limits are in [native resources](native-resources.md) and
[interrupted resources](interrupted-resources.md).

Observed governing promotion rates were 0.11396–0.15871 per second, below the
unchanged 10/second target. This records the complete executed workload and its
limits; it does not mark K05 or M2 qualified. The two exploratory integration
attempts, including the failed client-wait check, remain in the linked research
record and are never relabeled as passing qualification.

Current verification follows [ADR 0013](../adr/0013-current-verification-and-qualification-history.md): all current gates passed at the recorded source, but the retained sampling failure and unmet throughput remain explicit full-M2 blockers. No historical result was relabeled and no numeric limit changed.

[ADR 0014](../adr/0014-bounded-batched-source-reads.md) now batches bounded source
reads while verifying every current byte and the entry mirror. The same final
record includes maximum-size/fresh-corruption and actual SQLite storage-type
regressions. Its warm per-read comparison is separate from these full lifecycle
observations; neither is a general scale or hard peak-memory guarantee.

[ADR 0015](../adr/0015-fresh-byte-credential-derivations.md) removes discarded
legacy catalogue construction from workload manifest checks and reuses only
bounded exact-byte credential fingerprint derivations. Fresh private-file reads,
full hashes, current authority and COMMIT fencing remain authoritative. Both
profiles match retained baseline canonical bytes/IDs; warm credential tamper,
COMMIT rollback, bounded retention and concurrent reads pass in this recording.
Private nested elapsed reductions do not establish causal end-to-end speedup.
