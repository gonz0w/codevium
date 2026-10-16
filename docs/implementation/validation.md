# K04: governed validation and autonomous source acceptance

K04 joins native source/work and infrastructure into one acceptance boundary.
The independent verifier compiles exact governed Go service variants, exercises
HTTP behavior, signs evidence, and submits it through mutual TLS. The authority
checks the actual artifact bytes and current authority before atomically committing
evidence, a native accepted revision, the request receipt, a budget reservation,
and the first infrastructure plan/intent. Subsequent controller steps dispatch
committed intents. Source acceptance does not declare a healthy release.

The exact executable input hashes and actual results are in
[work-results.json](work-results.json); the linked-runtime advisory scan is in
[security-review.json](security-review.json). This capability uses the admitted
macOS ARM64/Go profile. K05's complete failure, performance and 30-run seed matrix
remain pending. Real providers, arbitrary source execution, production key custody
and general runner isolation are outside this proof.

## Initialize and execute

```sh
make tools research-tools
make product
.tools/codevium init-authority --root /tmp/codevium-validation \
  --synthetic-adapters alpha,beta \
  --fixture-go "$PWD/.tools/go/bin/go"
.tools/codevium serve --root /tmp/codevium-validation
```

Keep each returned credential bundle private to its client. Configure validation
only during initialization; it requires the two governed synthetic adapters.
An existing unconfigured K02/K03 authority keeps its source-only behavior.
Format-1 DDL is unchanged. A deployment of changed fixture/oracle code requires
new admitted initialization; there is no implicit rewrite of existing manifests.

Use the ordinary `command` client and controller credential to create an objective
with `{ "budget": 32, "deadline": 120 }`. Inspect the objective to obtain its
three tasks, then run `agent-fixture` for each with its agent credential. It
publishes immutable expiration, cache and status revisions through the same API.
Controller `step` with `{ "advance": 0 }` moves ready work to running and then
prepares its exact composed validation job. All mutation envelopes carry the
current incarnation, version and accepted base; inspection/discovery remain reads.

`serve` automatically starts one fixed private `verifier-fixture` subprocess.
It polls `inspect` kind `validation`, builds outside the authority's SQL/HTTP
transaction, uploads the actual binary through bounded `put-blob` chunks and
submits the signed envelope using `publish-evidence`. The five-second request
limit is independent of the 90-second build/oracle watchdog.

Validation jobs contain metadata and immutable source references, with no inline
`blobs` field. Under [ADR 0011](../adr/0011-bounded-validation-source-transfer.md),
the verifier fetches source through authenticated `inspect kind=blob` chunks.
It verifies IDs, exact offsets, stable totals, bounded lengths, complete digests
and tree validity, then rechecks current job identity before executing. This
supports transferring the existing fifty-file/64-KiB source bound within the
unchanged 1-MiB response cap. It does not widen the sixteen-tree build allowlist
or establish the larger governed workload. Internal store integrity still checks
all source bytes; existing authenticated clients must fetch them separately.

The first combined candidate fails. The authority retains its signed negative
proof and creates one repair task whose checkpoint identifies the failed
composition and failed requirements. Its authoritative `fixture_digest` references
an immutable repair binding (composition, evidence, manifest and failed rules);
agent checkpoint context can change independently. Delegation retains that binding. Running `agent-fixture` on that task publishes
a new repaired tree/revision; another controller step queues its composition.
The independent verifier builds and accepts it without an approval command.
Original candidates and failed evidence remain history. Three failed repair
assignments are retained before the objective blocks; active work remains bounded.

`inspect` kind `evidence` returns up to 100 immutable envelopes and IDs for this
objective. Artifact blobs referenced by evidence can be inspected in the existing
32-KiB chunks. This permits external checks of both the raw SHA-256 subject and
the distinct `codevium/blob/v1` storage identity. `inspect` kind `infrastructure`
shows committed intents and cached bindings; these cached readiness fields do
not prove current release health. Fresh provider inventory feeds native planning.

## Governed inputs and execution boundary

This section describes default format-1 initialization. The separately admitted
[eight-builder profile](governed-workload.md) uses an explicit format-2 manifest,
eleven fixed fifty-file trees and eight independent requirements. It preserves
the default profile and adds no per-build source/command override.

Initialization stores a private canonical `validation.manifest`, its required
configuration marker, the manifest body in immutable policies, and its identity
in the independently retained security journal. Removing both external files
still fails the DB configuration check. Missing, modified or permissive inputs
cannot activate or accept evidence. The manifest binds:

- Sixteen exact predetermined combinations of five Go/module files. A/B/status
  edits occupy separate paths; repair explicitly changes the cache behavior.
  Separate governing target identities require all three requested features, so
  an agent cannot obtain acceptance by dropping a feature or reverting to base.
- The pinned Go 1.27.2 executable, assembler/compiler/linker executables and VERSION hashes,
  fixed build arguments, native platform and restricted environment.
- The independently compiled Go HTTP oracle source identity and required rules.
- The verifier's public evidence key, objective trust scope and two infrastructure
  capability-content identities. The key and evidence class are mirrored into
  the current principal registry, separately from coding-agent authority.

Arbitrary stored source does not enter a compiler. No candidate build scripts,
module downloads, inherited GOFLAGS, environment expansion or arbitrary program
selection are accepted. The actual tool identities are rechecked before each
build. Source views are private and validated before materialization. Compiler
and service groups have bounded output, cancellation, kill/wait and group-absence
checks. The disposable Go build cache lives in a separate private temporary
directory, excluded from managed-state accounting as admitted; it is retired after checked group absence during
orderly shutdown or recovery by the next controller. Source, retained binary blobs and authority scratch/state
remain subject to existing byte limits. Binary artifacts are limited to 16 MiB
each and share the conservative 32-MiB retained blob/staging pool with source. Concurrent retirement of compiler scratch
files is safe during state inspection; other filesystem errors still fail closed.

The controller owns a lifetime pipe to a fixed supervisor in its own session/group.
The signer, compiler descendants and service inherit that group. Controller EOF
or signer loss kills the group while its leader is alive. A durable ownership
record precedes allocation/launch; replacement first proves group absence and
validates ownership before retiring scratch/cache. A fresh controller fences
providers and resumes the persisted composition under a new incarnation.
Validation polls current job/authority while building, so cancellation and changed
authority stop stale work. Unproved cleanup retains a private failure marker and
denies replacement/acceptance/new effects; cancellation retains ownership debt.
Qualified cleanup/replacement and saved-phase resumption require no approval.
See [supervision and native interruption evidence](verifier-recovery.md) for the
bounded persistent session quota, replacement barrier, API projection and limits.

The launcher selects the current journal-registered verifier fingerprint from the
bootstrap or rotated credential bundle. A missing/revoked current bundle cannot
fall back to the historical key. The delivery lane rotates before validation and
requires the actual old credential to fail and fresh proofs to bind issuer epoch 2;
the supervised interruption lane additionally rotates at a paused native compiler
boundary and requires fresh current-epoch evidence.

This is trusted fixture process management under the invoking user. The service
accepts injected logical time for reproducible tests; it is not a production
session implementation. There is no hostile-source or hostile-host isolation claim.

## Independent acceptance and atomicity

The oracle derives expectations from the governed source variant and makes real
HTTP requests before, at and after expiry, including warmed cache hits, unexpired
sessions and exact factual HTML escaping. A (shorter expiration) and B (caching)
pass separately. Their textually clean combination returns an expired cached
session and fails. The explicit repair checks expiration on every cache hit and
produces different composition, revision, artifact and evidence identities.
Candidate test output cannot replace the compiled oracle or its governed rules.

The versioned predicate includes issuer/epoch/class/scope, purpose/schema,
issued/expires logical time, result and exact required/failed rule IDs, accepted
base/composition/tree/members, raw binary hash/storage blob, and governed oracle,
manifest, contract, tool, environment, capability, policy and trust identities.
Ed25519 signs canonical bytes using DSSE 1.0.2 pre-authentication framing. There is
no SLSA certification claim. Verification compares every binding, required coverage
and artifact bytes against authoritative inputs; labels cannot grant evidence class.
The evidence TTL is at most 60 logical seconds. Current registered issuer identity,
revocation, class/key, charter paths, capability identities and all epochs are
checked at acceptance; the command guard rechecks current authority at COMMIT.

Signed execution failures use distinct `fixture-execution-failed` or
`fixture-cleanup-debt` purposes with an empty artifact and a negative result.
They block the objective and cannot enter promotion or become passing oracle
proofs. Signed governing failures assign repair. Source promotion synthesizes a
native revision with the exact validated tree and causal member set; the immutable
acceptance event maps evidence/composition/artifact to that revision.

The same transaction derives a two-provider dependency graph using only the
verified raw artifact subject, preflights it against fresh inventory and the
standing grant, and calls K03's `prepareInfrastructure`. COMMIT failure rolls back
the head, proof, request, plan, reservation and intent together. Provider calls
occur only after that boundary on controller step; replaying the evidence request
replays its receipt. Later desired graphs must retain the accepted artifact subject.
Historical signatures/subjects are verified during authority integrity/backup and
restore checks; current revocation still denies new acceptance or dispatch.

## Qualification trace

| Gate/boundary | Executable evidence |
|---|---|
| CV-T02, CV-T08 exact binding/invalidation | `TestDSSEAndEveryPredicateBinding`: alter every field, re-sign incorrect bindings, substitute actual bytes, reject foreign class/scope/current epochs and invalid time/coverage. |
| CV-T03 semantic conflict/repair | `TestRealGoHTTPOracleFindsCompositionAndAcceptsFreshRepair`: actual Go builds and HTTP oracle for A, B, combined and repaired variants. |
| Promotion and repair | `TestEvidenceFailureCreatesBoundRepairAndAtomicPromotionIntent`: negative proof/replay, bound repair, real deferred-FK COMMIT failure, exact accepted head/intent/accounting and later dispatch. Private transaction artifact fixtures grant no product qualification. |
| Current authority | `TestEvidenceCurrentEpochAndLateCommitAuthority`: revocation, changed policy/trust, policy change at COMMIT, artifact substitution and coding-agent denial. |
| Actual process loss at promotion COMMIT | `TestKilledPromotionCommitPreservesAtomicSourceProofIntentAndReceipt`: native kills before/after COMMIT, independently reopened atomic head/causal proof/intent/reservation/receipt, zero external effects and stale incarnation rejection. Private transaction artifacts qualify the COMMIT mechanism only. |
| Governed execution | Unlisted trees never materialize/start; actual process-group watchdog/output cancellation checks; missing configuration blocks activation. |
| Complete public capability | `tools/product-check.py` compiled validation lane: three API agent proposals; actual compiler interrupted by controller SIGKILL; zero observed descendants; resumed oracle failure/repair; exported evidence/actual artifact hashing; atomic intent; two-provider frontier; cancellation with zero owned resources/processes. |

A capability-sized run demonstrates these boundaries. K05's
[delivery lane](delivery.md) separately exercises observed release/health/drift,
post-acceptance restore and retirement. Every remaining worker-loss case,
1000-command/throughput/RSS/CPU and seed/repetition gate remains open.
