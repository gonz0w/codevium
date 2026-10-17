# Full publication-path cost investigation

K05, October 16, 2026. Source `1d33a1e52cc66928173a3e9bca0cb71bb5ce9d68`.
Scopes were recorded before execution in issue #19 comments
[6217742079](https://github.com/gonz0w/codevium/issues/19#issuecomment-6217742079)
and [6218002603](https://github.com/gonz0w/codevium/issues/19#issuecomment-6218002603).
The 300-second/three-lifecycle budget covered two actual instrumented authenticated
Go/HTTP eight-builder synthetic lifecycles (18.324 and 18.479 seconds including
build/profile extraction), plus bounded contract tests. No real infrastructure,
providers, sibling changes or added services. Native macOS 27 arm64/M5 Max,
pinned Go 1.27.2, Clang 21/SDK 27, SQLite driver 1.14.52/core 3.53.4.
Main CI 38916317264 had finished successfully before either timed lifecycle.

## Method and reproducibility

Copy `probe.py.txt` to `.tools/spikes/K05-publication/probe.py` at the pinned
source, then run `--prepare` and `--run`. Copy `prepare-prototype.py.txt` to a
private Python script and run it from this repository; it preserves the baseline
method and creates the private alternative and runner. Run
`python3 .tools/spikes/K05-publication/prototype-probe.py --run`.
Finally run the archived `prepare-contracts.py.txt` and the contract commands
below. The scripts' absolute root is the original workspace; change it explicitly
for a relocated reproduction and record that method change. No tracked runtime
is patched by these methods. Baseline/prototype prepared input inventories and
exact script, binary, raw result, snapshot and CPU-window digests are in
`summary.json`. Preparation attempt 001 asserted on two matching COMMIT strings
before any execution; attempt 002 was replaced before execution to add byte and
constructor counts. Neither is a runtime result or silently discarded trial.

`probe.py.txt` instruments Store.Execute, Client.Do, security/source/manifest
reads, commit/checkpoint, actual compiler and oracle entry points. It emits only
operation names, monotonic spans/counts/byte counts, process resource snapshots
and timing anchors. Nested elapsed spans overlap and must not be summed as CPU
or critical-path time. Three-second CPU windows are sampled attribution, not
whole-process CPU. Killed verifier windows lack profile footers and remain
incomplete; signer snapshots may be partial. Four complete server snapshots per
variant underlie the reported totals. Raw private profiles/events remain ignored;
the summary preserves digests and completeness rather than credentials or state.

## Observations and decision

Both full synthetic lifecycles passed, including negative composition, explicit
repair, actual builds/oracles, proof publication, governing promotion, restore,
drift and retirement. Both had zero reference resource failures. These
instrumented results cannot qualify the executable or historical sampling gate.

Baseline complete-server totals: 3,315 current-security reloads, 2.022493 seconds
nested elapsed; 6,726 legacy manifest constructions, 0.393706 seconds; 3,363
manifest checks, 0.478272 seconds. Parsing every credential on every reload and
constructing two discarded legacy catalogues per wide-profile check are visible
redundant work. Complete baseline server CPU windows covered 13.20 wall seconds,
5.53 CPU samples seconds; loadSecurity cumulative attribution was 1.60 seconds
(28.93%), not a whole-lifecycle CPU claim. Full blob reads also fetched about
1.15 GB across the lifecycle, much of it after promotion. No blob/artifact
reuse is admitted from that observation.

Prototype totals: 3,326 security reloads, 1.324786 seconds; 28 certificate parse
misses across four server instances, 0.003253 seconds; zero legacy constructors;
3,374 manifest checks, 0.093363 seconds. Different polling counts, fixed order,
cache/host effects and instrumentation prevent a controlled overall speedup claim.
End-to-end lifecycle times were essentially unchanged. The adoption rests on
eliminated redundant work with independently checked compatibility and safety,
not a demonstrated governing-rate improvement.

The retained unchanged-source golden contains exact canonical legacy/wide
manifest bytes using fixed public metadata. The tracked text fixture adds one final transport newline; product tests remove
only that byte before comparing the unchanged canonical bytes. Its original
canonical digest and tracked-file digest are recorded separately. Both variants
match; policy IDs and
oracle/catalogue contents stay identical. Baseline and prototype pass fresh-file
missing/permissions/symlink/noncanonical/same-size-and-mtime mismatched-key/valid-
other-identity failures after successful authentication. Both reject key tamper
at COMMIT without leaking checkpoint, task version or receipt, and succeed after
restoration. Prototype additionally passes 96 distinct valid derivations under
the 32-entry bound and concurrent reads under the race detector. Existing
rotation, journal, wall expiry and cancellation tests passed in the same run.

Contract commands use the pinned `environment()` from `tools/product-check.py`:
`go test -race -count=1 ./internal/store ./internal/validation -run
'TestCredential|TestManifestCanonicalCompatibility|TestWorkloadManifestPreservesLegacyAndRejectsTrustExpansion|TestRotationRequiresFreshClaimAndCurrentKeys|TestCurrentSecurityRecheckRevocationGapAndRollback|TestWallExpiryAndCancelledContextCannotCrossCommit'`.
Generate the golden only on the pinned baseline with
`CODEVIUM_WRITE_MANIFEST_GOLDEN=1`; candidate checks must read the retained bytes.
Outputs and contract source are retained here. No timed microbenchmark or hard
memory peak is claimed. ADR 0015 admits only selected-profile construction and
bounded exact-byte certificate derivation reuse. All current checks and thirty
normal/six interrupted plus legacy native lifecycles remain required. The
10 accepted-revisions/s target and historical 73.438-ms observation remain open.

## Subsequent qualification failure and bounded observer follow-up

The full uninstrumented `dec1db4` recording ran all thirty normal schedules: 29
passed and seed 43/repetition 2 failed sampling, 114.844 ms against 50 ms.
All six interrupted schedules passed. The complete failed normal matrix is
retained under `docs/implementation/native-scenario-failures/`, and the
[input-bound failure witness](../publication-sampling-failure.json) binds its
exact digest, original inventory, failed schedule and raw trace. Observer work
was 114.842 ms, with thirteen live readings at the slow start; this alone cannot
identify syscall or scheduler cause. Builds, promotion, delivery and cleanup
passed; neither that success nor earlier records can hide the sampling failure.

The [predeclared follow-up](https://github.com/gonz0w/codevium/issues/19#issuecomment-6218329615)
allowed at most 300 seconds and two private instrumented executions of that exact
normal schedule. The existing errno-preserving wrappers from
`tools/observer-diagnostics.py` timed process/rusage/child/output calls and observer
thread CPU. Only the private observer path and the schedule changed. The
[exact method](observer-recurrence/probe.py.txt) checks native pins and self-tests,
uses a 280-second alarm, and records complete input/binary/method hashes in the
[diagnostic results](observer-recurrence/results.json). Both observations passed
reference gates in 26.578 seconds total, with tick gaps 7.526/7.528 ms. They did
not reproduce or explain the 114.844-ms delay. Output-phase maxima of
3.035/2.603 ms do not establish a cause for the original failure. No observer or
runtime correction is adopted. Diagnostic success does not clear either failure.

The portable qualification-history inventory now retains both the original
73.438-ms CI observation and this 114.844-ms local observation. Product input
binding includes the new witness, and foundation regressions verify its full
failed-matrix digest and independently reject either missing/changed witness.
Under unchanged ADR 0013, a fresh complete current recording and independent CI
are still required; even if those pass, both historical observations and the
10 accepted-revisions/s target continue to block completed M2. No retry is a
supported historical disposition, and no gate or budget changed.

The secret scanner flagged the public SHA-256 inventory entry for
`internal/store/credential_derivation_test.go` as a generic API key in six
reports. The digest was independently recomputed from the test source.
`.gitleaks.toml` excludes only that exact filename/checksum line, with no report
or credential-path exclusion. A private three-file boundary check with pinned
Gitleaks 8.30.1 confirmed the known checksum is excluded while an altered digest
under the same filename and a synthetic API-key assignment are both detected.
No actual credential material was found or added to tracked evidence.

## Next discriminating measurement

The retained full-blob byte counts suggest repeated artifact inspection deserves
separate measurement. First separate post-promotion harness verification from
the fully charged governing window, and count actual artifact chunks, complete
blob reads, copied/hashed bytes and current-security checks at each boundary.
Compare only independently verified complete artifacts with unchanged current
permissions and response/resource bounds. This evidence does not yet justify
artifact/proof reuse, skipping integrity checks or a new streaming interface;
those would require a separately scoped experiment and admission.
