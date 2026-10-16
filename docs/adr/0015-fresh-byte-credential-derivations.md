# Fresh-byte credential derivations and selected-profile manifests

Status: Accepted for bounded M2 implementation, October 16, 2026.
Actor: authorized project agent under the continuing owner instruction.
Issue: K05. Refines CV-002/CV-006/CV-011/CV-016 and CV-T04/CV-T08/CV-T11/CV-T16.

## Evidence and alternatives

The [full-path private comparison](../research/qualification/publication-cost/README.md)
found discarded legacy catalogue construction and repeated canonical credential
parsing in current-security reloads. Two full instrumented lifecycles and the
independently specified canonical-byte, fresh tamper, COMMIT rollback, bound and
race contracts passed. Complete-server nested security elapsed was 2.022493 versus
1.324786 seconds; legacy constructions fell from 6,726 to zero. This is bounded
work reduction, not an established full lifecycle speedup or M2 qualification.
The whole lifecycle showed no meaningful improvement in this single comparison.

Keep the existing implementation is correct but repeats pure derivations. A
path/mtime cache, remembered authentication success, persisted authority or
skipped file read could hide changed private bytes or current revocation, and
is rejected. Broader artifact/proof reuse, scheduler changes and concurrent
publication need independent evidence and are outside this admission.

## Decision and admission

Construct only the selected validation profile. The wide constructor initializes
shared fields directly, then retains its exact current oracle, requirements,
allowlists and targets. Check constructs the same selected profile. Preserve
canonical legacy and wide bytes, IDs, public APIs and rejected profile expansions.

For each Store, retain at most 32 mappings from SHA-256 of complete credential
file bytes to their successfully validated certificate fingerprint. Every call
first uses the existing bounded private-file read, including ownership, mode,
symlink, size and read errors, and hashes all freshly read bytes. A cache hit
reuses only the previous canonical decode/key-pair derivation for identical
bytes. On a miss, use the unchanged canonical decoder and tls.X509KeyPair check.
Retain no plaintext credentials, parsed private keys, paths, file metadata,
negative results or authentication decisions. On overflow discard the small map;
a dedicated mutex protects concurrent pure derivations. Restart begins empty.

All journal/registry/epoch/grant/time/charter/manifest/issuer checks, private-file
reads, database mirroring, current availability and transaction COMMIT rechecks
continue unchanged. Revoked/rotated identities cannot revive through this map.
The fingerprint is not a capability. This admits no new public/runtime interface,
storage format, dependency, service, oracle, proof binding or budget change.

## Required evidence and limits

Require baseline canonical bytes and IDs for both profiles; tamper after warm
reads including unchanged size/mtime, symlinks, permissive/missing/noncanonical
files, mismatched keys and valid other identity; no negative-cache poisoning;
COMMIT tamper rollback; bounded retention and concurrent reads; existing immediate
rotation/revocation and expiry/cancellation guards. Extend the reviewed catalog
and run full source/security/race/vet/static/fuzz checks, thirty normal and six
interruption lifecycles and authenticated legacy compatibility at one signed
executable inventory, with independent CI.

No current passing run clears historical qualification failures. Preserve the
unresolved 73.438-ms observer evidence and 10 distinct accepted revisions/s
requirement. K05/M2, production scale, hard RSS peaks and real provider/platform
support remain unqualified.

The subsequent uninstrumented recording retained a 114.844-ms sampling failure
at normal seed 43/repetition 2 (29/30 normal runs and all six interrupted runs
passed). Two bounded exact-schedule diagnostics did not reproduce or explain it;
no observer correction is admitted. The new portable blocker and exact failed
matrix remain retained alongside the older CI observation. A fresh complete
current recording is required under unchanged ADR 0013; it cannot resolve either
historical failure or the governing-rate target.
