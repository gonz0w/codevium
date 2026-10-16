# Bounded batched source reads

Status: Accepted for bounded M2 implementation, October 16, 2026.
Actor: authorized project agent under the owner's continuing instruction.
Issue: K05. Refines CV-002/CV-006/CV-016 and CV-T01/CV-T08/CV-T11/CV-T16.

## Evidence and alternatives

The [private source-read comparison](../research/qualification/source-read-cost/README.md)
at signed `807e658` returned every byte of the same fifty-file/64-KiB tree
with 102 SQLite query calls at baseline and 3 with the prototype. Both passed
the same independently specified corruption and source-shape contracts. This
establishes a reduction in redundant database work, not a measured application
speedup; simultaneous main CI makes the printed contract-test durations unsuitable
for that claim. Timed profiles and complete candidate qualification remain required.

The subsequent isolated 26.180-second profile probe passed both variants and the
store mechanism lifecycle. Three warm-read repetitions observed median 3.884 ms
versus 2.142 ms and 3,243 versus 1,625 allocations per full read. This supports the
bounded refinement; fixed-order microbenchmarks and private mechanism proofs do
not establish end-to-end governing throughput. Full source bytes still dominate
allocated byte volume, as recorded in the linked evidence.

The [typed follow-up](../research/qualification/source-read-cost/typed/README.md)
then repeated the comparison at the final SQL guard shape, adding four corruption
cases. It passed in 25.080 seconds with median 3.770 versus 2.141 ms/read and
3,243 versus 1,626 allocations. Both stages together stayed within the original
300-second timebox. The intermediate native recording was intentionally stopped
before completion to include this guard; it cannot establish final qualification.

Primary SQLite references, consulted October 16, 2026:
[storage classes and affinity](https://sqlite.org/datatype3.html),
[length](https://sqlite.org/lang_corefunc.html#length) and
[typeof](https://sqlite.org/lang_corefunc.html#typeof). The native guard tests
independently inject actual text, integer and real storage on the admitted driver.

Keeping the existing loop is correct but repeats statement work and hashes
each loaded file once in `loadBlob` and again in complete tree validation.
Cross-request verified-object caches could hide later corruption and add retention
and invalidation costs. Transaction-local caches would require broader plumbing
and mutation-aware invalidation. Neither cache is needed for this bounded change.
The earlier WAL experiment remains inconclusive; checkpoint policy is unchanged.

## Decision and admission

After canonical manifest decoding and typed tree-identity verification, bound
the entry/reference counts and validate reference IDs before preparing a single
parameterized query for at most fifty distinct referenced blobs. Check lengths
in SQL, require actual BLOB storage, and do not return oversized or coerced
non-BLOB values to Go. SQLite's declared column affinity alone cannot establish
the stored type; text length counts are unsuitable for a byte-allocation bound.
Missing rows, invalid lengths or
driver failures reject the read. Preserve empty blobs and deduplicate repeated
references without fetching unrelated content.

Pass the fetched bytes through the existing complete `Tree.Validate`: every
referenced file is hashed and all semantic tree rules remain authoritative.
Compare the separately loaded entry-table mirror to the exact canonical manifest.
Return no source to callers until all checks succeed. Keep `loadBlob` unchanged
for other callers. Every later tree read repeats these checks; no remembered
success grants authority or hides changed storage.

This is an authorized-agent admission of an implementation refinement to the
existing M2 packet. It changes no public interface, response envelope, stored
identity, schema, dependency, source limit, oracle, proof binding, authentication,
commit guard, storage checkpoint policy or numerical budget.

## Required evidence and limits

Require maximum-size full-byte round trips, fresh rejection after successful
reads followed by byte/blob/manifest/mirror corruption, and empty/deduplicated/
directory/executable/link coverage. Reject text/integer/real storage injected
after a successful read, including oversized multibyte text. Keep existing malformed-tree, materialization,
visibility, current-revocation and source/COMMIT rollback cases. Add exact test
traceability and rerun security checks, all thirty normal and six interruption
lifecycles, authenticated legacy compatibility and independent CI at the final
signed executable inventory.

Report CPU/allocation observations as bounded exploratory results; full governing
throughput still charges preparation, both actual builds, oracle, upload and
commit observation. Neither fewer SQL calls nor passing current CI resolves the
historical 73.438-ms observer failure, proves a hard RSS bound or qualifies M2,
real providers, BSD/cloud hosting or production scale.
