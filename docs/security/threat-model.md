# Initial threat model

This is the research boundary for R01, R05, R06, R07, R08, and R09. Agent output,
repository content, external observations, and build artifacts can be malicious
or incorrect. Authority belongs to authenticated identities and enforced charters.

| Threat | Required investigation |
|---|---|
| Prompt injection grants apparent authority | Enforce capability scope outside agent reasoning; treat retrieved content as data. |
| Stale or replaced agent mutates resources | Execution epochs, fencing, revocation checks, provider limitations. |
| Validation is weakened by its own candidate | Protect acceptance policy and independent oracle; distinguish candidate tests from governing tests. |
| Runner reads host credentials or escapes | Dedicated identity, filesystem/network restrictions, jail/VM boundary qualification. |
| Evidence or artifact substitution | Bind immutable inputs, issuer identity, digest, tool versions, and provenance. |
| Speculative work exhausts resources | Reservations, quotas, concurrency limits, deadlines, cancellation and teardown. |
| Resource adoption or drift hijacks ownership | Verify bindings, ownership, account/tenant context, and import authority. |
| Sensitive context becomes permanent history | Separate secret references, encrypted operational stores, redaction and retention. |
| Autonomous repair destabilizes a service | Bounded attempts, change-rate limits, health contracts, known recovery strategies. |
| Control plane depends on broken managed resources | Independent bootstrap, backup, credential recovery, and restore exercises. |

The local foundation runner executes trusted private code as the maintainer.
Filtering environment variables reduces accidental exposure but does not sandbox
the job. Product isolation guarantees require separate native evidence.
