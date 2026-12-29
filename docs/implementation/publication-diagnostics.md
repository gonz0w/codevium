# Diagnosing revision publication

Keep dispatch serial. An uncertain `publish-revision` still returns a
`CommandUnresolved` error with the original request identity. Keep that
error private. Share only the fixed label after `publication`.

| Client label | Observation |
| --- | --- |
| `canceled` or `deadline` | The client observed cancellation or deadline expiry. |
| `transport` | Dispatch returned an error without a usable response. |
| `http-overloaded` | The client received HTTP 429. |
| `http-client-error` or `http-server-error` | The client received another 4xx or a 5xx response. |
| `http-other` | The HTTP status fell outside those groups and was not 200. |
| `invalid-response` | The client could not verify the framing, replay header or acknowledgment. |

The server logs one `publication failure` category for a failed publication
leaving workflow dispatch. This covers the pilot and production handlers.
`commit-unknown` means the transaction commit returned an error. Other
labels identify a dispatch failure such as `scope-rejected`, `stale-owner`
or `content-unavailable`. The fallback categories are `other-fault` and
`internal`. Neither process adds payloads, identities, paths or underlying
error text to the labels. The server log has no request identifier.

A request can fail before dispatch. A successful commit can also lose its
reply. Log absence and timing cannot identify a request or prove its outcome.
Preserve the original private journal. Query the original publication receipt
with the same project and principal. Stop on `unknown`. Never replay an
uncertain publication. Only independent verification establishes acceptance.

The [first-workflow recovery contract](../milestones/B-production-server/first-workflow.md)
requires one dispatch and no sensitive transport text. `TestPublicationDiagnostic`
checks both and verifies the private receipt survives each client failure.
`TestPublicationFailure` and `TestPublicationDispatchLog` check the server
allowlist, commit uncertainty, redaction and isolation from unrelated commands.
