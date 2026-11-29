# Production content client

`cmd/codevium-client` uses the existing production HTTPS APIs without the local
SQLite CLI or a database login. Its source is implemented; actual PostgreSQL,
mTLS and supported-platform acceptance for this assembled candidate is NOT RUN.
This does not activate the held objective/task or revision command routes.

The [offline source/document preparation command](project-documents.md) requires
no client profile, credentials or network. It supplies native upload bytes and
an explicit proposal payload without submitting or activating a route.

With an independently provisioned, currently authorized client identity and
qualified server, the content workflow is:

```sh
codevium-client projects --config /private/client.json --limit 16
codevium-client projects --config /private/client.json --limit 16 --after PROJECT_ID
codevium-client receipt --config /private/client.json --project PROJECT_ID --request ORIGINAL_REQUEST_ID
codevium-client blob --config /private/client.json --project PROJECT_ID --id BLOB_ID
codevium-client upload --config /private/client.json --project PROJECT_ID --file SOURCE_FILE --request ORIGINAL_REQUEST_ID --incarnation OBSERVED_INCARNATION --expires-unix ORIGINAL_DEADLINE
```

Project pages expose only the server-authorized membership scope and preserve
its cursor. Receipt output preserves `unknown` as unknown and a committed
response's historical incarnation separately from `current_incarnation`. A receipt
query never resubmits a command. Blob output contains binary bytes only after
the entire bounded response, quoted ETag and canonical blob digest agree. Invalid
or incomplete responses fail before any blob bytes reach stdout. Redirecting
stdout to a file is the caller's separate filesystem action.

Upload reads an explicitly selected regular file, at most 32 MiB, without following
a final symlink or waiting on a FIFO. It derives the canonical blob ID from actual
bytes, sends their exact Content-Length and verifies the receipt's request ID,
original incarnation, content ID and length before reporting success. Uploading
content does not publish or accept a revision. The caller must retain its chosen
project, principal/profile, request ID, bytes, incarnation and deadline before
dispatch. New work requires `DB now < deadline <= DB now+60s` at the server.

No upload is automatically resubmitted, and neither expiry nor request identity is
regenerated. A transport error, non-success HTTP response or invalid success
receipt is conservatively unresolved after dispatch, not proof of rollback.
Use `receipt` with the original project/profile/key; `unknown` still does not prove
rollback or authorize a fresh operation. Expired/revoked authority may prevent
recovery. A verified replay preserves historical response incarnation while
reporting current activation separately. Raw transport diagnostics are omitted.

The explicit configuration is canonical UTF-8 JSON without a trailing newline,
with these fields in this order: `client_certificate`, `client_key`, `endpoint`,
`root_ca`, `schema`. Certificate and key fields name existing private files;
`root_ca` is the base64 encoding of the trusted server CA PEM bytes and `schema`
is `codevium.client-config/v1`. The profile, certificate and key must satisfy
`security.ReadPrivate` ownership, path and private-mode checks. Configuration is
not accepted from environment variables, flags containing secrets or a database.
Provisioning credentials is outside this source change.

The endpoint is an explicit HTTPS origin, without user information, a query,
fragment or application path. The client uses only those roots, verified server
hostname, canonical principal identity and matching client signing key. It
requires TLS 1.3, does not follow redirects or environment proxies, and limits
requests to five seconds, response headers to 16 KiB, JSON to 1 MiB and content
to 32 MiB. Errors omit response bodies and private configuration details.

Portable tests exercise private configuration, the actual request/parser path,
explicit upload envelopes, no resubmission after uncertainty, receipt ambiguity
and byte verification with synthetic transport responses.
The existing opt-in PostgreSQL driver now also calls this client for discovery,
upload, receipt lookup and blob retrieval against its real API process. That driver is
still held and unexecuted for these inputs. Cross-compilation is build evidence,
not native BSD qualification or authorization to use a live profile.


The staged N02 SDK adds `WorkerResult(ctx, project, savedJobID, savedJobDigest,
savedProfileID)`. It reads only the original receipt, validates the complete
unsigned observation and returns the persisted artifact request key plus separate
historical/current incarnations. Use that key with `WorkerArtifact` and compare
its receipt/blob/raw hashes with the result before accepting retrieved bytes.
Unknown stays unresolved; neither method resubmits work or grants acceptance.
The producer/host remains unactivated and requires all held native gates.

## Retrieve the original worker observation and artifact

N02 #60 now exposes the existing read-only SDK workflow through the CLI:

```sh
codevium-client worker-result --config /private/client.json --project PROJECT_ID --job SAVED_JOB_ID --job-digest SAVED_JOB_DIGEST --profile SAVED_PROFILE_ID
codevium-client worker-artifact --config /private/client.json --project PROJECT_ID --job SAVED_JOB_ID --job-digest SAVED_JOB_DIGEST --profile SAVED_PROFILE_ID
```

Retain all four identities from the original job. `worker-result` prints the
unsigned observation, original artifact request key, and distinct historical and
current incarnations as JSON. A failed test observation is still retrievable;
neither a passed nor failed observation is independent governing acceptance.

`worker-artifact` resolves that original result, then its recorded artifact
request and bounded content through the existing SDK. Receipt identity, blob/raw
hash, job/profile and current incarnation must agree across both reads before
any binary bytes reach stdout. Historical result and custody incarnations may
differ and remain historical; their current incarnation must agree. Unknown
receipts or mismatches return an error with no artifact output. There is no
mutation, resubmission, replacement identity, guest start or artifact execution.
Redirecting stdout is the caller's separate filesystem action; output errors may
leave partial caller output and never cause another API request.

This source increment has independent source review complete. Its SDK and CLI
regressions passed on Darwin/arm64 with Go 1.27.2 on October 27, 2026, using
synthetic transports and temporary files. Actual FreeBSD qualification, producer/host activation,
capacity admission, credentials, issuer and publication remain held. The user's
FreeBSD setup is deferred; these commands are source, not a usable qualified job.

## Prepare an existing client profile offline

```sh
codevium-client prepare-profile --client-certificate /private/existing-client.crt --client-key /private/existing-client.key --root-ca /explicit/server-ca.pem --endpoint https://server.example --out /private/client.json
```

This formats the existing five-field canonical client configuration, embedding the
explicit public server CA bytes as base64. It checks caller ownership, private
regular-file mode and the existing 64-KiB limit for certificate/key references,
and stores their absolute paths. It reads neither certificate nor private-key
contents. The public CA input is an explicit regular file without a final symlink,
at most 1 MiB, and must parse as certificate PEM. Its opened file must differ
from both private references, including hard links, before any contents are read;
changed private references reject. No system roots are imported.
The endpoint follows the same HTTPS-origin rules as the existing client.

Output uses the same fresh private 0600 exclusive file and file/parent sync rules
as workflow preparation below; JSON acknowledgment names `profile_file`. Existing
output is never overwritten, and errors may leave retained output without retry.
No profile, network, database, clock or random operation is used for preparation.

This is profile format and reference preparation only. It does not issue, enroll,
renew or rotate a certificate, validate a credential pair or its current identity/
expiry/authority, extend any lifetime, install global trust, grant server access
or start a service. Existing `Open` still reads the referenced private files and
performs the certificate/key and canonical identity checks when the profile is
used; current TLS/server authorization remains required. A prepared profile can
therefore reference unusable or expired credentials and is no proof of access.

## Prepare a saved first-workflow envelope offline

```sh
codevium-client prepare-workflow --input /private/draft-command.json --out /private/canonical-command.json
```

Supply every existing envelope field, including explicit null references, the
original request/identity, incarnation, deadline, version, epoch, base and payload.
The command uses the same strict envelope parser and six-action boundary as
`workflow`, normalizes payload JSON and serializes the actual `wire.Command`
field order without a trailing newline. It preserves every caller-supplied value;
an expired saved deadline remains expired. Action-specific payload semantics and
current project/principal authority remain server decisions. Preparation needs no
profile, clock, randomness, credentials, network or database and grants no authority.

Input uses the same caller-owned private bounded regular-file rules as `workflow`.
Output must name a distinct, fresh absolute file in an existing caller-owned private
parent without symlink aliases. It is created exclusively with mode 0600; file
and parent are synced before the command prints the output path as JSON. Existing
output is never overwritten or adopted. Any write/sync or acknowledgment error
may leave retained output; inspect it explicitly. There is no deletion or retry.
Submission still requires exact canonical bytes and never silently normalizes a
saved command. Keep its original project/principal binding separately.

## Submit the saved first-workflow envelope

B03 #59 adds the source SDK entry `Client.WorkflowCommand(ctx, project, body)`
and the corresponding explicit CLI:

```sh
codevium-client workflow --config /private/client.json --project PROJECT_ID --command-file /private/saved-command.json
```

The command file is a caller-owned private regular file, at most 64 KiB, with no
final symlink. It contains the complete canonical `codevium.commands/v1` envelope
without a trailing newline. Use the already adopted
[first-workflow contract](../milestones/B-production-server/first-workflow.md)
for create-objective, claim, checkpoint, publish-revision and inspect; existing
heartbeat is also supported. Other actions reject before dispatch. The server
still validates action payload, current scope, ownership, lease/version, quota
and authority; a locally valid envelope is not permission to perform its action.

Retain the exact file, original project/principal, request key, incarnation and
deadline before invocation. The client sends those bytes once to the existing
project command route. It does not generate a key, extend expiry, follow redirects,
activate a route or automatically retry. The supported production router remains
heartbeat-only; staged workflow actions remain unavailable until qualification.
Do not use a private/test endpoint as an activation workaround.

Output JSON records the requested action, replay flag, current incarnation and
original canonical response. The SDK checks bounded framing and response/request
identity. Response data remains action-specific; a transport acknowledgment is
not governing acceptance or proof that historical task ownership/lease is current.
An original mutation replay may retain its historical incarnation while reporting
a different current incarnation. No client-side replay changes authority.

After a transport error, non-success status or unverified response, the original
mutation is unresolved. Use the existing `receipt` command with the same
project/principal/request; `unknown` does not prove rollback or permit a new
mutation. The client never automatically resubmits. Inspect is read-only, creates
no mutation receipt and refuses a replay-marked response; a failed inspection
provides no observation and never changes work. A fresh explicit inspection
still requires current authority. Output failure can leave partial caller output
and does not trigger another request. Errors omit raw transport diagnostics.

The finite acceptance and current work state live in
[B03's source continuation](https://github.com/gonz0w/codevium/issues/59#issuecomment-6389667888).
SDK transport/uncertainty and CLI file/parser regressions passed on Darwin/arm64
with Go 1.27.2 on October 27, 2026. Independent source review is complete;
actual FreeBSD DB/RLS/mTLS/COMMIT-loss/restart and existing required gates remain
mandatory. FreeBSD setup stays deferred.
This change introduces no live profile, credential, issuer, host, native action,
route activation, deployment or publication authority.

## Retrieve a published revision into a fresh directory

```sh
codevium-client fetch-revision --config /private/client.json --project ORIGINAL_PROJECT_ID --command-file /private/saved-revision-inspection.json --out /private/retrieved-source
```

Save a complete canonical `inspect` envelope with objective, original request ID,
incarnation and deadline, null task/base, zero version/worker epoch, and payload
`{"id":"SAVED_REVISION_ID","kind":"revision","offset":0}`. The revision ID must
be 64 lowercase hexadecimal characters. `prepare-workflow` can format the explicit
draft; retrieval never changes the saved bytes or extends expiry. It uses the
existing inspection route, profile and current server authorization. Existing
activation and qualification holds still apply.

The client verifies the exact revision/tree response and their typed hashes,
checks the intrinsic revision/dependency shape, and reads each unique blob
serially with existing digest/ETag checks and a 1-MiB per-file cap. Inspection and
all content reads must report the same current incarnation. Existing production
source rules cap entries at 4096, files/links at 1024 and materialized bytes at
32 MiB, counting repeated blob references at every path. All content and safe
path/mode/link validation complete before output allocation. A 30-second caller
context bounds the aggregate reads, with the existing per-request timeouts;
filesystem calls are not claimed to have a hard wall-clock deadline.

Output must be a clean absolute fresh directory beneath an existing caller-owned
private 0700 parent without symlink aliases. The root is exclusively allocated
0700, held by directory handle, and populated through the existing production
source materializer. Source modes and validated internal symlinks are preserved.
Files/directories and the output parent are synced; readback must reproduce the
expected tree identity before JSON acknowledgment. No source is executed, built,
tested, accepted or installed, and no task lease or ownership is granted.

An existing directory is never reused, overwritten or removed. Read/identity errors
before allocation create no output. Filesystem or acknowledgment failures can leave
retained partial or complete output for explicit inspection; no rollback/deletion
or application retry occurs. The SDK makes one inspection call and one blob call
per unique ID; the existing HTTP transport can internally retry eligible read
requests on connection failures. A retry by the caller requires a separate explicit
choice and never changes the original inspection's identity or deadline.

## Current Mac portable checks

The October 27 bounded run passed these offline checks with `CGO_ENABLED=0`,
`GOPROXY=off`, a stripped environment and previously accepted pure Go caches:

```sh
go test -p=1 -parallel=1 -count=1 -timeout=60s ./internal/serverclient ./cmd/codevium-client -v
go test -p=1 -parallel=1 -count=1 -timeout=60s ./internal/server -run '^Test(Workflow|Assembled|Heartbeat|Command|ContentExpiry|Authentication|Revision|Worker)' -v
go test -p=1 -parallel=1 -count=1 -timeout=60s ./internal/worker ./internal/wire ./internal/source ./cmd/codevium-job-guest -v
```

The current Darwin/arm64 client build also passed and prepared the example's
original and parent-linked revised documents through the actual offline CLI;
see [the preparation guide](project-documents.md). Server SQL boundaries,
worker process/VM effects and HTTP transports were intercepted; these tests
started no service, listener, database or guest. PostgreSQL opt-in tests were
excluded. Native equality, `make verify`, cross-builds, CI and full qualification
were NOT RUN. These portable results do not qualify PostgreSQL/RLS/mTLS,
bhyve isolation, retirement or aggregate capacity, and do not activate routes.
