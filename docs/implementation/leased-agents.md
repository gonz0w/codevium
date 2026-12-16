# Independent leased agents

This is the agent HTTP portion of [B02](https://github.com/gonz0w/codevium/issues/51)
and [CV-T17](../milestones/B-production-server/workload.md).
[Results and remaining work](production-server.md#leased-dispatch-recovery)
include failures. The [combined local test](governed-load.md) adds real Go
builds and synthetic delivery. Production scheduling and independent restore
remain separate gates.

## Optional command forms

Use the authenticated project commands endpoint and existing envelope,
permissions, deadlines and request keys. Unchanged payloads retain their prior
response shapes. These forms are covered by the server tests in
[leased_contract_test.go](../../internal/server/leased_contract_test.go).

* A task owner can request a compact checkpoint receipt by sending
  `{"context":{},"summary":true}` with its actual non-null context. The
  opt-in is part of the command digest. The receipt carries the checkpoint
  blob ID, lease deadline, owner and epoch, state, task ID and version. An
  exact replay returns the original bytes even after subsequent heartbeats.
  The full checkpoint is still validated, stored and charged.
* For objective-scoped `inspect`, use offset zero and the usual ID field.
  `task-summary` takes a task ID and uses the ordinary task read checks.
  `history` starts at a revision ID and returns at most eight records in
  newest-first parent order. Each record gives change, parent, revision
  and tree IDs. Each hop must belong to the objective. `delivery-status`
  takes the objective ID itself and reports evidence presence and counts
  of operations and reconciled operations. Presence alone says nothing about
  the verdict. Both history and status require full path scope (`.`) in
  both project and objective grants.
* A task-scoped `publish-revision` may supply `manifest` and `dependencies`
  instead of their blob IDs. Encode the exact canonical JSON bytes in standard
  base64. Keep `change_id`, `intent`, `parent_id` and `tree_id`. The entire
  envelope must fit 65,536 bytes. Use the separate upload route for changed
  file bodies. Each of the parent and proposed trees is limited to 1 MiB of
  logical file bytes, counting repeat references. The server checks sizes
  before fetching bodies and verifies content identity in the same project.
  Only files common to both trees may be reused within that transaction.
  Both trees go through source validation. Existing authority, path, version,
  lease, lineage, digest and quota checks still apply. Larger proposals use
  the original blob-reference form. Tree insertion batches 16 or more entries
  and still compares the stored entries against the prepared tree.

## Reproduction and checks

Run `python3 tools/server-contracts.py --http-window leased-preflight` for
90 seconds or `--http-window leased-sustained` for 1,800 seconds in the
owned Linux ARM64 lab. These explicit modes require 5 GiB of database
headroom plus 4 GiB free reserve. The final run used four PostgreSQL CPUs
and a 736 MiB container limit under the 768 MiB observed ceiling. API RSS
including replacement is capped at 1 GiB, the controller at 512 MiB and the
sum of the eight clients' reported peak RSS at 1 GiB. These local settings
do not provision the [qualification topology](../milestones/B-production-server/budgets.json).

The controller seeds 200 projects with 100 linked revisions each, cycling
through ten trees of 128 files of 8 KiB. Each step after the root changes
two files. Ten pre-owned tasks per project have 30-second leases on the
database clock. SQL setup is excluded from throughput. Eight independent client
processes each receive 250 distinct client key pairs over a pipe. They
share neither a connection pool nor a dispatch queue. Each actor has its
own transport, project membership, task and sequential schedule. Each makes
a checkpoint through the API before a common start and retains its exact
receipt. The controller checks child PIDs and each scheduled index and
reconciles the final SQL counts, task versions, owners, live leases and
charges. After restart a replacement API must report a setup receipt as committed.

[Schedule tests](../../internal/server/leased_schedule_test.go) check the
heartbeat phase, mix, hot distribution and upload pairs. Across both API
processes the schedule is 500 requests/s, rising to 1,000/s for 30 seconds
starting at second 30 of each five-minute cycle. Heartbeats stay at 200/s
with each owner due every ten seconds. Half of checkpoints, uploads and
publications target ten hot projects. The client hashes file, tree and
revision bytes against the expected identities. Each proposal changes two
files against its assigned tip. These are distinct proposals, not promotions.
Status requests query real tables with no concurrent validation or delivery.

The final driver lets each process use four active operations across both
destinations. Each identity waits for the previous call. All waiting counts
from scheduled arrival and late calls remain in the sample. A 30-second
steady window needs at least 13,500 verified in-window responses, p95 at
most 250 ms and p99 at most 1 s. Burst backlog must drain within 60 s.
Any failed response fails this test. Database samples every 100 ms observe
transactions and lock waits, not client pool acquisition time. A sample
can miss short waits.

## Diagnosing queue delay

For each process, the [dispatcher](../../internal/server/leased_queue_test.go)
selects the idle owner with the earliest original arrival. At most one
head per owner can wait in the heap. The timer wakes for earlier work when
an active owner finishes. The four active slots still span both APIs.

The [timing analysis](../../internal/server/leased_pressure_test.go) runs
after dispatch. It splits each scheduled duration into three parts.

* Owner wait ends when the preceding call on that identity completes.
  It is zero if the owner was already idle at the scheduled time.
* Ready wait covers the remaining interval before starting the call,
  including scheduler delay.
* Active time includes request construction, HTTP, storage and response
  validation. It is not a direct measure of SQL service time.

Each 30-second record includes per-process totals in milliseconds and
active totals in route order. These sums can exceed wall time because
different owners run concurrently. Individual route percentiles cover
active time only. The original latency gates still use the full duration.
