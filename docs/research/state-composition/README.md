# State composition protocol and evidence research

Status: Research criteria satisfied; bundled PR pending merge. Issues: R03, R04, R07, R08. Starting revision:
`750ce9d` (merged kernel contract research). Scope: one control authority,
synthetic agents and provider effects, and local macOS ARM64 experiments.

This batch tests the transaction, validation and trust boundaries needed to
turn the first kernel contracts into an executable M2 design. Work remains on
one branch/PR. Product implementation still requires R13 admission.

## Experiment plan

| Issue | Experiment | Decision criteria |
|---|---|---|
| R03 | Real SQLite transactions, killed writers, backup/restore, blob reachability and snapshot replication | Atomic accepted-state/intent/reservation updates; no dangling content; restore retains unfinished effects. |
| R04 | Separate source changes and an independent session/cache oracle | Detect a clean textual composition that fails behavior; invalidate stale reads and require full validation for unknown impact. |
| R07 | Signed command envelopes and in-memory HTTP handlers with persisted checkpoints | Derive identity from verified credentials, fence replaced agents, scope child work, preserve retries and recovery context. |
| R08 | Signed input/artifact attestations and independent verification | Reject forged/revoked issuers, substituted artifacts, incompatible input bindings and incorrect evidence classes. |

## Budget and reproduction

Local fixtures only; no paid models, real infrastructure, installed database
service, network listeners, or sibling mutations. Use pinned Go 1.27.2 and Python
3.14.7; record the linked SQLite source identity. Tests use temporary directories,
controlled clocks and bounded process lifetimes.

```sh
make research-tools
python3 tools/research-check.py --batch state-composition
```

SQLite is exercised through Python's standard-library binding to avoid selecting
a product Go driver prematurely. Go remains the product implementation direction.
Database/driver and native platform admission are separate decisions.

For changed fixture inputs, use `--explore` to run and write only ignored working
reports. Commit the tested inputs, run `--record` from that clean input revision,
then commit the resulting evidence in the same PR. CI always checks recorded
input hashes; exploration does not bypass the required verification lane.

Read the [findings](findings.md), [semantic contracts](contracts.md),
[recorded results](results.json), and
[ADR 0005](../../adr/0005-state-composition-protocol-evidence.md).
