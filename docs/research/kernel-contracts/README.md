# Kernel contract research batch

Status: Research completed in [PR 23](https://github.com/gonz0w/codevium/pull/23).
Issues: R01, R02, R05, R06. Starting revision:
`5ed665709b58eca9862b0e0f99f45bbe77ac0143`. Date: October 14, 2026.

This batch establishes bounded design inputs for M2 in one PR. It compares source
representations, defines autonomous authority, tests process-loss recovery, and
exercises a native infrastructure lifecycle. It does not implement product APIs
or choose the metadata database reserved for R03.

## Experiment budget

One local research batch; synthetic inputs only; no paid models, provider accounts,
network calls from experiments, or mutation of sibling projects. Use the suite's
pinned Go 1.27.2 with standard-library-only test fixtures. Cap each test invocation
at 60 seconds and use four logical Go workers. Preserve fixture source and input
hashes; disposable state belongs in temporary directories under ignored `.tools/`.

## Questions and failure cases

| Issue | Experiment | Required discrimination |
|---|---|---|
| R01 | Objective transitions, scoped authority and reservations | Revocation, stale policy/epoch, oracle changes and budget exhaustion must reject dispatch. |
| R02 | Snapshot and preconditioned path-edit representations | Round-trip bytes, modes, symlinks, renames, independent edits and conflicts without silent loss. |
| R05 | Independent controller/provider stores and killed worker processes | Recover before/after intent, provider success and receipt; show unsafe provider limitations. |
| R06 | Typed desired state, observations and native plans | Exercise create/update/replace/import/drift/delete, stale plans and interrupted replacement. |

## Reproduction

```sh
make research-tools
make research
```

Read the [findings](findings.md), [contract proposal](contracts.md),
[input-bound results](results.json), and
[ADR 0003](../../adr/0003-local-kernel-contracts.md). Fixture code is in
[experiments](experiments/README.md). M2 implementation still requires R13
admission after the remaining M1 research.
