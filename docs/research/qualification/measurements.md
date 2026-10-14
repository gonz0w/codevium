# Recorded composition observations

Source inputs: `bb64839d77d26944560bf959e2f5a21a2e9b96f5`. Host: `Darwin/arm64`.
Result record SHA-256: `4d1c9dd4c43ab48a8821f698c6b3dd9a0da1e525b6c30fb15d866a48286ef454`.

These values summarize the PR 26 [72-row result record](https://github.com/gonz0w/codevium/blob/2ce0de09b1bfae8ffbfe3ef38050f4a4910b4e90/docs/research/state-composition/results.json).
Three repetitions per profile; race instrumentation enabled. All edits survived.
Exploratory guardrails met: 72 / 72 samples.

## One-MiB files

| Placement | Agents | Median elapsed ms | Median accepted edits/s | Median repair ms | Repairs/round |
|---|---|---|---|---|---|
| independent | 1 | 19.70 | 50.76 | 0.00 | 0 |
| independent | 2 | 30.44 | 65.70 | 0.00 | 0 |
| independent | 8 | 110.14 | 72.64 | 0.00 | 0 |
| independent | 32 | 397.81 | 80.44 | 0.00 | 0 |
| shared | 1 | 19.12 | 52.30 | 0.00 | 0 |
| shared | 2 | 48.92 | 40.88 | 19.51 | 1 |
| shared | 8 | 242.26 | 33.02 | 132.68 | 7 |
| shared | 32 | 994.63 | 32.17 | 582.56 | 31 |

## Observed range across all profiles

| Placement | Largest queue-inclusive p95 ms | Lowest accepted edits/s | Largest allocated MiB | Largest sampled heap MiB | Largest retained content MiB |
|---|---|---|---|---|---|
| independent | 394.53 | 50.56 | 315.43 | 133.57 | 33.00 |
| shared | 1015.94 | 30.58 | 577.49 | 117.61 | 64.00 |

Latency includes proposal preparation, ordered acceptance/repair, retained-content
hashing and per-acceptance heap sampling. Allocations and sampled heap are Go
process observations; retained content excludes metadata/database overhead. These
are not RSS, CPU, durable transaction or multi-host measurements. See the
[method and proposed integrated targets](budgets-and-failures.md). Repeat runs
vary; this snapshot describes the exact input-bound record above, not a product SLO.
