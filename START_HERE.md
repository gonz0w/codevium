# Starting research and execution

Codevium's first objective is to establish an executable contract for autonomous
software and infrastructure work. The current work queue is M1 research; product
implementation begins with the bounded M2 proof after its designs are admitted.

## First work

1. Read [AGENTS.md](AGENTS.md), [the vision](docs/product/vision.md), and
   [the architecture baseline](docs/architecture/baseline.md).
2. Open [the backlog](docs/backlog/README.md). The current
   [kernel contract batch](docs/research/kernel-contracts/README.md) covers R01,
   R02, R05 and R06. R03/R04/R07/R08 form the next related storage, composition,
   protocol and evidence batch; R09–R12 remain independent research work.
3. Claim a coherent issue or related batch in GitHub. Record the candidate
   revision, experiment scope, resource budget, and intended output before a spike.
4. Follow the [research protocol](docs/process/research.md). Store reusable
   findings and sanitized evidence in `docs/research/`; put disposable code and
   outputs under ignored `.tools/spikes/<issue-id>/`.
5. Complete the issue's acceptance criteria, update dependent documents, and run
   `make verify`. Use an ordinary signed, DCO-signed-off PR after bootstrap.

## First decisions

- R01 defines authority, lifecycle states, and machine-checkable outcomes.
- R02 and R03 select source representation and durable state boundaries.
- R05 establishes execution recovery, fencing, and ambiguous-effect handling.
- R06 establishes native infrastructure resource and plan semantics.
- R13 combines the evidence into an M2 PRD, EDD, and TDD with a named decision
  for each prerequisite. It cannot pass by treating untested assumptions as facts.

## Current bootstrap operations

```sh
make tools
make verify
python3 tools/sync-backlog.py --apply
python3 tools/local-runner.py status
```

Backlog publication requires authenticated `gh` access. The sync is idempotent:
stable issue markers identify existing issues. It does not open new copies on
each run or rewrite discussion history.

## Scope of this checkout

The current repository owns Codevium. Sibling FWS repositories are reference
inputs and future integration targets; do not change their APIs or infrastructure
as part of a Codevium issue. Actual FWS provisioning requires an admitted adapter
and available service capabilities. Simulator results do not establish FWS support.
