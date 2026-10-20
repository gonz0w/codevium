# C01 migration and activation contract

[ADR 0019](../adr/0019-source-review-and-explicit-qualification.md) records the
approved design. This is a finite migration plan, not activation authority.
Current [CI](ci.md), workflows and required checks still govern.

## Local source increment

An admitted immutable `tools/source_review.py` reads full SHA-1 base/head commits
from an independently trusted local object store. The caller must hold admitted
SHA-256 identities for the verifier bundle (`source_review.py` plus
`qualification_plan.py`), `check-repo.py`, Python and `/usr/bin/git`. Do not obtain
trusted pins from candidate fields or execute the candidate copy as its
authoritative source check. `verifier_digest()` self-measures the bundle; it
does not admit it.

Executable hashes do not pin the complete Python standard library, PyYAML or
tool-shim dependency graph. Their separately frozen immutable runtime/dependency
custody is an admission prerequisite. Isolated imports prevent candidate imports;
they do not prove the installed runtime's supply-chain integrity.

CLI arguments are `--repository`, `--base`, `--head`,
`--expected-verifier-sha256`, `--expected-checker-sha256`,
`--expected-git-sha256`, `--expected-python-sha256`. The CLI prints JSON data and
never writes check statuses or runs candidate commands. Its repository name is
fixed scope, not verified remote origin. Owner/event/base validation and exact
tested merge commit/tree are controller obligations. Arbitrary caller-supplied
base identity is not a verified PR base.

V1 bounds each inventory to 4,096 files / 64 MiB, each file to 8 MiB, inventory
output to 2 MiB, each Git read to 15 seconds and all object reads to 60 seconds.
The trusted checker has a separate 15-second wall / 1-MiB stdout cap; children
have 10-second CPU limits, bounded output files and no core dumps. These are
source-data limits, not runtime budget changes. Overflow fails; bounds cannot
be raised automatically to admit a candidate.

The inert plan lists portable Python regressions and selected server Go test/vet
commands. Executing them is a separate candidate-code lane. Its launcher must
pin actual runtimes/compiler/modules/source and apply independently admitted
resource/time/environment/credential boundaries and failure/cleanup retention.
The inspector never runs those commands.

A native request contains the exact plan binding, execution-packet and
authority-receipt digests, and canonical UTC start/expiry. It validates syntax
only. A real scheduler must authenticate authority and original ownership/debt,
exact platform/profile/image/dependencies/toolchain/observer, original budgets,
candidate/merge identity and complete lifetimes again at action time. This
increment registers no schedule and runs no fixture.

## Minimal migration and remaining action-time authority

1. Review/freeze the complete verifier/runtime/checker bundle outside candidate
   control. Prove isolated imports, bounded parsing and trustworthy immutable
   result provenance. Same-repository guards and Actions check names alone do
   not provide protected-controller trust.
2. Read the live workflow at its exact remote head, actual required statuses and
   branch/tag rulesets. Record event/permission/runner effects for the exact
   proposed transition. Checked-in policy is intent, not enforcement proof.
3. Separately admit the exact workflow/status transition and rollback. No new
   event, credential, token scope, runner/service, CI permission or live security
   expansion is implied. Do not default to `pull_request_target` or a new
   controller/service. If enforceable issuance is unavailable in the permitted
   boundary, activation blocks.
4. Before pushing, demonstrate that publication will not trigger prohibited
   native work. Current ordinary PR/push runs `make verify`; simply publishing
   these files is not safe migration. The reviewed transition must prevent that
   dispatch without dropping mandatory merge checks. Otherwise retain the local
   candidate unpublished.
5. Trial distinct reports on admitted exact inputs. Source green cannot clear
   native-bearing `repo-hygiene`. Missing/failed/unsupported/skipped/canceled,
   stale, partial or unknown required results block merge. Add actual trusted
   secret/dependency/evidence and contributor/canonical signature/DCO checks
   before claiming full source review.
6. Admit each real native scheduling packet separately: immutable exact inputs,
   platform/profile/workload/lifetime/cleanup budgets, original custody/debt
   disposition and execution window. Consumed attempts and OPEN/UNKNOWN state
   cannot be reset, deleted, relabeled, retried or bypassed using a new namespace.
   Parser success grants no execution/preparation/credential authority. Preserve
   distinct FreeBSD/OpenBSD and Mac/Linux observations.
7. Independently verify replacement applicability/status mapping and issuer
   enforcement before any required-check transition, with no weaker interval.
   V1 retains every current native obligation and introduces no docs exemption.
   Preserve BS-T01..10/CV-T17, production budgets, support/provider/recovery gates
   and failure evidence. Only then consider publication and exact-head merge.

## Rollback

First block promotion if classification/provenance/propagation is uncertain.
Retain reports and original failure/custody state. Restore reviewed prior
configuration only under separate change authority without automatically
dispatching prohibited native work. Leaving publication/merge blocked is safe.
No fabricated status, skip, admin bypass or history/cache/ownership reset is a
rollback mechanism.

The assembled PR54 product candidate and isolated C01 source increment remain
separately reviewable. Integrate only after their dependencies and activation
path are admitted. Historical native receipts do not qualify new source or a
tree-identical later canonical squash by reassignment.
