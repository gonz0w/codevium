# Source and qualification policy mechanics

The owner approved the reviewed [C01 design](https://github.com/gonz0w/codevium/issues/56#issuecomment-6714168665)
and bounded offline implementation on 2026-11-07. The subsequent owner-selected
[activation](https://github.com/gonz0w/codevium/issues/56#issuecomment-6716523368)
integrated the Actions adapter and qualified ordinary source hygiene separately
from native execution. The [CI contract](ci.md) and [admission procedure](ci-activation.md)
describe standing policy; issue56 owns actual transition evidence and limits.

[tools/ci_policy.py](../../tools/ci_policy.py) implements manual policy mechanics.
It reads immutable Git objects, selects a route and propagates supplied results.
It never runs a model, source instructions, native product suite, workflow, HTTP
request, status publication or merge. Every report says `enforcement: UNWIRED`
and `authority: NOT_ESTABLISHED`, including a mechanical `acceptance: PASS`.
That value is not a passing required GitHub context or actual native evidence.

## Inputs and scope

Use Python 3.11+ standard library and Git on a POSIX host; this repository's
development Python remains pinned by `.python-version`. The caller supplies:

- A repository, full immutable policy revision and repository-relative policy path.
- A context with exactly `event`, `repository_id`, `head_repository_id`, `author_id`,
  `target_ref`, `base`, `head`, `merge`, `tree`, `workflow_revision`,
  `toolchain_sha256` and `executor_profile`.
- Optional source/title/DCO/native/cleanup observations and a native admission,
  both bound to the complete computed input identity.

Repository/actor IDs must be integers, not JSON booleans. Only `pull_request` is
implemented. Push and manual-dispatch adapters remain unavailable and fail closed;
there is no guessed base or automatic retry. Provider identity, policy admission,
toolchain identity and observed execution must be authenticated outside this
manual helper. The Actions adapter supplies its separately admitted boundary;
numbers, digests, supplied JSON and account names alone prove no authority.

The inspector requires complete non-shallow SHA-1 history, current base ancestry
in the head, and a synthetic merge with ordered base/head parents whose tree is
exactly that up-to-date head's tree. It therefore does not qualify a behind-base
candidate or perform a merge. No checkout, merge driver, text conversion, signature
program or repository code is executed to compute composition.

Git reads disable lazy network fetch, replacement objects, inherited global/system
Git configuration, signature display, fsmonitor and optional index writes. This
does not bypass normal contributor commit hooks. Each owned Git subprocess has a
10-second deadline, 2-MiB combined output ceiling and process-group cleanup. A tree
has at most 8,192 entries; inspected blobs are at most 1 MiB, contracts at most256,
and project paths at most512 UTF-8 bytes. Unsupported/oversized/incomplete inputs
stop inspection; these tool limits do not modify any product or native budget.

## Reviewed content contracts

The policy is a regular JSON blob at the supplied immutable policy revision:

```json
{
  "schema": 1,
  "repository_id": 100,
  "owner_id": 200,
  "target_ref": "refs/heads/main",
  "contracts": {
    "guide.md": {"kind": "text", "sha256": "<reviewed post-image SHA-256>"}
  }
}
```

This is a fictional shape example, not an executable policy or valid digest.
Unknown fields, duplicate JSON keys and malformed references are rejected.

The bounded first implementation uses exact reviewed post-image digests instead
of broad path patterns. Text contracts permit regular nonexecutable UTF-8 Markdown
and the method license/manifest paths. Role contracts accept only the five selected
Temper role names and their five expected string fields. No extra tools, sandbox,
provider or credential settings qualify. Syntax does not prove runtime discovery.
The existing method source/inventory/provenance checker and semantic reader review
must establish a dossier before it is admitted; this helper does not replace them.

An authorized reviewer/controller may admit routine dossiers under the project's
standing authority. This module neither determines that authority nor requires a
human decision or new merged policy commit for every document edit. Its caller
must select an independently admitted immutable policy revision, never a policy
chosen or changed by the candidate it is assessing. No production dossier is
enabled by this offline delivery, and no historical adoption fixture is invented.

The full before/after Git trees establish every added/changed/deleted path, object
type and mode. A product rename is visible as deletion plus addition; literal
copies of non-source blobs do not gain a document exemption. Unreviewed content,
unknown paths, deleted files, binary/mode changes and qualification inputs require
the full route. Files under current implementation/milestone/research evidence
paths retain that stronger classification even with a proposed content contract.

Workflow, tool, hook, policy and verifier-root changes require `POLICY_REVIEW`.
They cannot qualify their own new gate. The supplied workflow revision must match
the admitted verifier root. This remains the existing trusted-maintainer model,
not a sandbox or a defense against an authorized maintainer replacing the workflow.
An authenticated, protected integration point remains a live-activation prerequisite.

## Results and author identity

The computed binding includes the complete context, policy revision/path/digest
and complete diff digest. Evaluation reinspects the current immutable objects;
it does not trust a candidate-supplied selection report. Observation/admission
bindings compare canonical JSON bytes, preserving integer/boolean distinctions.
The digest is consistency information, not a signature or authorization token.

Source, title, exact-author DCO and cleanup observations must each be `PASS`.
Missing, skipped, neutral, cancelled, unsupported or failed required work blocks
mechanical acceptance. For `SOURCE_ONLY`, native must remain `NOT_RUN`; an
unexpected native execution is not accepted. For `FULL_REQUIRED`, actual native
`PASS` additionally requires a matching admission binding, positive integer attempt
allowance, no unresolved selected effects and a nonempty admission reference.
No native process is started to discover whether it was authorized.

`verify_final_author` requires an independently established full final author
name/email and its exact contributor trailer, using the existing case-insensitive
identity comparison. A matching email with changed name is insufficient. This
function compares supplied identity evidence; it does not predict GitHub's squash
attribution. Deterministic full attribution must be established before publication
admission. A later canonical readback is only the final consistency check.

## Manual inspection and verification

On an already permitted host with an admitted policy and authenticated context:

```sh
python3 tools/ci_policy.py --repository . --context context.json \
  --policy-revision <full-commit> --policy-path <policy-path>
```

This is a command shape, not a copy/paste live admission. `--observations` and
`--admission` select mechanical result evaluation. The command emits JSON only:
zero means valid inspection or mechanical acceptance; one means failed mechanical
acceptance; two means unavailable/invalid input. It publishes no status or effect.

Run the focused fictional Git fixtures with:

```sh
python3 -m unittest discover -s tools/tests -p test_ci_policy.py -v
```

The tests use owned temporary repositories, fictional identities/results and
bounded harmless marker programs for unexpected Git-helper execution. They invoke
no actual product/native suite, provider, model, runner or CI. Initial scaffold RED
and substantive copy/role/helper regressions preceded their fixes; actual commands,
results and final source/review identity belong in the C01 issue, not this manual.

The integrated [Actions adapter](ci-activation.md) uses an independently admitted
external policy port and runs actual source checks. The original manual helper
still reports `UNWIRED` / `NOT_ESTABLISHED`; those are its own result limits, not a
claim that the adapter remains unpublished. Fixtures never provide authentication
or native authority.

The C01 transition has actual main-attribution, bootstrap and standing
positive/negative evidence. It is not a dossier for another PR. Push/manual/observer
execution remains held; product/native and runtime qualification remain separate
and unmet where their issues say so. Existing failures, budgets and other PRs are
not satisfied or renewed by this helper. No speed or cost savings are measured.
