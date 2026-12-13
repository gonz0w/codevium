# Prepare a Go-service proposal with versioned project records

The production client prepares an immutable source proposal from an explicit
source-only directory using the existing native tree, dependency and revision
contracts. No SQLite database, model, profile, network or execution authority is
needed. This is ordinary B02 source preparation, not a new document API/schema or
admission of G01 search, project roles or governing acceptance.

For the first Go-service journey, keep ordinary Markdown source files:

| Path convention | Purpose |
|---|---|
| `docs/brief.md` | Outcome, constraints, non-goals and budget context. |
| `docs/research.md` | Findings, references, hypotheses and unresolved questions. |
| `docs/decision.md` | Chosen approach, alternatives, rationale and exact source/evidence references. |
| `docs/acceptance.md` | Independently specified observable behavior and failure/recovery expectations. |

These names are a project convention, not privileged paths. Text claiming
approval or passing tests grants no capability or accepted status. Include the
Go-service source alongside them in the explicit snapshot.

```sh
codevium-client prepare-revision --source /private/project-v1 --output /private/prepared-v1 --change CHANGE_ID --intent "Implement the scoped Go service and retain its research and acceptance"
```

`CHANGE_ID` is a caller-retained lowercase 32-hex identity. The output parent must
exist, be caller-owned, have no foreign write access and be nonaliased. Output
must be new and disjoint from every input source directory. Capture includes
every entry with no implicit ignore rules: select only intended source. The
command never starts source programs or generators.

The private output contains raw uploadable `blobs/ID` files, `tree.json`,
`dependencies.json`, `revision.json` and the existing B02 `payload.json`. Success
prints its path, payload and deterministic `revision_id` after file/directory
fsync. Existing output is refused; partial output remains on failure. A local
prepared proposal is not a committed server receipt or independently accepted result.

For the next version, retain the original source and prepared revision:

```sh
codevium-client prepare-revision --source /private/project-v2 --output /private/prepared-v2 --change CHANGE_ID --intent "Revise the decision and preserve original research" --parent-source /private/project-v1 --parent-revision /private/prepared-v1/revision.json
```

Actual parent source must match the canonical revision's tree. The new revision
links the actual parent ID, records changed paths and binds the complete parent's
file/directory read preimages. Old bytes are never updated. Parent shape and
local identity do not prove project authority or server ancestry; the
publication transaction still verifies those through current authentication.

`source.SnapshotServer` enforces the production profile: at most 4,096 entries,
1,024 non-directory entries, 1 MiB per file and 32 MiB of logical source,
including repeated content. Limits apply before accumulation. Historical
`Snapshot` and materialization retain their smaller M2 profile. Native
path/mode/link rules and descriptor-relative reads remain unchanged.

Raw objects can be sent through the existing explicit [content client](production-client.md),
each with its own retained request identity and receipt recovery. Retain the
expected revision ID in the work checkpoint before publication. This command
supplies no submit/activation shortcut: public revision/first-workflow routes
remain held pending actual qualification. Preparing a proposal never accepts or
deploys it.

Portable tests prepare/revise the four documents with Go source, verify native
IDs and retained history, and pass actual files through the server's existing
revision preparation verifier. They reject mismatched/malformed parents,
directory substitution, overlap and existing output. These tests and the affected
SDK/CLI/server/worker portable checks passed offline on Darwin/arm64 with Go
1.27.2 on October 27, 2026. PostgreSQL, restart, storage and native qualification
remain open.

## Run the included example offline

Use the current-platform `codevium-client` binary from the repository root.
Create a private, caller-owned work directory first; `/private/owned-work` below
stands for that existing directory. Both prepared output paths and `project-v2`
must be new. Retain your explicit `CHANGE_ID` before preparing either version.

```sh
codevium-client prepare-revision --source "$PWD/examples/first-go-service" --output /private/owned-work/prepared-v1 --change CHANGE_ID --intent "Prepare the first Go service with source-backed project records"
cp -R examples/first-go-service /private/owned-work/project-v2
printf '\nRetain the original research and acceptance documents in the parent-linked revision.\n' >> /private/owned-work/project-v2/docs/decision.md
codevium-client prepare-revision --source /private/owned-work/project-v2 --output /private/owned-work/prepared-v2 --change CHANGE_ID --intent "Revise the decision while preserving original research and acceptance" --parent-source "$PWD/examples/first-go-service" --parent-revision /private/owned-work/prepared-v1/revision.json
```

The October 27 current-Mac build executed this sequence with retained change ID
`0123456789abcdef0123456789abcdef`. Its original revision was
`d695a9275e6b3c0801ec950416c401695edec1a2433147529f70ce8c9eb2e3fb`;
the revised revision was
`2b341fde7e5300355deafd20a2ff01a4aa3110c6a762de84d46f1679d461f53c`.
Independent inspection recomputed canonical revision/tree/blob IDs, matched all
six source files and eight blobs per bundle, and verified the second revision's
parent ID, eight original read preimages and sole write `docs/decision.md`.
The original decision, research and acceptance bytes remained available and the
original example was unchanged. No source program ran, and preparation used no
profile, credentials, backend or network.
