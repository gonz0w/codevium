#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Offline C01 policy mechanics; not an activated or authenticated CI gate."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import time
import tomllib


MAX_OUTPUT = 2 * 1024 * 1024
MAX_BLOB = 1024 * 1024
MAX_ENTRIES = 8192
CONTEXT_FIELDS = {"event", "repository_id", "head_repository_id", "author_id", "target_ref",
                  "base", "head", "merge", "tree", "workflow_revision", "toolchain_sha256",
                  "executor_profile"}
ROLE_FIELDS = {"name", "description", "developer_instructions", "model", "model_reasoning_effort"}
ROLES = {"temper_workflow", "temper_product", "temper_implementer", "temper_analyst", "temper_reviewer"}
VERIFIER_PREFIXES = (".github/", ".githooks/", "tools/")
VERIFIER_FILES = {"Makefile", ".python-version", ".gitleaks.toml"}
NATIVE_PREFIXES = ("docs/implementation/", "docs/milestones/", "docs/research/")


class PolicyError(ValueError):
    """An input cannot establish a valid offline policy observation."""


def _json_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    except (TypeError, ValueError) as exc:
        raise PolicyError("non-JSON input") from exc


def _json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise PolicyError("duplicate JSON field")
            result[key] = value
        return result

    def constant(_):
        raise PolicyError("nonfinite JSON")

    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=constant)
    except (ValueError, UnicodeError) as exc:
        raise PolicyError("invalid JSON") from exc


def _oid(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
        raise PolicyError("expected full SHA-1 object identity")
    return value


def _digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise PolicyError("expected SHA-256 digest")
    return value


def _path(value):
    if (not isinstance(value, str) or not value or not value.isprintable() or len(value.encode()) > 512 or
            "\\" in value or value.startswith("/") or
            any(part in {"", ".", ".."} or part.casefold() == ".git" for part in value.split("/"))):
        raise PolicyError("unsafe repository-relative path")
    return value


def _git(repository, *args):
    """Bound a read-only Git command; no lazy network fetch or config helpers."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
               GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
               GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    command = ["git", "--no-pager", "--no-replace-objects", "--literal-pathspecs",
               "-c", "log.showSignature=false", "-c", "core.fsmonitor=false",
               "-C", str(repository), *args]
    try:
        process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   start_new_session=True)
    except OSError as exc:
        raise PolicyError("Git executable unavailable") from exc
    data = bytearray()
    deadline = time.monotonic() + 10
    try:
        with selectors.DefaultSelector() as reader:
            reader.register(process.stdout, selectors.EVENT_READ)
            while reader.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise PolicyError("Git read deadline exceeded")
                for key, _ in reader.select(min(remaining, 0.2)):
                    block = os.read(key.fd, 65536)
                    if not block:
                        reader.unregister(key.fileobj)
                    else:
                        data.extend(block)
                        if len(data) > MAX_OUTPUT:
                            raise PolicyError("Git read output limit exceeded")
            try:
                code = process.wait(timeout=max(0.01, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as exc:
                raise PolicyError("Git read deadline exceeded") from exc
        if code:
            raise PolicyError("Git object read failed")
        return bytes(data)
    finally:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=2)
        process.stdout.close()


def _tree(repository, revision):
    _oid(revision)
    raw = _git(repository, "ls-tree", "-rz", "--full-tree", revision)
    if raw and not raw.endswith(b"\0"):
        raise PolicyError("incomplete Git tree output")
    result = {}
    try:
        for record in filter(None, raw.split(b"\0")):
            metadata, name = record.split(b"\t", 1)
            mode, kind, oid = metadata.decode("ascii").split(" ")
            name = _path(name.decode("utf-8"))
            if name in result or len(result) >= MAX_ENTRIES:
                raise PolicyError("duplicate or oversized Git inventory")
            result[name] = (mode, kind, _oid(oid))
    except (UnicodeError, ValueError) as exc:
        raise PolicyError("unsupported Git tree record") from exc
    return result


def _blob(repository, entry):
    if entry[:2] != ("100644", "blob"):
        raise PolicyError("expected regular nonexecutable blob")
    try:
        size = int(_git(repository, "cat-file", "-s", entry[2]))
    except ValueError as exc:
        raise PolicyError("invalid Git blob size") from exc
    if not 0 <= size <= MAX_BLOB:
        raise PolicyError("Git blob exceeds source-contract limit")
    data = _git(repository, "cat-file", "blob", entry[2])
    if len(data) != size:
        raise PolicyError("incomplete Git blob")
    return data


def _policy(repository, revision, path, document=None):
    if _git(repository, "cat-file", "-t", _oid(revision)).strip() != b"commit":
        raise PolicyError("policy revision must be a commit")
    tree = _tree(repository, revision)
    if document is None:
        if path not in tree:
            raise PolicyError("trusted policy is absent")
        raw = _blob(repository, tree[path])
    else:
        if not isinstance(document, bytes) or len(document) > MAX_BLOB:
            raise PolicyError("invalid external policy document")
        raw = document
    value = _json(raw)
    if (not isinstance(value, dict) or set(value) !=
            {"schema", "repository_id", "owner_id", "target_ref", "contracts"} or
            type(value["schema"]) is not int or value["schema"] != 1 or
            any(type(value[key]) is not int or value[key] <= 0 for key in ["repository_id", "owner_id"]) or
            not isinstance(value["target_ref"], str) or not value["target_ref"].startswith("refs/heads/") or
            not isinstance(value["contracts"], dict) or len(value["contracts"]) > 256):
        raise PolicyError("invalid trusted policy schema")
    for name, contract in value["contracts"].items():
        _path(name)
        if (not isinstance(contract, dict) or set(contract) != {"kind", "sha256"} or
                not isinstance(contract["kind"], str) or contract["kind"] not in {"text", "role"}):
            raise PolicyError("invalid source contract")
        _digest(contract["sha256"])
    return value, hashlib.sha256(raw).hexdigest(), tree


def _verifier(name, policy_path):
    return name == policy_path or name in VERIFIER_FILES or name.startswith(VERIFIER_PREFIXES)


def _inert(repository, name, entry, contract):
    if entry[:2] != ("100644", "blob"):
        return False
    raw = _blob(repository, entry)
    if hashlib.sha256(raw).hexdigest() != contract["sha256"]:
        return False
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        return False
    if "\0" in text or text.startswith("#!"):
        return False
    if contract["kind"] == "text":
        return name.endswith(".md") or name in {"LICENSE", ".agent-temper/LICENSE", ".agent-temper/SHA256SUMS"}
    if not name.startswith(".codex/agents/") or not name.endswith(".toml"):
        return False
    try:
        value = tomllib.loads(text)
    except ValueError:
        return False
    return (set(value) == ROLE_FIELDS and
            all(isinstance(value.get(key), str) and value[key].strip() for key in ROLE_FIELDS) and
            value["name"] in ROLES and value["name"] == Path(name).stem)


def inspect(repository, context, policy_revision, policy_path, *, policy_document=None):
    """Inspect immutable objects using a caller-admitted policy, without execution."""
    if os.name != "posix":
        raise PolicyError("offline Git reader requires POSIX process-group cleanup")
    repository = Path(repository)
    policy_path = _path(policy_path)
    _oid(policy_revision)
    if not isinstance(context, dict) or set(context) != CONTEXT_FIELDS:
        raise PolicyError("invalid context fields")
    policy, policy_digest, policy_tree = _policy(repository, policy_revision, policy_path, policy_document)
    for key in ["repository_id", "head_repository_id", "author_id"]:
        if type(context[key]) is not int:
            raise PolicyError("invalid provider numeric identity")
    if (context["event"] != "pull_request" or context["repository_id"] != policy["repository_id"] or
            context["head_repository_id"] != policy["repository_id"] or
            context["author_id"] != policy["owner_id"] or context["target_ref"] != policy["target_ref"]):
        raise PolicyError("event/repository/owner/target admission mismatch")
    for key in ["base", "head", "merge", "tree", "workflow_revision"]:
        _oid(context[key])
    _digest(context["toolchain_sha256"])
    if (not isinstance(context["executor_profile"], str) or not context["executor_profile"].strip() or
            not context["executor_profile"].isprintable() or len(context["executor_profile"]) > 128):
        raise PolicyError("invalid executor profile")
    if _git(repository, "rev-parse", "--is-shallow-repository").strip() != b"false":
        raise PolicyError("complete Git history is required")
    for key in ["base", "head", "merge", "workflow_revision"]:
        if _git(repository, "cat-file", "-t", context[key]).strip() != b"commit":
            raise PolicyError("context revision is not a commit")
    base, head, merge = (context[k] for k in ["base", "head", "merge"])
    _git(repository, "merge-base", "--is-ancestor", base, head)
    # Porcelain show can invoke configured signature programs. Read raw headers.
    headers = _git(repository, "cat-file", "commit", merge).split(b"\n\n", 1)[0]
    parents = [line[7:].decode("ascii") for line in headers.splitlines() if line.startswith(b"parent ")]
    head_tree = _git(repository, "rev-parse", head + "^{tree}").decode().strip()
    merge_tree = _git(repository, "rev-parse", merge + "^{tree}").decode().strip()
    if parents != [base, head] or head_tree != merge_tree or context["tree"] != merge_tree:
        raise PolicyError("current-base/head/composed-tree mismatch")
    before, after = _tree(repository, base), _tree(repository, merge)
    workflow_tree = _tree(repository, context["workflow_revision"])
    root = lambda tree: {name: entry for name, entry in tree.items() if _verifier(name, policy_path)}
    if root(workflow_tree) != root(policy_tree):
        raise PolicyError("workflow verifier root differs from admitted source")
    changes = {name: {"before": before.get(name), "after": after.get(name)}
               for name in sorted(before.keys() | after.keys()) if before.get(name) != after.get(name)}
    if not changes:
        raise PolicyError("empty change is not a source-only proof")
    route = "SOURCE_ONLY"
    reasons = []
    non_source_blobs = {entry[2] for name, entry in before.items()
                        if name not in policy["contracts"] or name.startswith(NATIVE_PREFIXES)}
    if root(after) != root(policy_tree):
        route = "POLICY_REVIEW"
        reasons.append("verifier_root_changed")
    for name, change in changes.items():
        contract = policy["contracts"].get(name)
        entry = change["after"]
        if _verifier(name, policy_path):
            route = "POLICY_REVIEW"
            reasons.append("policy_or_verifier_change")
        elif (name.startswith(NATIVE_PREFIXES) or entry is None or contract is None or
              entry[2] in non_source_blobs):
            if route != "POLICY_REVIEW":
                route = "FULL_REQUIRED"
            reasons.append("unadmitted_or_qualification_input")
        elif not _inert(repository, name, entry, contract):
            if contract["kind"] == "role":
                route = "POLICY_REVIEW"
            elif route != "POLICY_REVIEW":
                route = "FULL_REQUIRED"
            reasons.append("source_contract_not_satisfied")
    binding = {**context, "policy_revision": policy_revision, "policy_path": policy_path,
               "policy_sha256": policy_digest, "diff_sha256": hashlib.sha256(_json_bytes(changes)).hexdigest()}
    return {"schema": 1, "route": route, "binding": binding, "changes": changes,
            "reasons": sorted(set(reasons)), "enforcement": "UNWIRED", "authority": "NOT_ESTABLISHED"}


def evaluate(repository, context, policy_revision, policy_path, observations, admission=None):
    """Reinspect current immutable inputs; propagate fictional/externally supplied observations."""
    selected = inspect(repository, context, policy_revision, policy_path)
    binding = selected["binding"]
    result = {"schema": 1, "route": selected["route"], "binding": binding, "acceptance": "FAIL",
              "native": observations.get("native", "NOT_RUN") if isinstance(observations, dict) else "NOT_RUN",
              "enforcement": "UNWIRED", "authority": "NOT_ESTABLISHED"}
    def stop(reason):
        return {**result, "reason": reason}
    if (not isinstance(observations, dict) or set(observations) !=
            {"binding", "source", "title", "dco", "cleanup", "native"}):
        return stop("missing_or_unknown_observation")
    if _json_bytes(observations["binding"]) != _json_bytes(binding):
        return stop("stale_observation_binding")
    if any(observations[key] != "PASS" for key in ["source", "title", "dco", "cleanup"]):
        return stop("required_source_result_not_pass")
    if selected["route"] == "POLICY_REVIEW":
        return stop("policy_review_required")
    if selected["route"] == "SOURCE_ONLY":
        if observations["native"] != "NOT_RUN":
            return stop("unselected_native_execution")
        return {**result, "acceptance": "PASS", "reason": "native_outside_selected_source_scope"}
    if (not isinstance(admission, dict) or set(admission) !=
            {"binding", "native_allowed", "attempts_remaining", "unresolved_effects", "reference"} or
            _json_bytes(admission["binding"]) != _json_bytes(binding) or
            admission["native_allowed"] is not True or type(admission["attempts_remaining"]) is not int or
            admission["attempts_remaining"] <= 0 or admission["unresolved_effects"] is not False or
            not isinstance(admission["reference"], str) or not admission["reference"].strip()):
        return stop("native_admission_held")
    if observations["native"] != "PASS":
        return stop("required_native_result_not_pass")
    return {**result, "acceptance": "PASS", "reason": "required_current_results_pass"}


def verify_final_author(expected, actual, trailers):
    """Compare a separately established full author identity; discover no provider identity."""
    if (not isinstance(expected, str) or not isinstance(actual, str) or
            not re.fullmatch(r"[^<>\r\n]+ <[^<>\s]+>", expected) or
            expected.casefold() != actual.casefold() or not isinstance(trailers, list)):
        return False
    return any(isinstance(line, str) and line.casefold() == ("Signed-off-by: " + expected).casefold()
               for line in trailers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--context", required=True, type=Path)
    parser.add_argument("--policy-revision", required=True)
    parser.add_argument("--policy-path", required=True)
    parser.add_argument("--observations", type=Path)
    parser.add_argument("--admission", type=Path)
    args = parser.parse_args()
    def read(path):
        with path.open("rb") as stream:
            raw = stream.read(MAX_BLOB + 1)
        if len(raw) > MAX_BLOB:
            raise PolicyError("JSON input exceeds limit")
        return _json(raw)
    try:
        context = read(args.context)
        if args.admission and not args.observations:
            raise PolicyError("admission requires observations")
        result = (evaluate(args.repository, context, args.policy_revision, args.policy_path,
                           read(args.observations), read(args.admission) if args.admission else None)
                  if args.observations else
                  inspect(args.repository, context, args.policy_revision, args.policy_path))
    except (PolicyError, OSError) as exc:
        print(json.dumps({"error": str(exc), "enforcement": "UNWIRED", "authority": "NOT_ESTABLISHED"}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result.get("acceptance") == "FAIL" else 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
