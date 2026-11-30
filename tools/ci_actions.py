#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""C01 source-only Actions adapter; native admission remains held."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import signal
import stat
import subprocess
import sys
import time


SPEC = importlib.util.spec_from_file_location("c01_policy", Path(__file__).with_name("ci_policy.py"))
POLICY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(POLICY)
FIELDS = {"schema", "repository_id", "owner_id", "trusted_revision", "expires_at",
          "toolchain_sha256", "executor_profile", "policy", "native_hold", "bootstrap"}
POLICY_PATH = ".ci/source-policy.json"
TITLE = re.compile(r"^(feat|fix|docs|test|refactor|perf|build|ci|chore|revert)(\([a-z0-9._/-]+\))?!?: .{3,100}$")


def load_dossier(path, repository):
    """Read the operator-owned admission; never accept a checkout file or link."""
    path, repository = Path(path), Path(repository).resolve()
    if not path.is_absolute() or path.is_symlink() or path.resolve().is_relative_to(repository):
        raise ValueError("dossier must be an external regular file")
    info, parent = path.stat(), path.parent.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or
            parent.st_uid != os.getuid() or parent.st_mode & 0o077 or info.st_size > POLICY.MAX_BLOB):
        raise ValueError("dossier and parent must be owner-only and size-bounded")
    return POLICY._json(path.read_bytes())


def clean(repository):
    POLICY._git(repository, "diff", "--exit-code", "--no-ext-diff", "--no-textconv", "HEAD", "--")
    if POLICY._git(repository, "ls-files", "--others", "--exclude-standard"):
        raise ValueError("untracked checkout input")


def prepare(repository, event, environment, dossier, toolchain, now, mode="standing"):
    """Bind Actions metadata and an independently admitted runner dossier."""
    if (mode not in {"standing", "bootstrap"} or not isinstance(dossier, dict) or set(dossier) != FIELDS or
            type(dossier["schema"]) is not int or dossier["schema"] != 1 or
            any(type(dossier[k]) is not int or dossier[k] <= 0 for k in ["repository_id", "owner_id"]) or
            type(dossier["expires_at"]) is not int or not now < dossier["expires_at"] <= now + 86400 or
            not isinstance(dossier["native_hold"], str) or not dossier["native_hold"].strip()):
        raise ValueError("missing, stale or unsupported source admission")
    if environment.get("GITHUB_EVENT_NAME") != "pull_request":
        raise ValueError("non-PR execution is held; no native/observer budget renewed")
    try:
        pr, repo = event["pull_request"], event["repository"]
        number = event["number"]
        if (type(number) is not int or number <= 0 or pr["number"] != number or pr["state"] != "open" or
                type(repo["id"]) is not int or repo["id"] != dossier["repository_id"] or
                type(repo["owner"]["id"]) is not int or repo["owner"]["id"] != dossier["owner_id"] or
                type(pr["base"]["repo"]["id"]) is not int or
                pr["base"]["repo"]["id"] != dossier["repository_id"] or
                environment.get("GITHUB_REPOSITORY_ID") != str(dossier["repository_id"]) or
                environment.get("GITHUB_REPOSITORY_OWNER_ID") != str(dossier["owner_id"]) or
                environment.get("RUNNER_NAME") != dossier["executor_profile"] or
                environment.get("GITHUB_REF") != f"refs/pull/{number}/merge" or
                not isinstance(pr["title"], str)):
            raise ValueError("provider context mismatch")
        context = {"event": "pull_request", "repository_id": repo["id"],
                   "head_repository_id": pr["head"]["repo"]["id"], "author_id": pr["user"]["id"],
                   "target_ref": "refs/heads/" + pr["base"]["ref"], "base": pr["base"]["sha"],
                   "head": pr["head"]["sha"], "merge": environment["GITHUB_SHA"],
                   "workflow_revision": environment["GITHUB_WORKFLOW_SHA"],
                   "toolchain_sha256": toolchain, "executor_profile": dossier["executor_profile"]}
    except (KeyError, TypeError) as exc:
        raise ValueError("incomplete provider metadata") from exc
    POLICY._digest(toolchain)
    if toolchain != dossier["toolchain_sha256"]:
        raise ValueError("unadmitted actual toolchain")
    clean(repository)
    if POLICY._git(repository, "rev-parse", "HEAD").decode().strip() != context["merge"]:
        raise ValueError("checkout differs from Actions merge identity")
    context["tree"] = POLICY._git(repository, "rev-parse", context["merge"] + "^{tree}").decode().strip()
    selected = POLICY.inspect(repository, context, dossier["trusted_revision"], POLICY_PATH,
                              policy_document=POLICY._json_bytes(dossier["policy"]))
    bootstrap = dossier["bootstrap"]
    if bootstrap is not None and (not isinstance(bootstrap, dict) or set(bootstrap) !=
                                  {"pr_number", "base", "head", "tree", "patch_sha256"}):
        raise ValueError("invalid bootstrap scope")
    if mode == "bootstrap":
        patch = POLICY._git(repository, "diff", "--binary", "--no-ext-diff", "--no-textconv",
                            context["base"], context["head"])
        expected = {k: context[k] for k in ["base", "head", "tree"]}
        expected["pr_number"] = number
        expected["patch_sha256"] = hashlib.sha256(patch).hexdigest()
        if bootstrap != expected:
            raise ValueError("bootstrap is absent or differs from exact reviewed source")
    return {**selected, "mode": mode, "title": pr["title"], "native_hold": dossier["native_hold"],
            "dossier_sha256": hashlib.sha256(POLICY._json_bytes(dossier)).hexdigest()}


def run_checks(selection, runner, unchanged):
    """Run actual source commands; a stronger route cannot borrow a native PASS."""
    result = {"schema": 1, "kind": "BOOTSTRAP_SOURCE_ONLY" if selection["mode"] == "bootstrap" else "STANDING",
              "route": selection["route"], "binding": selection["binding"],
              "dossier_sha256": selection["dossier_sha256"], "source": "NOT_RUN", "native": "NOT_RUN",
              "native_admission": "HELD", "hold_reference": selection["native_hold"],
              "acceptance": "FAIL", "commands": [], "enforcement": "ACTIONS_ADAPTER_CANDIDATE"}
    if selection["route"] == "POLICY_REVIEW" and selection["mode"] != "bootstrap":
        return {**result, "reason": "separate_policy_transition_required"}
    if TITLE.fullmatch(selection["title"]) is None:
        return {**result, "reason": "title_failed"}
    binding = selection["binding"]
    commands = [["make", "check", "lint", "secrets"],
                [".tools/venv/bin/python3", "-m", "unittest", "discover", "-s", "tools/tests", "-p", "test_ci_*.py", "-v"],
                [".tools/venv/bin/python3", "-m", "unittest", "discover", "-s", "tools/tests", "-p", "test_foundation.py", "-v"],
                [".tools/venv/bin/python3", "-m", "unittest", "discover", "-s", "tools/tests", "-p", "test_observer_diagnostics.py", "-v"],
                ["python3", "tools/check-dco.py", binding["base"], binding["head"]]]
    for command in commands:
        observation = runner(command)
        result["commands"].append({"command": command, "observation": observation})
        if observation != {"status": "PASS", "cleanup": "PASS"}:
            return {**result, "source": "FAIL", "reason": "required_source_command_failed"}
    if not unchanged():
        return {**result, "source": "FAIL", "reason": "inputs_changed_during_checks"}
    result["source"] = "PASS"
    if selection["route"] != "SOURCE_ONLY" and selection["mode"] != "bootstrap":
        return {**result, "reason": "full_native_qualification_still_required"}
    return {**result, "acceptance": "PASS", "reason": "bootstrap_source_boundary_only" if
            selection["mode"] == "bootstrap" else "admitted_source_scope_only"}


def toolchain(repository):
    """Validate existing tools only; no install, package resolution or network."""
    root = Path(repository)
    version = (root / ".python-version").read_text().strip()
    if (platform.system(), platform.machine(), platform.python_version()) != ("Darwin", "arm64", version):
        raise ValueError("unadmitted runner/Python profile")
    import yaml
    if yaml.__version__ != "6.0.3":
        raise ValueError("existing pinned PyYAML unavailable")
    inputs = {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
              for name in [".python-version", "tools/pins.json", "tools/requirements-ci.txt"]}
    pins = POLICY._json((root / "tools/pins.json").read_bytes())
    for name, pin in pins.items():
        binary = root / ".tools/bin" / name
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        if ((binary.parent / (name + ".sha256")).read_text().strip() != digest or
                (binary.parent / (name + ".artifact")).read_text().strip() != pin["artifacts"]["darwin_arm64"]["sha256"]):
            raise ValueError("existing pinned tool unavailable or changed")
        inputs[name] = digest
    return hashlib.sha256(POLICY._json_bytes({"inputs": inputs, "python": version, "yaml": yaml.__version__})).hexdigest()


def command_runner(repository, command):
    """Bound only this source command group; interrupted cleanup stays unknown."""
    process = subprocess.Popen(command, cwd=repository, start_new_session=True)
    try:
        code = process.wait(timeout=240)
        return {"status": "PASS" if code == 0 else "FAIL", "cleanup": "PASS"}
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=3)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            pass
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=3)
        return {"status": "FAIL", "cleanup": "UNKNOWN"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["standing", "bootstrap"], required=True)
    parser.add_argument("--dossier", type=Path, required=True)
    args = parser.parse_args()
    repository = Path.cwd()
    result = {"acceptance": "FAIL", "source": "NOT_RUN", "native": "NOT_RUN",
              "enforcement": "ACTIONS_ADAPTER_CANDIDATE"}
    try:
        raw = Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()
        if len(raw) > POLICY.MAX_BLOB:
            raise ValueError("event exceeds bound")
        event = POLICY._json(raw)
        def select():
            return prepare(repository, event, os.environ, load_dossier(args.dossier, repository),
                           toolchain(repository), int(time.time()), args.mode)
        selection = select()
        result = run_checks(selection, lambda command: command_runner(repository, command),
                            lambda: POLICY._json_bytes(select()) == POLICY._json_bytes(selection))
    except (ValueError, OSError, KeyError, ImportError) as exc:
        result["reason"] = str(exc)
    rendered = json.dumps(result, indent=2, sort_keys=True)
    print(rendered)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as summary:
            summary.write("\nC01 source/native observation\n\n```json\n" + rendered + "\n```\n")
    return 0 if result["acceptance"] == "PASS" else 1


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
