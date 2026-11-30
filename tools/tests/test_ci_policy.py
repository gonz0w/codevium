# SPDX-License-Identifier: BSD-3-Clause
"""C01 behavioral fixtures: owned Git objects and fictional provider metadata."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("ci_policy", ROOT / "tools/ci_policy.py")
POLICY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(POLICY)
POLICY_PATH = ".ci/source-policy.json"
GUIDE = b"# Guide\nUpdated contributor instructions.\n"
ROLE = b'''name = "temper_workflow"
description = "Fictional bounded inspection"
developer_instructions = "Return fixture facts only."
model = "fixture-model"
model_reasoning_effort = "medium"
'''


class PolicyFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="c01-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
                        GIT_AUTHOR_NAME="C01 Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                        GIT_COMMITTER_NAME="C01 Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid")
        self.git("init", "-q")
        self.write("guide.md", b"# Guide\nOld contributor instructions.\n")
        self.write("app.go", b"package fixture\n")
        self.write(".github/workflows/repository.yml", b"name: Fixture\n")
        self.policy = {"schema": 1, "repository_id": 1, "owner_id": 200,
                       "target_ref": "refs/heads/main", "contracts": {
                           "guide.md": {"kind": "text", "sha256": self.sha(GUIDE)},
                           ".codex/agents/temper_workflow.toml": {
                               "kind": "role", "sha256": self.sha(ROLE)}}}
        self.base_policy()

    @staticmethod
    def sha(data):
        return hashlib.sha256(data).hexdigest()

    def git(self, *args, input=None):
        # These are fictional fixture commits, not contributor/hook bypasses.
        return subprocess.check_output(
            ["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + os.devnull, *args],
            cwd=self.repo, env=self.env, input=input).decode().strip()

    def write(self, name, data):
        p = self.repo / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "fixture\n\nSigned-off-by: C01 Fixture <fixture@example.invalid>")
        return self.git("rev-parse", "HEAD")

    def base_policy(self, raw=None):
        self.write(POLICY_PATH, raw if raw is not None else json.dumps(self.policy).encode() + b"\n")
        self.base = self.commit()

    def candidate(self, changes=None):
        for name, data in (changes if changes is not None else {"guide.md": GUIDE}).items():
            if data is None:
                (self.repo / name).unlink()
            else:
                self.write(name, data)
        head = self.commit()
        tree = self.git("rev-parse", head + "^{tree}")
        merge = self.git("commit-tree", tree, "-p", self.base, "-p", head, input=b"fixture merge\n")
        self.context = {"event": "pull_request", "repository_id": 1, "head_repository_id": 1,
                        "author_id": 200, "target_ref": "refs/heads/main", "base": self.base,
                        "head": head, "merge": merge, "tree": tree, "workflow_revision": self.base,
                        "toolchain_sha256": "a" * 64, "executor_profile": "fictional-offline-host"}
        return self.inspect()

    def inspect(self):
        return POLICY.inspect(self.repo, self.context, self.base, POLICY_PATH)

    def observations(self, selection, native="NOT_RUN"):
        return {"binding": copy.deepcopy(selection["binding"]), "source": "PASS", "title": "PASS",
                "dco": "PASS", "cleanup": "PASS", "native": native}

    def evaluate(self, observations, admission=None):
        return POLICY.evaluate(self.repo, self.context, self.base, POLICY_PATH, observations, admission)

    def test_reviewed_text_is_source_only_and_does_not_execute_native(self):
        result = self.candidate()
        self.assertEqual(result["route"], "SOURCE_ONLY")
        self.assertEqual(result["enforcement"], "UNWIRED")
        decision = self.evaluate(self.observations(result))
        self.assertEqual(decision["acceptance"], "PASS")
        self.assertEqual(decision["native"], "NOT_RUN")
        self.assertEqual(decision["authority"], "NOT_ESTABLISHED")

    def test_unknown_and_product_inputs_retain_full_route(self):
        for name in ["app.go", "docs/new.md", "docs/implementation/result.json"]:
            with self.subTest(name=name):
                result = self.candidate({name: b"changed\n"})
                self.assertEqual(result["route"], "FULL_REQUIRED")
                self.git("reset", "--hard", self.base)

    def test_unreviewed_same_path_bytes_do_not_inherit_source_contract(self):
        result = self.candidate({"guide.md": b"#!/bin/sh\nexit 0\n"})
        self.assertEqual(result["route"], "FULL_REQUIRED")

    def test_binary_even_with_admitted_digest_cannot_be_text(self):
        data = b"\x00payload\n"
        self.policy["contracts"]["guide.md"]["sha256"] = self.sha(data)
        self.base_policy()
        self.assertEqual(self.candidate({"guide.md": data})["route"], "FULL_REQUIRED")

    def test_product_rename_to_reviewed_doc_still_requires_full(self):
        result = self.candidate({"app.go": None, "guide.md": GUIDE})
        self.assertEqual(result["route"], "FULL_REQUIRED")

    def test_deleted_source_file_is_conservative(self):
        self.assertEqual(self.candidate({"guide.md": None})["route"], "FULL_REQUIRED")

    def test_mode_flip_and_symlink_are_not_source_only(self):
        self.write("guide.md", GUIDE)
        (self.repo / "guide.md").chmod(0o755)
        self.assertEqual(self.candidate({})["route"], "FULL_REQUIRED")
        self.git("reset", "--hard", self.base)
        (self.repo / "guide.md").unlink()
        (self.repo / "guide.md").symlink_to("app.go")
        self.assertEqual(self.candidate({})["route"], "FULL_REQUIRED")

    def test_workflow_and_policy_changes_cannot_exempt_themselves(self):
        for name in [".github/workflows/repository.yml", POLICY_PATH, "tools/new-check.py"]:
            with self.subTest(name=name):
                result = self.candidate({name: b"self-authorized docs\n"})
                self.assertEqual(result["route"], "POLICY_REVIEW")
                self.assertEqual(self.evaluate(self.observations(result))["acceptance"], "FAIL")
                self.git("reset", "--hard", self.base)

    def test_wrong_repo_actor_and_event_are_rejected(self):
        self.candidate()
        for key, value in [("repository_id", 101), ("head_repository_id", 101), ("author_id", 201),
                           ("repository_id", True), ("event", "workflow_dispatch"),
                           ("target_ref", "refs/heads/other")]:
            with self.subTest(key=key, value=value):
                changed = copy.deepcopy(self.context)
                changed[key] = value
                with self.assertRaises(POLICY.PolicyError):
                    POLICY.inspect(self.repo, changed, self.base, POLICY_PATH)

    def test_missing_commit_and_shallow_history_fail_closed(self):
        self.candidate()
        self.context["base"] = "f" * 40
        with self.assertRaises(POLICY.PolicyError):
            self.inspect()
        self.context["base"] = self.base
        (self.repo / ".git/shallow").write_text(self.base + "\n")
        with self.assertRaises(POLICY.PolicyError):
            self.inspect()

    def test_forged_merge_tree_is_rejected(self):
        self.candidate()
        self.context["merge"] = self.git("commit-tree", self.git("rev-parse", self.base + "^{tree}"),
                                         "-p", self.base, "-p", self.context["head"], input=b"wrong tree\n")
        self.context["tree"] = self.git("rev-parse", self.base + "^{tree}")
        with self.assertRaises(POLICY.PolicyError):
            self.inspect()

    def test_duplicate_key_policy_and_unknown_fields_are_rejected(self):
        self.base_policy(b'{"schema":1,"schema":1}\n')
        with self.assertRaises(POLICY.PolicyError):
            self.candidate()

    def test_unknown_policy_field_is_rejected(self):
        self.policy["allow_native_skip"] = True
        self.base_policy()
        with self.assertRaises(POLICY.PolicyError):
            self.candidate()

    def test_policy_revision_must_be_a_commit_not_just_an_addressable_tree(self):
        self.candidate()
        tree = self.git("rev-parse", self.base + "^{tree}")
        with self.assertRaises(POLICY.PolicyError):
            POLICY.inspect(self.repo, self.context, tree, POLICY_PATH)

    def test_malformed_contract_kind_fails_as_a_policy_input(self):
        self.policy["contracts"]["guide.md"]["kind"] = []
        self.base_policy()
        with self.assertRaises(POLICY.PolicyError):
            self.candidate()

    def test_invalid_unicode_path_fails_as_a_policy_input(self):
        self.policy["contracts"] = {"\ud800.md": {"kind": "text", "sha256": self.sha(GUIDE)}}
        self.base_policy()
        with self.assertRaises(POLICY.PolicyError):
            self.candidate()

    def test_literal_product_copy_is_not_a_document_exemption(self):
        native = (self.repo / "app.go").read_bytes()
        self.policy["contracts"]["guide.md"]["sha256"] = self.sha(native)
        self.base_policy()
        self.assertEqual(self.candidate({"guide.md": native})["route"], "FULL_REQUIRED")

    def test_new_unselected_role_is_not_admitted_by_an_exact_digest(self):
        key = ".codex/agents/unselected.toml"
        raw = ROLE.replace(b'temper_workflow', b'unselected')
        self.policy["contracts"][key] = {"kind": "role", "sha256": self.sha(raw)}
        self.base_policy()
        self.assertEqual(self.candidate({key: raw})["route"], "POLICY_REVIEW")

    def test_role_contract_rejects_extra_tools_even_with_matching_digest(self):
        bad = ROLE + b'\n[tools]\nshell = true\n'
        key = ".codex/agents/temper_workflow.toml"
        self.policy["contracts"][key]["sha256"] = self.sha(bad)
        self.base_policy()
        self.assertEqual(self.candidate({key: bad})["route"], "POLICY_REVIEW")

    def test_reviewed_role_is_inert_source(self):
        self.assertEqual(self.candidate({".codex/agents/temper_workflow.toml": ROLE})["route"], "SOURCE_ONLY")

    def test_role_contract_rejects_non_string_name_without_crashing(self):
        key = ".codex/agents/temper_workflow.toml"
        for value in [b'["temper_workflow"]', b'{ value = "temper_workflow" }']:
            with self.subTest(value=value):
                bad = ROLE.replace(b'name = "temper_workflow"', b'name = ' + value)
                self.policy["contracts"][key]["sha256"] = self.sha(bad)
                self.base_policy()
                self.assertEqual(self.candidate({key: bad})["route"], "POLICY_REVIEW")
                self.git("reset", "--hard", self.base)

    def test_stale_and_boolean_numeric_bindings_are_rejected(self):
        result = self.candidate()
        for key, value in [("head", "f" * 40), ("repository_id", True), ("policy_revision", "f" * 40),
                           ("diff_sha256", "f" * 64), ("executor_profile", "different-host")]:
            with self.subTest(key=key):
                observed = self.observations(result)
                observed["binding"][key] = value
                self.assertEqual(self.evaluate(observed)["acceptance"], "FAIL")

    def test_every_required_failure_or_omission_blocks_acceptance(self):
        result = self.candidate()
        for check in ["source", "title", "dco", "cleanup"]:
            for value in ["FAIL", "SKIPPED", "NEUTRAL", "CANCELLED", "NOT_RUN", "UNSUPPORTED", None]:
                with self.subTest(check=check, value=value):
                    observed = self.observations(result)
                    if value is None:
                        del observed[check]
                    else:
                        observed[check] = value
                    self.assertEqual(self.evaluate(observed)["acceptance"], "FAIL")

    def test_full_route_requires_bound_admission_and_actual_native_pass(self):
        result = self.candidate({"app.go": b"package changed\n"})
        observed = self.observations(result, native="PASS")
        self.assertEqual(self.evaluate(observed)["acceptance"], "FAIL")
        admission = {"binding": result["binding"], "native_allowed": True, "attempts_remaining": 1,
                     "unresolved_effects": False, "reference": "fictional-standing-admission"}
        self.assertEqual(self.evaluate(observed, admission)["acceptance"], "PASS")
        for status in ["NOT_RUN", "UNSUPPORTED", "SKIPPED", "FAIL"]:
            observed["native"] = status
            self.assertEqual(self.evaluate(observed, admission)["acceptance"], "FAIL")

    def test_stale_admission_budget_and_uncertain_effects_remain_blockers(self):
        result = self.candidate({"app.go": b"package changed\n"})
        observed = self.observations(result, native="PASS")
        good = {"binding": result["binding"], "native_allowed": True, "attempts_remaining": 1,
                "unresolved_effects": False, "reference": "fictional-standing-admission"}
        for key, value in [("binding", {}), ("attempts_remaining", 0), ("attempts_remaining", True),
                           ("unresolved_effects", True), ("native_allowed", False), ("reference", "")]:
            with self.subTest(key=key):
                admission = copy.deepcopy(good)
                admission[key] = value
                self.assertEqual(self.evaluate(observed, admission)["acceptance"], "FAIL")

    def test_source_route_does_not_accept_unselected_native_execution(self):
        result = self.candidate()
        self.assertEqual(self.evaluate(self.observations(result, native="PASS"))["acceptance"], "FAIL")

    def test_candidate_text_and_local_git_drivers_are_never_executed(self):
        marker = self.repo / "UNEXPECTED"
        self.candidate()
        self.git("config", "core.fsmonitor", "touch " + str(marker))
        result = self.inspect()
        self.assertEqual(result["route"], "SOURCE_ONLY")
        self.assertFalse(marker.exists())

    def test_dirty_worktree_does_not_replace_immutable_candidate_bytes(self):
        result = self.candidate()
        self.write("app.go", b"unstaged product edit\n")
        self.assertEqual(self.inspect()["binding"], result["binding"])

    def test_git_metadata_does_not_invoke_configured_signature_program(self):
        self.candidate()
        marker = self.repo / "UNEXPECTED-SIGNATURE-PROGRAM"
        program = self.repo / ".git/fixture-gpg"
        program.write_text("#!/bin/sh\ntouch " + str(marker) + "\nexit 1\n")
        program.chmod(0o755)
        self.git("config", "log.showSignature", "true")
        self.git("config", "gpg.program", str(program))
        raw = subprocess.check_output(["git", "cat-file", "commit", self.context["merge"]],
                                      cwd=self.repo, env=self.env)
        header, body = raw.split(b"\n\n", 1)
        signed = header + b"\ngpgsig -----BEGIN PGP SIGNATURE-----\n fixture\n -----END PGP SIGNATURE-----\n\n" + body
        self.context["merge"] = self.git("hash-object", "-w", "-t", "commit", "--stdin", input=signed)
        # If inspection rejects the object, it must still avoid configured programs.
        try:
            self.inspect()
        except POLICY.PolicyError:
            pass
        self.assertFalse(marker.exists())

    def test_oversized_reviewed_blob_stops_before_source_acceptance(self):
        data = b"x" * (POLICY.MAX_BLOB + 1)
        self.policy["contracts"]["guide.md"]["sha256"] = self.sha(data)
        self.base_policy()
        with self.assertRaises(POLICY.PolicyError):
            self.candidate({"guide.md": data})

    def test_replace_refs_cannot_rewrite_observed_immutable_identity(self):
        selected = self.candidate()
        replacement = self.git("commit-tree", self.git("rev-parse", self.base + "^{tree}"),
                               "-p", self.base, input=b"fictional replacement\n")
        self.git("replace", self.context["head"], replacement)
        self.assertEqual(self.inspect()["binding"], selected["binding"])

    def test_cli_stays_unwired_and_rejects_duplicate_context(self):
        self.candidate()
        context = self.repo / "context.json"
        context.write_text(json.dumps(self.context))
        args = [sys.executable, str(ROOT / "tools/ci_policy.py"), "--repository", str(self.repo),
                "--context", str(context), "--policy-revision", self.base, "--policy-path", POLICY_PATH]
        result = subprocess.run(args, env=self.env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["enforcement"], "UNWIRED")
        self.assertEqual(json.loads(result.stdout)["authority"], "NOT_ESTABLISHED")
        context.write_text('{"event":"pull_request","event":"pull_request"}')
        result = subprocess.run(args, env=self.env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 2)
        self.assertIn("error", json.loads(result.stdout))


class ReaderLimits(unittest.TestCase):
    def test_output_limit_and_deadline_stop_and_reap_owned_child(self):
        original = subprocess.Popen
        with tempfile.TemporaryDirectory(prefix="c01-reader-") as temporary:
            root = Path(temporary)
            fake = root / "git"
            for program, message in [
                    ("import sys\nsys.stdout.buffer.write(b'x' * (3 * 1024 * 1024))\n", "output limit"),
                    ("import time\ntime.sleep(30)\n", "deadline")]:
                fake.write_text("#!" + sys.executable + "\n" + program)
                fake.chmod(0o755)
                children = []

                def spawn(*args, **kwargs):
                    child = original(*args, **kwargs)
                    children.append(child)
                    return child

                with mock.patch.dict(os.environ, {"PATH": str(root)}), \
                        mock.patch.object(POLICY.subprocess, "Popen", spawn):
                    with self.assertRaisesRegex(POLICY.PolicyError, message):
                        POLICY._git(root, "version")
                self.assertEqual(len(children), 1)
                self.assertIsNotNone(children[0].poll())
                self.assertTrue(children[0].stdout.closed)


class FinalAuthor(unittest.TestCase):
    def test_exact_full_identity_and_trailer_are_required(self):
        identity = "C01 Fixture <fixture@example.invalid>"
        self.assertTrue(POLICY.verify_final_author(identity, identity.lower(), ["Signed-off-by: " + identity]))
        for expected, actual, trailers in [
                (None, identity, ["Signed-off-by: " + identity]),
                (identity, "Changed Name <fixture@example.invalid>", ["Signed-off-by: " + identity]),
                (identity, "C01 Fixture <other@example.invalid>", ["Signed-off-by: " + identity]),
                (identity, identity, []), (identity, identity, ["Signed-off-by: Other <other@example.invalid>"])]:
            with self.subTest(actual=actual):
                self.assertFalse(POLICY.verify_final_author(expected, actual, trailers))


if __name__ == "__main__":
    unittest.main()
