# SPDX-License-Identifier: BSD-3-Clause
"""Offline Actions/dossier fixtures; no provider, native or live control calls."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import test_ci_policy as fixtures


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("ci_actions", ROOT / "tools/ci_actions.py")
ACTIONS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ACTIONS)
NOW = 1794096000


class ActionsFixture(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.PolicyFixture(methodName="runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.candidate()
        self.repo = self.fixture.repo
        ctx = self.fixture.context
        self.fixture.git("checkout", "--detach", "-q", ctx["merge"])
        self.event = {"number": 7, "repository": {"id": 1, "owner": {"id": 200}},
                      "pull_request": {"state": "open", "number": 7, "title": "docs: update guide",
                                       "user": {"id": 200}, "head": {"sha": ctx["head"], "repo": {"id": 1}},
                                       "base": {"sha": ctx["base"], "ref": "main", "repo": {"id": 1}}}}
        self.env = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_REPOSITORY_ID": "1",
                    "GITHUB_REPOSITORY_OWNER_ID": "200", "GITHUB_SHA": ctx["merge"],
                    "GITHUB_REF": "refs/pull/7/merge", "GITHUB_WORKFLOW_SHA": ctx["workflow_revision"],
                    "RUNNER_NAME": ctx["executor_profile"]}
        self.dossier = {"schema": 1, "repository_id": 1, "owner_id": 200,
                        "trusted_revision": ctx["base"], "expires_at": NOW + 3600,
                        "toolchain_sha256": ctx["toolchain_sha256"],
                        "executor_profile": ctx["executor_profile"], "policy": self.fixture.policy,
                        "native_hold": "fictional unresolved native hold", "bootstrap": None}

    def prepare(self, mode="standing"):
        return ACTIONS.prepare(self.repo, self.event, self.env, self.dossier, "a" * 64, NOW, mode)

    @staticmethod
    def passed(command):
        return {"status": "PASS", "cleanup": "PASS"}

    def test_source_candidate_uses_external_dossier_without_committed_policy_edit(self):
        # Change the admitted post-image without changing any committed policy bytes.
        selected = self.prepare()
        self.assertEqual(selected["route"], "SOURCE_ONLY")
        result = ACTIONS.run_checks(selected, self.passed, lambda: True)
        self.assertEqual(result["acceptance"], "PASS")
        self.assertEqual(result["native"], "NOT_RUN")

    def test_new_external_postimage_does_not_require_editing_candidate_policy(self):
        self.fixture.git("checkout", "-q", self.fixture.context["head"])
        revised = fixtures.GUIDE + b"Another reviewed sentence.\n"
        self.fixture.candidate({"guide.md": revised})
        ctx = self.fixture.context
        self.fixture.git("checkout", "--detach", "-q", ctx["merge"])
        self.dossier["policy"] = copy.deepcopy(self.fixture.policy)
        self.dossier["policy"]["contracts"]["guide.md"]["sha256"] = self.fixture.sha(revised)
        self.event["pull_request"]["head"]["sha"] = ctx["head"]
        self.env["GITHUB_SHA"] = ctx["merge"]
        self.assertEqual(self.prepare()["route"], "SOURCE_ONLY")
        self.assertEqual(self.fixture.git("show", ctx["head"] + ":" + fixtures.POLICY_PATH),
                         json.dumps(self.fixture.policy))

    def test_expired_missing_unknown_or_boolean_admission_is_rejected(self):
        for key, value in [("expires_at", NOW), ("expires_at", True), ("schema", True),
                           ("native_hold", ""), ("repository_id", True), ("extra", "authority")]:
            with self.subTest(key=key):
                saved = copy.deepcopy(self.dossier)
                self.dossier[key] = value
                with self.assertRaises(ValueError):
                    self.prepare()
                self.dossier = saved
        del self.dossier["policy"]
        with self.assertRaises(ValueError):
            self.prepare()

    def test_wrong_provider_actor_repo_target_and_merge_are_rejected(self):
        for field, value in [("GITHUB_EVENT_NAME", "push"), ("GITHUB_REPOSITORY_ID", "2"),
                             ("GITHUB_REPOSITORY_OWNER_ID", "201"),
                             ("RUNNER_NAME", "unselected-executor"),
                             ("GITHUB_REF", "refs/pull/8/merge"), ("GITHUB_SHA", "f" * 40)]:
            with self.subTest(field=field):
                saved = self.env.copy()
                self.env[field] = value
                with self.assertRaises(ValueError):
                    self.prepare()
                self.env = saved
        self.event["pull_request"]["user"]["id"] = 201
        with self.assertRaises(ValueError):
            self.prepare()

    def test_boolean_base_repository_id_does_not_match_numeric_identity(self):
        self.event["pull_request"]["base"]["repo"]["id"] = True
        with self.assertRaises(ValueError):
            self.prepare()

    def test_toolchain_mismatch_is_not_a_native_or_source_pass(self):
        with self.assertRaises(ValueError):
            ACTIONS.prepare(self.repo, self.event, self.env, self.dossier, "b" * 64, NOW)

    def test_dirty_or_different_checkout_cannot_borrow_binding(self):
        self.fixture.write("guide.md", b"uncommitted\n")
        with self.assertRaises(ValueError):
            self.prepare()

    def test_untracked_candidate_helper_is_rejected(self):
        self.fixture.write("tools/untracked.py", b"raise RuntimeError('not admitted')\n")
        with self.assertRaises(ValueError):
            self.prepare()

    def test_every_source_command_failure_or_unknown_cleanup_fails_aggregate(self):
        selected = self.prepare()
        for outcome in ["FAIL", "SKIPPED", "NEUTRAL", "CANCELLED", "NOT_RUN"]:
            with self.subTest(outcome=outcome):
                self.assertEqual(ACTIONS.run_checks(selected, lambda _: {"status": outcome, "cleanup": "PASS"},
                                                   lambda: True)["acceptance"], "FAIL")
        self.assertEqual(ACTIONS.run_checks(selected, lambda _: {"status": "PASS", "cleanup": "UNKNOWN"},
                                           lambda: True)["acceptance"], "FAIL")

    def test_post_check_source_drift_is_not_accepted(self):
        self.assertEqual(ACTIONS.run_checks(self.prepare(), self.passed, lambda: False)["acceptance"], "FAIL")

    def test_full_route_runs_only_source_commands_and_retains_native_hold(self):
        self.fixture.git("checkout", "-q", self.fixture.context["head"])
        self.fixture.candidate({"app.go": b"package changed\n"})
        ctx = self.fixture.context
        self.fixture.git("checkout", "--detach", "-q", ctx["merge"])
        self.event["pull_request"]["head"]["sha"] = ctx["head"]
        self.env["GITHUB_SHA"] = ctx["merge"]
        selected = self.prepare()
        self.assertEqual(selected["route"], "FULL_REQUIRED")
        commands = []
        result = ACTIONS.run_checks(selected, lambda c: commands.append(c) or self.passed(c), lambda: True)
        self.assertEqual(result["acceptance"], "FAIL")
        self.assertEqual(result["native"], "NOT_RUN")
        self.assertTrue(commands)
        self.assertFalse(any("verify" in c or "product" in c or "research" in c for c in commands))
        tests = [command for command in commands if "unittest" in command]
        self.assertTrue(all("-p" in command for command in tests))
        self.assertEqual({command[command.index("-p") + 1] for command in tests},
                         {"test_ci_*.py", "test_foundation.py", "test_observer_diagnostics.py"})

    def test_title_failure_cannot_be_hidden_by_source_pass(self):
        self.event["pull_request"]["title"] = "unstructured title"
        self.assertEqual(ACTIONS.run_checks(self.prepare(), self.passed, lambda: True)["acceptance"], "FAIL")

    def test_policy_review_is_not_an_ordinary_source_acceptance(self):
        selected = self.prepare()
        selected["route"] = "POLICY_REVIEW"
        calls = []
        result = ACTIONS.run_checks(selected, lambda c: calls.append(c) or self.passed(c), lambda: True)
        self.assertEqual(result["acceptance"], "FAIL")
        self.assertEqual(calls, [])

    def test_bootstrap_requires_exact_base_head_tree_patch_and_separate_mode(self):
        with self.assertRaises(ValueError):
            self.prepare("bootstrap")

        ctx = self.fixture.context
        patch = fixtures.POLICY._git(self.repo, "diff", "--binary", "--no-ext-diff", "--no-textconv",
                                    ctx["base"], ctx["head"])
        self.dossier["bootstrap"] = {"pr_number": 7, "base": ctx["base"], "head": ctx["head"], "tree": ctx["tree"],
                                      "patch_sha256": self.fixture.sha(patch)}
        selected = self.prepare("bootstrap")
        result = ACTIONS.run_checks(selected, self.passed, lambda: True)
        self.assertEqual(result["kind"], "BOOTSTRAP_SOURCE_ONLY")
        self.assertEqual(result["native"], "NOT_RUN")
        self.assertEqual(result["acceptance"], "PASS")
        self.dossier["bootstrap"]["pr_number"] = 8
        with self.assertRaises(ValueError):
            self.prepare("bootstrap")
        self.dossier["bootstrap"]["pr_number"] = 7
        self.dossier["bootstrap"]["head"] = "f" * 40
        with self.assertRaises(ValueError):
            self.prepare("bootstrap")


    def test_actual_verifier_change_requires_exact_bootstrap_and_not_standing_gate(self):
        self.fixture.git("checkout", "-q", self.fixture.context["head"])
        self.fixture.candidate({"tools/new-check.py": b"# reviewed fictional helper\n"})
        ctx = self.fixture.context
        self.fixture.git("checkout", "--detach", "-q", ctx["merge"])
        self.event["pull_request"]["head"]["sha"] = ctx["head"]
        self.env.update(GITHUB_SHA=ctx["merge"], GITHUB_WORKFLOW_SHA=ctx["merge"])
        self.dossier["trusted_revision"] = ctx["head"]
        patch = fixtures.POLICY._git(self.repo, "diff", "--binary", "--no-ext-diff", "--no-textconv",
                                    ctx["base"], ctx["head"])
        self.dossier["bootstrap"] = {"pr_number": 7, "base": ctx["base"], "head": ctx["head"], "tree": ctx["tree"],
                                      "patch_sha256": self.fixture.sha(patch)}
        selected = self.prepare()
        self.assertEqual(selected["route"], "POLICY_REVIEW")
        self.assertEqual(ACTIONS.run_checks(selected, self.passed, lambda: True)["acceptance"], "FAIL")
        result = ACTIONS.run_checks(self.prepare("bootstrap"), self.passed, lambda: True)
        self.assertEqual(result["kind"], "BOOTSTRAP_SOURCE_ONLY")
        self.assertEqual(result["acceptance"], "PASS")

    def test_seed_accepts_only_exact_admitted_tools_before_candidate_helpers(self):
        import yaml
        workflow = yaml.safe_load((ROOT / ".github/workflows/repository.yml").read_text())
        seeds = [step["run"] for job in workflow["jobs"].values() for step in job["steps"]
                 if step["name"] == "Verify independently admitted source before helpers"]
        self.assertEqual(len(seeds), 3)
        self.assertTrue(all(seed == seeds[0] for seed in seeds))
        with tempfile.TemporaryDirectory(prefix="c01-seed-") as temporary:
            cache = Path(temporary)
            parent = cache / "codevium/c01"
            parent.mkdir(parents=True, mode=0o700)
            admission = parent / "admission.json"
            admission.write_text(json.dumps(self.dossier))
            admission.chmod(0o600)
            env = {**self.fixture.env, "RUNNER_TOOL_CACHE": str(cache),
                   "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"]}
            def run():
                return subprocess.run(["/bin/sh", "-c", seeds[0]], cwd=self.repo, env=env,
                                      capture_output=True, text=True, timeout=20)
            self.assertEqual(run().returncode, 0)
            self.fixture.write("tools/new-check.py", b"raise RuntimeError('unreviewed')\n")
            self.fixture.commit()
            self.assertNotEqual(run().returncode, 0)
            self.fixture.git("reset", "--hard", self.fixture.context["merge"])
            admission.write_text('{"trusted_revision":"' + self.fixture.base +
                                 '","trusted_revision":"' + self.fixture.base + '"}')
            self.assertNotEqual(run().returncode, 0)


class SourceRunnerSelection(unittest.TestCase):
    source_labels = {"self-hosted", "macos", "arm64", "codevium-c01-source"}
    native_labels = {"self-hosted", "macos", "arm64", "codevium-local"}

    def test_title_step_matches_adapter_without_early_pipe_close(self):
        import yaml
        workflow = yaml.safe_load((ROOT / ".github/workflows/repository.yml").read_text())
        steps = workflow["jobs"]["pr-title"]["steps"]
        script = next(step["run"] for step in steps if step["name"] == "Validate title")
        for title in ("docs: add a guide", "fix(ci)!: consume input", "test: " + "a" * 100,
                      "test: " + "b" * 101, "docs: ab", "bad title", ""):
            with self.subTest(title=title):
                result = subprocess.run(["bash", "-eo", "pipefail", "-c", script],
                                        env={"PATH": os.defpath, "PR_TITLE": title},
                                        capture_output=True, timeout=5)
                self.assertEqual(result.returncode == 0, ACTIONS.TITLE.fullmatch(title) is not None)
                self.assertEqual(result.stdout, b"")

    def test_isolated_transition_uses_existing_verifier_only_for_177(self):
        import yaml
        workflow = yaml.safe_load((ROOT / ".github/workflows/repository.yml").read_text())
        job = workflow['jobs']['hygiene']
        step = next(s for s in job['steps'] if s['name'] == 'Execute source checks and truthful route acceptance')
        self.assertEqual(step['env']['TRANSITION'],
                         "${{ env.C01_ISOLATED == 'true' && github.event.pull_request.number == 177 }}")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tool = root / '.tools/venv/bin/python3'
            tool.parent.mkdir(parents=True)
            tool.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\nexit 9\n')
            tool.chmod(0o700)
            for flag, mode in [('true', 'bootstrap'), ('false', 'standing'), ('', 'standing')]:
                result = subprocess.run(['bash', '-eo', 'pipefail', '-c', step['run']], cwd=root,
                                        env={'TRANSITION': flag, 'PATH': os.defpath, 'RUNNER_TOOL_CACHE': tmp},
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 9)
                self.assertEqual(result.stdout.splitlines(), ['tools/ci_actions.py', '--mode', mode,
                                                               '--dossier', tmp + '/codevium/c01/admission.json'])

    def test_product_route_keeps_both_executors_disjoint(self):
        import yaml
        workflow = yaml.safe_load((ROOT / ".github/workflows/repository.yml").read_text())
        select = "github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'codevium-product')"
        self.assertEqual(workflow["env"]["PRODUCT_ROUTE"], "${{ " + select + " }}")
        isolated = (
            "github.event_name == 'pull_request' && github.repository_id == '1419631179' && "
            "github.repository_owner_id == '15675079' && github.event.pull_request.head.repo.id == 1419631179 && "
            "github.event.pull_request.user.id == 15675079 && github.base_ref == 'main' && "
            "github.run_attempt == 1 && !contains(github.event.pull_request.labels.*.name, 'codevium-product') && "
            "((github.event.pull_request.number == 177 && "
            "github.event.pull_request.base.sha == '2bea91846af48a1f25ab6ca02c5dd6bc1a8cd61e') || "
            "github.event.pull_request.number == 172) && "
            "vars.CODEVIUM_C01_TARGET == format('pr-{0}-{1}-{2}', github.event.pull_request.number, "
            "github.event.pull_request.base.sha, github.event.pull_request.head.sha)"
        )
        self.assertEqual(' '.join(workflow['env']['C01_ISOLATED'].split()), "${{ " + isolated + " }}")
        prefix = "${{ " + isolated + " && 'codevium-c01-isolated' || "
        source = prefix + "'codevium-c01-source' }}"
        dynamic = prefix + select + " && 'codevium-product' || 'codevium-c01-source' }}"
        jobs = workflow["jobs"]
        self.assertEqual(set(jobs), {"hygiene", "pr-title", "dco", "c01-bootstrap"})
        for name, job in jobs.items():
            with self.subTest(job=name):
                if name == 'c01-bootstrap':
                    self.assertEqual([' '.join(x.split()) for x in job['runs-on']],
                                     ['self-hosted', 'macOS', 'ARM64', source])
                else:
                    hosted = "(vars.CODEVIUM_HOSTED_SOURCE == 'v1' || (github.event.pull_request.number == 179 && github.run_attempt == 1 && github.event.pull_request.base.sha == '997846fd5c5f165b3674f63453150bafcb28db4a' && startsWith(vars.CODEVIUM_HOSTED_SOURCE, format('179-{0}-{1}-', github.event.pull_request.base.sha, github.event.pull_request.head.sha)))) && github.event_name == 'pull_request' && vars.CODEVIUM_C01_TARGET == '' && !contains(github.event.pull_request.labels.*.name, 'codevium-product')"
                    self.assertEqual(' '.join(workflow['env']['HOSTED_SOURCE'].split()), '${{ ' + hosted + ' }}')
                    expected = ("${{ fromJSON( " + hosted + ' && \'["macos-15"]\' || format(\'["self-hosted","macOS","ARM64","{0}"]\', '
                                + dynamic[4:-3] + ") ) }}")
                    self.assertEqual(' '.join(job['runs-on'].split()), expected)
        checks = {s['name']: s for s in jobs['hygiene']['steps']}
        self.assertEqual(checks['Execute source checks and truthful route acceptance']['if'], "env.PRODUCT_ROUTE != 'true'")
        product = checks['Run admitted full product verification']
        self.assertEqual(product['if'], "env.PRODUCT_ROUTE == 'true'")
        self.assertIn('$RUNNER_TOOL_CACHE/codevium/product-controller/', product['run'])
        self.assertNotIn('continue-on-error', product)

    def test_frozen_legacy_jobs_are_excluded_only_after_old_label_removal(self):
        import yaml
        # Read the actual frozen legacy workflow as data; execute none of its jobs.
        frozen = ACTIONS.POLICY._git(ROOT, "show",
                                    "1ce25fee139c7042cdc4cc175a1621ce7424eee9:.github/workflows/repository.yml")
        legacy = yaml.safe_load(frozen)
        self.assertTrue(any(step.get("run") == "make verify" for job in legacy["jobs"].values()
                            for step in job["steps"]))
        for name, job in legacy["jobs"].items():
            with self.subTest(job=name):
                requested = {label.casefold() for label in job["runs-on"]}
                self.assertFalse(requested <= self.source_labels)
                # A positive control proves why adding a label alone cannot isolate.
                self.assertTrue(requested <= (self.source_labels | self.native_labels))


class AttachedCacheHygiene(unittest.TestCase):
    def test_attached_root_cache_is_clean_but_unrelated_input_still_blocks(self):
        fixture = fixtures.PolicyFixture(methodName="runTest")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.write(".gitignore", (ROOT / ".gitignore").read_bytes())
        fixture.write(".python-version", (ROOT / ".python-version").read_bytes())
        fixture.commit()
        spec = importlib.util.spec_from_file_location("fixture_cache", ROOT / "tools/ci-cache.py")
        cache = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cache)
        with tempfile.TemporaryDirectory(prefix="c01-cache-") as temporary:
            with mock.patch.object(cache, "preflight"):
                cache.attach(fixture.repo, Path(temporary), "gonz0w/codevium")
            self.assertTrue((fixture.repo / ".tools").is_symlink())
            self.assertEqual(ACTIONS.POLICY._git(fixture.repo, "ls-files", "--others", "--exclude-standard"), b"")
            ACTIONS.clean(fixture.repo)
            fixture.write("unreviewed.py", b"# unexpected input\n")
            with self.assertRaisesRegex(ValueError, "untracked checkout input"):
                ACTIONS.clean(fixture.repo)


class ExternalDossier(unittest.TestCase):
    def test_dossier_must_be_external_owner_only_regular_json_without_duplicates(self):
        with tempfile.TemporaryDirectory(prefix="c01-dossier-") as temporary:
            parent = Path(temporary)
            parent.chmod(0o700)
            repo = parent / "checkout"
            repo.mkdir()
            path = parent / "admission.json"
            path.write_text('{"schema":1}')
            path.chmod(0o600)
            self.assertEqual(ACTIONS.load_dossier(path, repo), {"schema": 1})
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                ACTIONS.load_dossier(path, repo)
            path.chmod(0o600)
            path.write_text('{"schema":1,"schema":1}')
            with self.assertRaises(ValueError):
                ACTIONS.load_dossier(path, repo)
            local = repo / "admission.json"
            local.write_text('{}')
            local.chmod(0o600)
            with self.assertRaises(ValueError):
                ACTIONS.load_dossier(local, repo)
            link = parent / "alias.json"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                ACTIONS.load_dossier(link, repo)


class SourceCommandCleanup(unittest.TestCase):
    def test_actual_harmless_failure_is_not_reported_as_pass(self):
        with tempfile.TemporaryDirectory(prefix="c01-command-") as temporary:
            result = ACTIONS.command_runner(temporary, [sys.executable, "-c", "raise SystemExit(9)"])
        self.assertEqual(result, {"status": "FAIL", "cleanup": "PASS"})

    def test_timeout_terminates_owned_group_and_retains_unknown_cleanup(self):
        original = ACTIONS.subprocess.Popen
        children = []
        def spawn(*args, **kwargs):
            process = original(*args, **kwargs)
            children.append(process)
            wait = process.wait
            first = True
            def interrupted(timeout=None):
                nonlocal first
                if first:
                    first = False
                    raise subprocess.TimeoutExpired(args[0], timeout)
                return wait(timeout=timeout)
            process.wait = interrupted
            return process
        with tempfile.TemporaryDirectory(prefix="c01-command-") as temporary, \
                mock.patch.object(ACTIONS.subprocess, "Popen", spawn):
            result = ACTIONS.command_runner(temporary, [sys.executable, "-c", "import time; time.sleep(30)"])
        self.assertEqual(result, {"status": "FAIL", "cleanup": "UNKNOWN"})
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].poll())


if __name__ == "__main__":
    unittest.main()
