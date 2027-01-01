# SPDX-License-Identifier: BSD-3-Clause
"""Run the actual Make recipes against isolated fake payloads, never native tools."""
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class MakeRetentionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.home = self.base / "home"
        self.home.mkdir(mode=0o700)
        self.project = self.base / "checkout"
        self.env = {"HOME": str(self.home), "PATH": os.environ["PATH"]}
        (self.project / "tools").mkdir(parents=True)
        for name in ("Makefile", "retention.toml", "tools/storage_guard.py", "tools/retention.py",
                     "tools/run_retained.py"):
            if (ROOT / name).is_file():
                shutil.copyfile(ROOT / name, self.project / name)

    def reports(self):
        result = {}
        for ledger in self.home.rglob("cycles.json"):
            rows = json.loads(ledger.read_bytes())["state"]["reports"]
            result[rows[0]["suite"]] = rows
            self.assertEqual({f.name for f in ledger.parent.iterdir()},
                             {"cycles.json"} | {r["id"] + ".log" for r in rows if not r["retired"]})
        return result

    def test_test_target_holds_failure_then_retires_two_old_passes(self):
        fake = self.project / ".tools/venv/bin/python3"
        fake.parent.mkdir(parents=True)
        fake.write_text('#!/bin/sh\necho "fixture $*"\nexit "$FIXTURE_EXIT"\n')
        fake.chmod(0o700)
        for code in (17, 0, 0, 0, 0):
            result = subprocess.run(["make", "test"], cwd=self.project, capture_output=True,
                                    timeout=15, env=dict(self.env, FIXTURE_EXIT=str(code)))
            self.assertIn(b"fixture -m unittest discover -s tools/tests -v", result.stdout)
            self.assertEqual(result.returncode == 0, code == 0, result.stderr)
        groups = self.reports()
        self.assertEqual(set(groups), {"core-tools"})
        rows = groups["core-tools"]
        self.assertTrue(rows[0]["hold"])
        self.assertEqual(rows[0]["exit_code"], 17)
        self.assertEqual([r["retired"] for r in rows], [False, True, True, False, False])

    def test_verify_and_qualify_route_the_original_suite_commands(self):
        result = subprocess.run(["make", "-n", "qualify"], cwd=self.project, text=True,
                                env=self.env, capture_output=True, check=True, timeout=10)
        expected = {
            "core-tools": ".tools/venv/bin/python3 -m unittest discover -s tools/tests -v",
            "core-research-check": "python3 tools/research-check.py",
            "core-research-check-state-composition": "python3 tools/research-check.py --batch state-composition",
            "core-research-check-admission": "python3 tools/research-check.py --batch admission",
            "core-product-check": "python3 tools/product-check.py",
            "core-server-contracts": "python3 tools/server-contracts.py",
            "core-qualification-audit": "python3 tools/qualification-audit.py --report .tools/product-results.json --require-complete",
        }
        wrapped = [line.strip() for line in result.stdout.splitlines() if "run_retained.py" in line]
        self.assertEqual(wrapped, [f"python3 -B tools/run_retained.py {name} -- {cmd}"
                                   for name, cmd in expected.items()])

    def test_cancellation_does_not_shorten_supervised_cleanup(self):
        command = ("import signal,time\n"
                   "def cleanup(*_):\n"
                   "    time.sleep(2.5)\n"
                   "    print('cleaned')\n"
                   "    raise SystemExit(0)\n"
                   "signal.signal(signal.SIGINT, cleanup)\n"
                   "print('ready', flush=True)\n"
                   "signal.pause()")
        with subprocess.Popen([sys.executable, "-B", "tools/run_retained.py", "fixture", "--",
                               sys.executable, "-B", "-c", command], cwd=self.project,
                              env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                with selectors.DefaultSelector() as ready:
                    ready.register(child.stdout, selectors.EVENT_READ)
                    self.assertTrue(ready.select(timeout=5))
                self.assertEqual(child.stdout.readline(), b"ready\n")
                child.send_signal(signal.SIGINT)
                out, err = child.communicate(timeout=10)
                self.assertEqual(child.returncode, 130, err)
                self.assertEqual(out, b"cleaned\n")
            finally:
                if child.poll() is None:
                    child.kill()
        row, = self.reports()["fixture"]
        self.assertEqual(row["result"], "interrupted")
        self.assertTrue(row["hold"])
