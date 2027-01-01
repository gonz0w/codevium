# SPDX-License-Identifier: BSD-3-Clause
"""Model device drift only inside an isolated runner fixture."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class DeviceRecovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        root = Path(__file__).resolve().parents[2]
        shutil.copy(root / "retention.toml", base)
        self.tools = base / "tools"
        self.tools.mkdir()
        for name in ("recover_log_device", "retention", "run_retained", "storage_guard"):
            shutil.copy(root / "tools" / (name + ".py"), self.tools)
        self.env = dict(os.environ, HOME=str(base))
        self.run_suite(1)
        for _ in range(3):
            self.run_suite(0)
        self.ledger, = base.rglob("cycles.json")
        self.root = self.ledger.parent
        self.original = self.ledger.read_bytes()
        self.state = json.loads(self.original)["state"]
        self.current = self.root.stat().st_dev
        self.old = self.current + 1
        self.state["directory"][0] = self.old
        for row in self.state["reports"]:
            row["file"][0] = self.old
        self.save_fixture()

    def save_fixture(self):
        raw = json.dumps(self.state, sort_keys=True, separators=(",", ":")).encode()
        self.ledger.write_text(json.dumps(dict(state=self.state, checksum=hashlib.sha256(raw).hexdigest())))

    def call(self, name, *args, expected=0):
        p = subprocess.run([sys.executable, "-B", str(self.tools / (name + ".py")), *args],
                           env=self.env, capture_output=True, timeout=10)
        self.assertEqual(p.returncode, expected, p.stderr)
        return p

    def run_suite(self, status, expected=None):
        self.call("run_retained", "sample", "--", sys.executable, "-c",
                  f"print('evidence'); raise SystemExit({status})",
                  expected=status if expected is None else expected)

    def recover(self, *args, expected=0):
        p = self.call("recover_log_device", "sample", str(self.old), str(self.current), *args, expected=expected)
        if not expected:
            return json.loads(p.stdout)

    def test_preview_apply_preserves_holds_and_retired_history(self):
        before = self.ledger.read_bytes()
        self.run_suite(0, 125)
        plan = self.recover()
        self.assertFalse(plan["applied"])
        self.assertEqual(self.ledger.read_bytes(), before)
        self.assertEqual(plan["held"], [self.state["reports"][0]["id"]])
        self.assertTrue(self.recover("--apply", plan["plan"])["applied"])
        expected = json.loads(self.original)["state"]
        expected["reports"][1]["file"][0] = self.old
        self.assertEqual(json.loads(self.ledger.read_bytes())["state"], expected)
        self.recover("--apply", plan["plan"], expected=125)
        self.run_suite(0)

    def test_refuses_stale_plan_content_change_and_contention(self):
        plan = self.recover()["plan"]
        before = self.ledger.read_bytes()
        self.recover("--apply", "0" * 64, expected=125)
        fd = os.open(self.root, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.recover(expected=125)
        finally:
            os.close(fd)
        held = self.root / (self.state["reports"][0]["id"] + ".log")
        held.write_bytes(b"X" * held.stat().st_size)
        self.recover("--apply", plan, expected=125)
        self.assertEqual(self.ledger.read_bytes(), before)

    def test_rejects_drift_beyond_device(self):
        for field, value in (("suite", "other"), ("file", [self.old, 0]), ("file", [self.current, 1])):
            row = self.state["reports"][0]
            original = row[field]
            row[field] = value
            self.save_fixture()
            before = self.ledger.read_bytes()
            self.recover(expected=125)
            self.assertEqual(self.ledger.read_bytes(), before)
            row[field] = original
        self.state["directory"][1] += 1
        self.save_fixture()
        self.recover(expected=125)
