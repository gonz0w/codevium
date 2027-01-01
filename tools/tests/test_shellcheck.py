# SPDX-License-Identifier: BSD-3-Clause
"""Check that the bootstrapped linter can actually analyze a script."""
import json
from pathlib import Path
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[2]


class ShellCheckTests(unittest.TestCase):
    def test_pinned_linter_reports_unquoted_expansion(self):
        tool = ROOT / '.tools/bin/shellcheck'
        pin = json.loads((ROOT / 'tools/pins.json').read_bytes())['shellcheck']
        version = subprocess.run([tool, '--version'], check=True, capture_output=True,
                                 text=True, timeout=15)
        self.assertIn('version: ' + pin['version'], version.stdout.splitlines())
        result = subprocess.run([tool, '--norc', '--format=json', '-'],
                                input='#!/bin/sh\necho $1\n', capture_output=True,
                                text=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn((2, 2086), [(d['line'], d['code']) for d in json.loads(result.stdout)])
