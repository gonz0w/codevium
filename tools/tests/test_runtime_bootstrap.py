# SPDX-License-Identifier: BSD-3-Clause
"""Cold-cache downloads must match both reviewed module and metadata hashes."""
import importlib.util
import json
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location('bootstrap_admission', Path(__file__).resolve().parents[1] / 'bootstrap-admission.py')
BOOTSTRAP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BOOTSTRAP)


class RuntimeModuleBootstrap(unittest.TestCase):
    row = {'Path': 'example.org/reviewed', 'Version': 'v1.2.3', 'Sum': 'h1:module', 'GoModSum': 'h1:metadata'}
    sums = {('example.org/reviewed', 'v1.2.3'): 'h1:module',
            ('example.org/reviewed', 'v1.2.3/go.mod'): 'h1:metadata'}

    def test_both_reviewed_hashes_required(self):
        self.assertEqual(BOOTSTRAP.reviewed_downloads(json.dumps(self.row), self.sums), [self.row])
        for change in [{'Sum': 'h1:unreviewed'}, {'GoModSum': 'h1:unreviewed'},
                       {'Version': 'v1.2.4'}, {'Error': 'download failed'}, {'Sum': ''}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                BOOTSTRAP.reviewed_downloads(json.dumps(self.row | change), self.sums)

    def test_empty_duplicate_and_truncated_streams_fail(self):
        raw = json.dumps(self.row)
        for broken in ['', raw + raw, raw + '{']:
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                BOOTSTRAP.reviewed_downloads(broken, self.sums)
