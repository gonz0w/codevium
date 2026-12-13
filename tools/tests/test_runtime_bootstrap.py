# SPDX-License-Identifier: BSD-3-Clause
"""Cold-cache downloads must match both reviewed module and metadata hashes."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock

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

    def test_host_release_is_metadata_and_architecture_and_sdk_still_gate(self):
        profile = json.loads((BOOTSTRAP.FIXTURES / 'pins.json').read_text())['profile']
        self.assertNotIn('os_version', profile)
        self.assertNotIn('kernel', profile)
        for system, arch, sdk, message in [
                ('Linux', 'arm64', profile['sdk'], 'macOS ARM64'),
                ('Darwin', 'x86_64', profile['sdk'], 'macOS ARM64'),
                ('Darwin', 'arm64', 'other', 'Compiler/SDK'),
                ('Darwin', 'arm64', profile['sdk'], 'module download reached')]:
            with self.subTest(system=system, arch=arch, sdk=sdk), \
                    mock.patch.object(BOOTSTRAP.platform, 'system', return_value=system), \
                    mock.patch.object(BOOTSTRAP.platform, 'machine', return_value=arch), \
                    mock.patch.object(BOOTSTRAP.platform, 'mac_ver', side_effect=AssertionError), \
                    mock.patch.object(BOOTSTRAP.platform, 'release', side_effect=AssertionError), \
                    mock.patch.object(BOOTSTRAP.subprocess, 'check_output', side_effect=[
                        profile['compiler_first_line'], sdk, SystemExit('module download reached')]), \
                    self.assertRaisesRegex(SystemExit, message):
                BOOTSTRAP.main()
