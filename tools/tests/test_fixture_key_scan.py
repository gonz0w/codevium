# SPDX-License-Identifier: BSD-3-Clause
"""Check both the physical fixture line and Gitleaks' partial line."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
REPORT = Path('docs/implementation/work-results.json')
PUBLIC = 'mIPuNSYazijDxldYSJ4khbS2' 'yOuJFw9G+N15RXNgMqo='
LINE = f'      "public_key": "{PUBLIC}",'
FRAGMENT = LINE[LINE.index('ic_key'):]


def exact_lines(report):
    return all(line == LINE for line in report.split('\n') if FRAGMENT in line)


class PublicFixtureKey(unittest.TestCase):
    def test_full_report_lines(self):
        # Future recordings can replace the fixture entirely. A different
        # prefix with the same visible suffix must never inherit the exception.
        self.assertTrue(exact_lines((ROOT / REPORT).read_text()))
        self.assertTrue(exact_lines(LINE))
        self.assertFalse(exact_lines(LINE.replace('public_key', 'fabric_key')))
        self.assertFalse(exact_lines(LINE[1:]))
        self.assertFalse(exact_lines(LINE + ' extra'))

    def test_scanner_boundary(self):
        # Reproduce file chunking. stdin alone sees the whole public_key field.
        prefix = ' ' * (125000 - LINE.index('ic_key') - 1) + '\n'
        with tempfile.TemporaryDirectory() as directory:
            for case, path, text, status in (
                ('recorded', REPORT, LINE, 0),
                ('changed value', REPORT, LINE.replace('mIPu', 'nIPu'), 1),
                ('changed field', REPORT, LINE.replace('public_key', 'secret_key'), 1),
                ('extra text', REPORT, LINE + ' extra', 1),
                ('different file', REPORT.with_name('other.json'), LINE, 1),
            ):
                with self.subTest(case=case):
                    target = Path(directory) / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(prefix + text + '\n')
                    result = subprocess.run(
                        [ROOT / '.tools/bin/gitleaks', 'dir', '--redact', '--no-banner',
                         '--config', ROOT / '.gitleaks.toml', '--verbose', path],
                        cwd=directory, text=True, capture_output=True, timeout=15)
                    self.assertEqual(result.returncode, status, result.stderr)
                    if status:
                        self.assertIn('generic-api-key', result.stdout + result.stderr)
