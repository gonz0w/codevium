# SPDX-License-Identifier: BSD-3-Clause
"""L06 offline comparisons use the sample set from the recorded rehearsal."""
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
compare = runpy.run_path(str(ROOT / 'tools/check-alpha-continuity.py'))['compare']
RUN = json.loads((ROOT / 'docs/implementation/freebsd-rehearsal-run.json').read_text())


class Continuity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.reference = Path(tmp.name) / 'reference'
        self.stage = Path(tmp.name) / 'restart'
        for directory in (self.reference, self.stage):
            (directory / 'tree/sub').mkdir(parents=True)
            (directory / 'tree/sub/main').write_bytes(b'abc')
            for name in [*RUN['comparison_sha256'], 'epoch']:
                (directory / name).write_text(name)
        (self.stage / 'revoked-status').write_bytes(b'403')
        (self.stage / 'revoked-body').write_text(json.dumps(dict(
            category='scope-rejected', schema='codevium.responses/v1', data=None,
            incarnation='', next_action=None, reason=None, request_id='',
            versions=dict(objective=0, task=0)), separators=(',', ':'), sort_keys=True))

    def test_match(self):
        result = compare(self.reference, self.stage)
        self.assertEqual(result['comparison_sha256'], {
            name: hashlib.sha256(name.encode()).hexdigest() for name in RUN['comparison_sha256']})
        self.assertEqual(result['total_bytes'], 3)
        self.assertEqual(result['file_count'], 1)

    def reject(self):
        with self.assertRaises((ValueError, OSError)):
            compare(self.reference, self.stage)

    def test_each_sample(self):
        for name in [*RUN['comparison_sha256'], 'epoch', 'revoked-status', 'revoked-body']:
            with self.subTest(name=name):
                path = self.stage / name
                original = path.read_bytes()
                path.unlink()
                self.reject()
                path.write_bytes(original + b'x')
                self.reject()
                path.write_bytes(original)

    def test_empty_or_shared_reference(self):
        with self.assertRaises(ValueError):
            compare(self.stage, self.stage)
        for directory in (self.reference, self.stage):
            (directory / 'proof').write_bytes(b'')
        self.reject()

    def test_export(self):
        path = self.stage / 'tree/sub/main'
        path.write_bytes(b'abd')
        self.reject()
        path.write_bytes(b'abc')
        path.chmod(0o700)
        self.reject()
        path.chmod(0o600)
        extra = path.with_name('additional')
        extra.write_bytes(b'')
        self.reject()
        extra.unlink()
        path.unlink()
        self.reject()
        original = self.reference / 'tree/sub/main'
        path.symlink_to(original)
        self.reject()
        path.unlink()
        path.hardlink_to(original)
        self.reject()
