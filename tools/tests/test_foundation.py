# SPDX-License-Identifier: BSD-3-Clause
"""Exercise failure guards used before executing repository/agent work."""
import copy
import importlib.util
import json
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BACKLOG = load('backlog', ROOT / 'tools/check-backlog.py')
SYNC = load('sync', ROOT / 'tools/sync-backlog.py')
CACHE = load('cache', ROOT / 'tools/ci-cache.py')


class CacheGuards(unittest.TestCase):
    def test_other_repository_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(ValueError, 'unrecognized repository'):
                CACHE.attach(root, root / 'cache', 'other/codevium')

    def test_existing_workspace_tools_are_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / '.python-version').write_text(platform.python_version() + '\n')
            (root / '.tools').mkdir()
            (root / '.tools/keep').write_text('existing workspace state\n')
            with mock.patch.object(CACHE, 'preflight'), self.assertRaisesRegex(ValueError, 'checkout must clean'):
                CACHE.attach(root, root / 'cache', 'gonz0w/codevium')
            self.assertTrue((root / '.tools/keep').is_file())


class BacklogGuards(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((ROOT / 'docs/backlog/backlog.json').read_text())

    def test_canonical_contracts_are_valid(self):
        BACKLOG.validate(self.data)

    def test_unknown_dependency_is_rejected(self):
        self.data['issues'][0]['dependencies'] = ['Z99']
        with self.assertRaisesRegex(ValueError, 'unknown dependency'):
            BACKLOG.validate(self.data)

    def test_indirect_cycle_is_rejected(self):
        issues = {item['id']: item for item in self.data['issues']}
        issues['R01']['dependencies'] = ['R03']
        issues['R02']['dependencies'] = ['R01']
        with self.assertRaisesRegex(ValueError, 'cycle'):
            BACKLOG.validate(self.data)

    def test_duplicate_identity_is_rejected(self):
        self.data['issues'].append(copy.deepcopy(self.data['issues'][0]))
        with self.assertRaisesRegex(ValueError, 'unique'):
            BACKLOG.validate(self.data)

    def test_missing_acceptance_is_rejected(self):
        self.data['issues'][0]['acceptance'] = []
        with self.assertRaisesRegex(ValueError, 'acceptance'):
            BACKLOG.validate(self.data)

    def test_render_links_actual_dependencies(self):
        issue = next(item for item in self.data['issues'] if item['id'] == 'R03')
        body = SYNC.render(issue, {'R02': {'number': 15, 'url': 'https://github.com/gonz0w/codevium/issues/15'}})
        self.assertIn('[R02](https://github.com/gonz0w/codevium/issues/15)', body)
        self.assertIn('<!-- codevium-backlog:R03 -->', body)


class ContentGuards(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.fixture = Path(self.temporary.name)
        (self.fixture / 'tools').mkdir()
        shutil.copyfile(ROOT / 'tools/check-repo.py', self.fixture / 'tools/check-repo.py')

    def check(self, name, text):
        path = self.fixture / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return subprocess.run([sys.executable, str(self.fixture / 'tools/check-repo.py')], capture_output=True, text=True)

    def test_unpinned_action_is_rejected(self):
        result = self.check('.github/workflows/unsafe.yml', 'permissions:\n  contents: read\njobs:\n  check:\n    steps:\n      - uses: actions/checkout@main\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('external action must use a full commit SHA', result.stderr)

    def test_duplicate_yaml_key_is_rejected(self):
        result = self.check('fixture.yml', 'name: first\nname: second\n')
        self.assertIn('duplicate YAML key', result.stderr)

    def test_duplicate_json_key_is_rejected(self):
        result = self.check('fixture.json', '{"authority": "first", "authority": "second"}\n')
        self.assertIn('duplicate JSON key', result.stderr)

    def test_broken_local_link_is_rejected(self):
        result = self.check('fixture.md', '[missing](absent.md)\n')
        self.assertIn('missing local link target', result.stderr)


if __name__ == '__main__':
    unittest.main()
