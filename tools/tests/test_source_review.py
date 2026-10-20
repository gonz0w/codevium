# SPDX-License-Identifier: BSD-3-Clause
"""Adversarial C01 fixtures: object data only, no native/platform execution."""
from datetime import datetime, timezone
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

TOOLS = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


review = load('source_review')
contracts = load('qualification_plan')


class GitData(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.repo = self.root / 'objects'
        self.repo.mkdir()
        self.git('init', '-q')
        self.marker = self.root / 'CANDIDATE_EXECUTED'
        self.files = {name: b'fixture\n' for name in (
            'README.md', 'CONTRIBUTING.md', 'SECURITY.md', 'GOVERNANCE.md', 'AGENTS.md',
            'LICENSE', 'CODE_OF_CONDUCT.md', '.github/CODEOWNERS', '.github/PULL_REQUEST_TEMPLATE.md',
            '.github/dependabot.yml', 'docs/templates/TDD_TEMPLATE.md')}
        self.files['.github/dependabot.yml'] = b'version: 2\nupdates: []\n'
        self.files['.github/workflows/repository.yml'] = b'permissions: {contents: read}\njobs: {}\n'
        self.base = self.commit(self.files)

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args, data=None):
        env = dict(review.ENV, GIT_AUTHOR_NAME='Fixture', GIT_AUTHOR_EMAIL='fixture@example.invalid',
                   GIT_COMMITTER_NAME='Fixture', GIT_COMMITTER_EMAIL='fixture@example.invalid')
        return subprocess.check_output(['/usr/bin/git', '-c', 'commit.gpgsign=false', *args],
                                       cwd=self.repo, env=env, input=data, stderr=subprocess.DEVNULL).decode().strip()

    def commit(self, files, modes=None):
        self.git('read-tree', '--empty')
        for name, body in files.items():
            oid = self.git('hash-object', '-w', '--stdin', data=body)
            self.git('update-index', '--add', '--cacheinfo', (modes or {}).get(name, '100644') + ',' + oid + ',' + name)
        tree = self.git('write-tree')
        return self.git('commit-tree', tree, '-m', 'fixture')

    def inspect(self, head):
        return review.inspect(self.repo, self.base, head, review.verifier_digest(),
                              review.sha(TOOLS / 'check-repo.py'), review.sha(review.GIT.resolve()),
                              review.sha(Path(sys.executable).resolve()))

    def test_candidate_code_hooks_and_checker_are_only_data(self):
        malicious = ('from pathlib import Path\nPath(' + repr(str(self.marker)) + ').touch()\n').encode()
        files = dict(self.files, **{'sitecustomize.py': malicious, 'tools/check-repo.py': malicious})
        files['.github/workflows/repository.yml'] = ('permissions: {contents: read}\njobs:\n  trap:\n    steps:\n      - run: touch ' + str(self.marker) + '\n').encode()
        head = self.commit(files, {'sitecustomize.py': '100755'})
        for hook in ('post-checkout', 'post-merge', 'pre-commit'):
            path = self.repo / '.git/hooks' / hook
            path.write_text('#!/bin/sh\ntouch ' + str(self.marker) + '\n')
            path.chmod(0o700)
        with patch.dict(os.environ, {'PYTHONPATH': str(self.repo), 'GIT_EXTERNAL_DIFF': 'false'}):
            result = self.inspect(head)
        self.assertFalse(self.marker.exists())
        self.assertEqual(result['candidate_data_checks'], 'PASS')
        self.assertEqual(result['plan']['source_review']['status'], 'NOT_RUN')
        self.assertFalse(result['plan']['merge']['eligible'])
        self.assertEqual(result['native_exemptions'], [])

    def test_full_tree_delta_keeps_delete_add_and_mode_change(self):
        files = dict(self.files, **{'tools/check.py': b'proposal\n'})
        old = review.Objects(self.repo).tree(self.commit(files))[1]
        del files['tools/check.py']
        files['docs/renamed.py'] = b'proposal\n'
        new = review.Objects(self.repo).tree(self.commit(files, {'README.md': '100755'}))[1]
        changed = {item['path']: item for item in review.changes(old, new)}
        self.assertIsNone(changed['tools/check.py']['after'])
        self.assertIsNone(changed['docs/renamed.py']['before'])
        self.assertEqual(changed['README.md']['after']['mode'], '100755')

    def test_symlink_refused_before_materialization(self):
        files = dict(self.files, **{'escape': b'/etc/hosts'})
        with self.assertRaises(ValueError):
            self.inspect(self.commit(files, {'escape': '120000'}))

    def test_host_files_cannot_supply_local_link_existence(self):
        for target in ('/etc/hosts', '../../etc/hosts', '%2Fetc%2Fhosts'):
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.inspect(self.commit(dict(self.files, **{'README.md': ('[host](' + target + ')\n').encode()})))

    def test_local_snapshot_links_pass(self):
        files = dict(self.files, **{'README.md': b'[local](docs/page.md)\n', 'docs/page.md': b'page\n',
                                   'data.json': b'{"finite":1.25}\n'})
        self.assertEqual(self.inspect(self.commit(files))['candidate_data_checks'], 'PASS')

    def test_candidate_yaml_cannot_construct_python_objects(self):
        body = ('!!python/object/apply:os.system ["touch ' + str(self.marker) + '"]\n').encode()
        with self.assertRaises(ValueError):
            self.inspect(self.commit(dict(self.files, **{'evil.yaml': body})))
        self.assertFalse(self.marker.exists())

    def test_snapshot_configuration_rejects_ambiguous_nonfinite_json(self):
        for body in (b'{"key":1,"key":2}\n', b'{"key":NaN}\n', b'{"key":1e9999}\n'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.inspect(self.commit(dict(self.files, **{'data.json': body})))

    def test_identity_checked_before_object_store_access(self):
        with patch.object(review.Objects, 'tree', side_effect=AssertionError('must not read')):
            with self.assertRaises(ValueError):
                self.inspect('--help')
            with self.assertRaises(ValueError):
                review.inspect(self.repo, self.base, self.base, '0' * 64, '1' * 64, '2' * 64, '3' * 64)

    def test_snapshot_checker_never_invokes_git(self):
        snapshot = self.root / 'snapshot'
        snapshot.mkdir()
        for name, body in self.files.items():
            path = snapshot / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
        with patch.object(sys, 'argv', ['check-repo.py', '--snapshot-root', str(snapshot)]), \
                patch('subprocess.run', side_effect=AssertionError('candidate Git invoked')), \
                patch('sys.stdout', new_callable=io.StringIO):
            runpy.run_path(str(TOOLS / 'check-repo.py'), run_name='__main__')

    def test_objects_ignore_replacement_and_parent_environment(self):
        changed = self.commit(dict(self.files, **{'README.md': b'changed\n'}))
        self.git('replace', self.base, changed)
        self.assertEqual(review.Objects(self.repo).tree(self.base)[1]['README.md']['oid'],
                         self.git('--no-replace-objects', 'rev-parse', self.base + ':README.md'))
        self.assertEqual(review.ENV['GIT_NO_LAZY_FETCH'], '1')
        self.assertNotIn('PYTHONPATH', review.ENV)

    def test_corrupt_root_and_nested_tree_bytes_cannot_keep_old_identity(self):
        for target in ('', 'docs'):
            with self.subTest(target=target):
                original = self.commit(self.files)
                changed = self.commit(dict(self.files, **{'docs/templates/TDD_TEMPLATE.md': b'changed\n'}))
                suffix = ':' + target if target else '^{tree}'
                old_oid = self.git('rev-parse', original + suffix)
                new_oid = self.git('rev-parse', changed + suffix)
                old_path = self.repo / '.git/objects' / old_oid[:2] / old_oid[2:]
                new_path = self.repo / '.git/objects' / new_oid[:2] / new_oid[2:]
                saved = old_path.read_bytes()
                old_path.chmod(0o600)  # Only this test's new disposable fixture.
                old_path.write_bytes(new_path.read_bytes())
                try:
                    with self.assertRaises(ValueError):
                        self.inspect(original)
                finally:
                    old_path.write_bytes(saved)
                    old_path.chmod(0o444)

    def test_truncated_subtree_fails_closed(self):
        oid = self.git('rev-parse', self.base + ':docs')
        path = self.repo / '.git/objects' / oid[:2] / oid[2:]
        path.chmod(0o600)
        path.write_bytes(zlib.compress(b'tree 999\0truncated'))
        with self.assertRaises(ValueError):
            self.inspect(self.base)

    def test_empty_subtree_cannot_disappear_from_flat_inventory(self):
        empty = self.git('mktree', data=b'')
        original = self.git('ls-tree', self.base + '^{tree}')
        data = (original + '\n040000 tree ' + empty + '\tempty\n').encode()
        tree = self.git('mktree', data=data)
        head = self.git('commit-tree', tree, '-m', 'empty directory fixture')
        with self.assertRaises(ValueError):
            self.inspect(head)

    def test_duplicate_directory_records_cannot_merge_disjoint_children(self):
        blob = self.git('hash-object', '-w', '--stdin', data=b'extra\n')
        extra = self.git('mktree', data=('100644 blob ' + blob + '\textra\n').encode())
        root = self.git('rev-parse', self.base + '^{tree}')
        body = review.Objects(self.repo).object('tree', root, review.MAX_LIST)
        # Deliberately malformed tree only in this new disposable object store.
        body += b'40000 docs\0' + bytes.fromhex(extra)
        malformed = self.git('hash-object', '-t', 'tree', '--literally', '-w', '--stdin', data=body)
        head = self.git('commit-tree', malformed, '-m', 'duplicate directory fixture')
        with self.assertRaises(ValueError):
            self.inspect(head)


class Inventory(unittest.TestCase):
    def entry(self, name, mode='100644', kind='blob', size='1'):
        return (mode + ' ' + kind + ' ' + 'a' * 40 + ' ' + size + '\t' + name).encode() + b'\0'

    def test_unsafe_and_excluded_paths_and_modes(self):
        for name in ('../host', '/host', 'a//b', 'a/./b', '.git/config', '.GIT/config', '.tools/skip', '__pycache__/skip', 'line\nname', 'a\\b'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                review.parse_tree(self.entry(name))
        for mode, kind in (('120000', 'blob'), ('160000', 'commit'), ('040000', 'tree')):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                review.parse_tree(self.entry('unsafe', mode, kind))

    def test_collision_truncation_and_resource_bounds(self):
        for raw in (self.entry('a') + self.entry('a'), self.entry('A') + self.entry('a'),
                    self.entry('A/one') + self.entry('a/two'), self.entry('a') + self.entry('a/b'),
                    self.entry('a/b') + self.entry('a'), self.entry('a')[:-1],
                    self.entry('a', size=str(review.MAX_FILE + 1)), self.entry('a', size='-1')):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                review.parse_tree(raw)
        with patch.object(review, 'MAX_FILES', 1), self.assertRaises(ValueError):
            review.parse_tree(self.entry('a') + self.entry('b'))
        with patch.object(review, 'MAX_TREE', 1), self.assertRaises(ValueError):
            review.parse_tree(self.entry('a') + self.entry('b'))

    def test_bounded_capture_rejects_overflow_and_timeout(self):
        with self.assertRaises(ValueError):
            review.bounded([sys.executable, '-I', '-c', 'print("x" * 1024)'], TOOLS, 16)
        with self.assertRaises(ValueError):
            review.bounded([sys.executable, '-I', '-c', 'import time; time.sleep(2)'], TOOLS, 16, timeout=0.03)


class NativePlan(unittest.TestCase):
    def setUp(self):
        self.binding = dict(repository='gonz0w/codevium', base='a' * 40, head='b' * 40, tree='c' * 40,
                            verifier_sha256='d' * 64, checker_sha256='e' * 64, python_sha256='f' * 64, git_sha256='0' * 64)
        self.plan = contracts.validation_plan(self.binding)
        self.request = dict(schema='codevium.native-request/v1', binding=self.binding.copy(),
                            execution_packet_sha256='1' * 64, authority_receipt_sha256='2' * 64,
                            scheduled_at='2026-10-21T12:00:00Z', expires_at='2026-10-21T12:10:00Z')
        self.now = datetime(2026, 10, 21, 11, tzinfo=timezone.utc)

    def test_valid_scheduling_syntax_grants_no_execution_or_merge(self):
        result = contracts.native_request(self.plan, self.request, self.now)
        self.assertTrue(result['request_syntax_valid'])
        self.assertFalse(result['authority_authenticated'])
        self.assertFalse(result['original_custody_verified'])
        self.assertFalse(result['dispatch_allowed'])
        self.assertFalse(result['merge_eligible'])
        self.assertEqual(result['status'], 'NOT_RUN')

    def test_every_identity_and_native_status_is_fail_closed(self):
        for field in self.binding:
            request = json.loads(json.dumps(self.request))
            request['binding'][field] = 'wrong'
            with self.subTest(field=field), self.assertRaises(ValueError):
                contracts.native_request(self.plan, request, self.now)
        for status in ('SUCCESS', 'FAILED', 'UNSUPPORTED', 'SKIPPED', 'CANCELED', 'UNKNOWN'):
            plan = json.loads(json.dumps(self.plan))
            plan['native']['status'] = status
            with self.subTest(status=status), self.assertRaises(ValueError):
                contracts.native_request(plan, self.request, self.now)

    def test_forged_fields_time_and_missing_fields_refused(self):
        for field, value in (('dispatch_allowed', True), ('scheduled_at', '2026-10-21T12:00:00+00:00'),
                             ('expires_at', '2026-10-21T11:00:00Z'), ('scheduled_at', '2026-02-30T12:00:00Z'),
                             ('execution_packet_sha256', True), ('authority_receipt_sha256', 'A' * 64)):
            request = dict(self.request, **{field: value})
            with self.subTest(field=field), self.assertRaises(ValueError):
                contracts.native_request(self.plan, request, self.now)
        for group, field, value in (('native', 'dispatch_allowed', 0), ('merge', 'eligible', 0),
                                    ('portable', 'executes_candidate_code', 1)):
            plan = json.loads(json.dumps(self.plan))
            plan[group][field] = value
            with self.subTest(group=group), self.assertRaises(ValueError):
                contracts.native_request(plan, self.request, self.now)
        request = dict(self.request, scheduled_at='٢٠٢٦-10-21T12:00:00Z')
        with self.assertRaises(ValueError):
            contracts.native_request(self.plan, request, self.now)
        for field in self.request:
            request = dict(self.request)
            del request[field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                contracts.native_request(self.plan, request, self.now)

    def test_ambiguous_contract_json_refused(self):
        for raw in ('{"a":1,"a":2}', '{"a":NaN}', '{"a":1e9999}', '{"a":1.0}', '{', ' ' * 65537,
                    '"' + 'é' * 32768 + '"', '[' * 33 + ']' * 33):
            with self.subTest(raw=raw[:30]), self.assertRaises(ValueError):
                contracts.strict_json(raw)


if __name__ == '__main__':
    unittest.main()
