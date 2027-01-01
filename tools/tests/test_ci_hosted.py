# SPDX-License-Identifier: BSD-3-Clause
"""Offline hosted source admission and job separation."""
import base64
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]


class Hosted(unittest.TestCase):
    def setUp(self):
        self.workflow = yaml.safe_load((ROOT / '.github/workflows/repository.yml').read_text())

    def test_source_only(self):
        jobs = self.workflow['jobs']
        for name in ('hygiene', 'dco', 'pr-title'):
            route = jobs[name]['runs-on']
            self.assertIn('macos-15', route)
            self.assertIn('codevium-product', route)
        self.assertIn('CODEVIUM_HOSTED_SOURCE', jobs['c01-bootstrap']['if'])
        self.assertIn('foundation-v2-', self.workflow['concurrency']['group'])
        steps = jobs['hygiene']['steps']
        names = [s['name'] for s in steps]
        self.assertLess(names.index('Verify signed source approval'), names.index('Prepare cold source tools'))
        self.assertIn("env.HOSTED_SOURCE != 'true'", next(
            s['if'] for s in steps if s['name'] == 'Attach scoped local tool cache'))

    def test_signature_and_exact_binding(self):
        api = runpy.run_path(str(ROOT / 'tools/ci-hosted.py'))
        context = dict(repository='gonz0w/codevium', pr=18, head='a'*40, base='b'*40, tree='c'*40,
                       profile='macos-15-arm64', run=123)
        record = dict(**context, expires_at=1500, contracts={'README.md': {'kind': 'text', 'sha256': 'e'*64}},
                      toolchain_sha256='f'*64)
        with tempfile.TemporaryDirectory() as td:
            key = Path(td) / 'fixture'
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
            public = key.with_suffix('.pub').read_text().strip()
            body = api['sign'](record, key)
            verify = api['verify']
            self.assertEqual(verify(body, public, context, 1000), record)
            for field in context:
                with self.subTest(field=field), self.assertRaises(ValueError):
                    verify(body, public, {**context, field: 'changed'}, 1000)
            with self.assertRaises(ValueError):
                verify(body, public, context, 1500)
            forged = body.split()
            forged[1] = base64.b64encode(json.dumps({**record, 'expires_at': 1600}).encode()).decode()
            with self.assertRaises(ValueError):
                verify(' '.join(forged), public, context, 1000)

    def test_dossier_is_external_bound_and_source_only(self):
        import os
        import time
        from unittest.mock import patch
        import test_ci_actions

        fixture = test_ci_actions.ActionsFixture(methodName='runTest')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        api = runpy.run_path(str(ROOT / 'tools/ci-hosted.py'))
        # The disposable Git fixture has its own tiny verifier tree.
        adapter = runpy.run_path(str(ROOT / 'tools/ci_actions.py'))
        event, pr = fixture.event, fixture.event['pull_request']
        pr['draft'] = False
        pr['user']['id'] = event['repository']['owner']['id'] = 15675079
        pr['base']['repo']['id'] = pr['head']['repo']['id'] = event['repository']['id'] = 1419631179
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'event'
            path.write_text(json.dumps(event))
            env = dict(fixture.env, GITHUB_EVENT_PATH=str(path), GITHUB_REPOSITORY_ID='1419631179',
                       GITHUB_REPOSITORY_OWNER_ID='15675079', RUNNER_TOOL_CACHE=tmp,
                       HOSTED_PROFILE='v1', EXECUTOR_TYPE='github-hosted', GITHUB_RUN_ATTEMPT='1', GITHUB_RUN_ID='123',
                       GITHUB_REPOSITORY='gonz0w/codevium', REVIEW_KEY='fixture')
            record = dict(expires_at=int(time.time()) + 600, toolchain_sha256='a'*64,
                          contracts=fixture.fixture.policy['contracts'])
            from contextlib import chdir
            mask = os.umask(0o077)
            self.addCleanup(os.umask, mask)
            with chdir(fixture.repo), patch.dict(os.environ, env), patch.object(
                    runpy, 'run_path', return_value=adapter), patch.dict(
                    api['admit'].__globals__, approval=lambda *_: record):
                with patch('shutil.disk_usage') as usage:
                    usage.return_value.free = 1
                    with self.assertRaisesRegex(ValueError, 'reserve'):
                        api['admit']()
                api['admit']()
                dossier = adapter['load_dossier'](Path(tmp) / 'codevium/c01/admission.json', fixture.repo)
                self.assertIsNone(dossier['bootstrap'])
                self.assertEqual(dossier['trusted_revision'], pr['base']['sha'])
                record['contracts'] = {}
                with self.assertRaisesRegex(ValueError, 'qualification'):
                    api['admit']()

    def test_watcher_ignores_existing_run_and_refuses_changed_preview(self):
        from unittest.mock import patch
        api = runpy.run_path(str(ROOT / 'tools/ci-hosted.py'))
        review = dict(repository='gonz0w/codevium', pr=7, head='a'*40, base='b'*40, tree='c'*40,
                      profile='macos-15-arm64', expires_at=1600, contracts={}, toolchain_sha256='d'*64)
        pr = dict(state='open', draft=False, user=dict(id=15675079), merge_commit_sha='f'*40,
                  head=dict(repo=dict(full_name=review['repository']), ref='docs', sha=review['head']),
                  base=dict(ref='main', sha=review['base']))
        run = dict(id=8, run_attempt=1, status='queued', head_sha=review['head'],
                   head_branch='docs', pull_requests=[dict(number=7)])
        for tree in (review['tree'], 'e'*40):
            merge = dict(parents=[dict(sha=review[k]) for k in ('base', 'head')], tree=dict(sha=tree))
            data = [dict(total_count=1, workflow_runs=[dict(id=4)]),
                    dict(total_count=2, workflow_runs=[dict(id=4), run]), pr, merge]
            with patch('time.time', return_value=1000), patch('time.sleep'), patch(
                    'subprocess.check_output', side_effect=[json.dumps(x) for x in data]), patch.dict(
                    api['watch'].__globals__, sign=lambda record, _: record):
                if tree == review['tree']:
                    self.assertEqual(api['watch'](review, None)['run'], 8)
                else:
                    with self.assertRaisesRegex(ValueError, 'drift'):
                        api['watch'](review, None)

    def test_exact_policy_transition_is_separate(self):
        api = runpy.run_path(str(ROOT / 'tools/ci-hosted.py'))
        base, head, tree, patch = api['TRANSITION_BASE'], 'b'*40, 'c'*40, 'd'*64
        grant = '-'.join(['179', base, head, tree, patch])
        args = [179, base, head, tree]
        self.assertIsNone(api['transition']('v1', *args))
        self.assertEqual(api['transition'](grant, *args)['patch_sha256'], patch)
        for i in range(4):
            changed = args.copy()
            changed[i] = 180 if i == 0 else 'e'*40
            with self.assertRaises(ValueError):
                api['transition'](grant, *changed)
        with self.assertRaises(ValueError):
            api['transition'](grant[:-1], *args)
