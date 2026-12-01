# SPDX-License-Identifier: BSD-3-Clause
"""Exercise the product controller without dispatching a workflow or using a VM."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import test_ci_policy as fixtures


spec = importlib.util.spec_from_file_location('local_product_ci', Path(__file__).resolve().parents[1] / 'local-product-ci.py')
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)


class ProductControl(unittest.TestCase):
    def test_only_the_reviewed_merge_and_controller_are_admitted(self):
        fixture = fixtures.PolicyFixture(methodName='runTest')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.candidate()
        ctx = fixture.context
        with tempfile.TemporaryDirectory() as tmp:
            controller = Path(tmp) / 'controller'
            fixture.git('worktree', 'add', '--detach', str(controller), ctx['base'])
            fixture.git('checkout', '--detach', ctx['merge'])
            env = dict(GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_REF='refs/heads/main',
                       GITHUB_WORKFLOW_REF='gonz0w/codevium/.github/workflows/local-product.yml@refs/heads/main',
                       GITHUB_ACTOR_ID='15675079', GITHUB_REPOSITORY_OWNER_ID='15675079',
                       GITHUB_REPOSITORY='gonz0w/codevium', GITHUB_REPOSITORY_ID='1419631179',
                       GITHUB_SHA=ctx['base'], GITHUB_WORKFLOW_SHA=ctx['base'], PRODUCT_PR='54',
                       RUNNER_NAME='codevium-local-product', GITHUB_RUN_ID='321', GITHUB_RUN_ATTEMPT='1')
            repo = {'id': 1419631179}
            pr = dict(state='open', number=54, user={'id': 15675079}, merge_commit_sha=ctx['merge'],
                      base=dict(sha=ctx['base'], ref='main', repo=repo), head=dict(sha=ctx['head'], repo=repo))
            binding = ci.check_binding(pr, env, controller, fixture.repo)
            packet = dict(binding=binding, expires_at=2000)
            self.assertEqual(ci.admit(packet, binding, 1000), 2000)
            for field in binding:
                with self.subTest(field=field), self.assertRaises(ValueError):
                    ci.admit(dict(packet, binding={**binding, field: 'different'}), binding, 1000)
            for expires in (1000, 3401, True):
                with self.subTest(expires=expires), self.assertRaises(ValueError):
                    ci.admit(dict(packet, expires_at=expires), binding, 1000)
            for change in ({'GITHUB_SHA': ctx['head']}, {'GITHUB_RUN_ATTEMPT': '2'},
                           {'RUNNER_NAME': 'codevium-local-codevium'}, {'GITHUB_REF': 'refs/heads/topic'}):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    ci.check_binding(pr, {**env, **change}, controller, fixture.repo)
            with self.assertRaises(ValueError):
                ci.check_binding({**pr, 'merge_commit_sha': ctx['head']}, env, controller, fixture.repo)

            event = dict(env, GITHUB_EVENT_NAME='pull_request', GITHUB_REF='refs/pull/54/merge',
                         GITHUB_WORKFLOW_REF='gonz0w/codevium/.github/workflows/repository.yml@refs/pull/54/merge',
                         GITHUB_WORKFLOW_SHA=ctx['merge'], GITHUB_SHA=ctx['merge'])
            pr['labels'] = [{'name': 'codevium-product'}]
            live = ci.check_binding(pr, event, controller, fixture.repo)
            self.assertEqual((live['controller'], live['workflow'], live['event']),
                             (ctx['base'], ctx['merge'], 'pull_request'))
            with self.assertRaises(ValueError):
                ci.admit(packet, live, 1000)
            for change in ({'GITHUB_SHA': ctx['base']}, {'GITHUB_REF': 'refs/heads/main'},
                           {'GITHUB_WORKFLOW_SHA': ctx['head']}):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    ci.check_binding(pr, {**event, **change}, controller, fixture.repo)
            with self.assertRaises(ValueError):
                ci.check_binding({**pr, 'labels': []}, event, controller, fixture.repo)

    def test_make_runs_both_targets_and_propagates_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            for final, success in [('true', True), ('false', False)]:
                (repo / 'Makefile').write_text('tools:\n\t@echo bootstrap\nverify:\n\t@echo verify\n\t@' + final + '\n')
                with (repo / 'log').open('wb') as log:
                    if success:
                        ci.execute(repo, {'PATH': '/usr/bin:/bin'}, log, time.monotonic()+10)
                    else:
                        with self.assertRaises(ValueError):
                            ci.execute(repo, {'PATH': '/usr/bin:/bin'}, log, time.monotonic()+10)
                markers = [line for line in (repo / 'log').read_text().splitlines() if line in ('bootstrap', 'verify')]
                self.assertEqual(markers, ['bootstrap', 'verify'])

    def test_make_preserves_source_modes_under_private_controller_mask(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / 'Makefile').write_text('tools:\n\t@touch source.go\nverify:\n\t@mkdir module\n')
            old = os.umask(0o077)
            try:
                with (repo / 'commands.log').open('xb') as log:
                    ci.execute(repo, {'PATH': '/usr/bin:/bin'}, log, time.monotonic() + 10)
                (repo / 'receipt').touch()
            finally:
                os.umask(old)
            for name, mode in [('commands.log', 0o600), ('receipt', 0o600),
                               ('source.go', 0o644), ('module', 0o755)]:
                self.assertEqual((repo / name).stat().st_mode & 0o777, mode)

    def test_one_attempt_retains_slot_after_failure_or_drift(self):
        for outcome in ('pass', 'command_failure', 'expiry', 'drift', 'active', 'consumed', 'stale_tools'):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                directory = root / '123'
                directory.mkdir()
                candidate = root / 'candidate'
                candidate.mkdir()
                initial = {'run': '123', 'merge': '1' * 40}
                packet = directory / 'admission.json'
                packet.write_text(json.dumps({'binding': initial, 'expires_at': int(time.time()) + 500}))
                packet.chmod(0o600)
                current = Mock(side_effect=[initial, {} if outcome == 'drift' else initial])
                active = root / 'active'
                started = directory / 'started'
                if outcome == 'active':
                    active.write_text('other')
                if outcome == 'consumed':
                    started.touch()
                if outcome == 'stale_tools':
                    (candidate / '.tools').mkdir()
                env = {'GITHUB_RUN_ID': '123', 'PATH': '/usr/bin:/bin', 'GH_TOKEN': 'fictional'}
                with patch.object(ci, 'git', return_value=''), patch.object(ci, 'execute') as run, \
                     patch.object(ci, 'collect', return_value={}), patch.object(ci.time, 'time') as clock:
                    now = json.loads(packet.read_bytes())['expires_at'] - 500
                    clock.side_effect = [now, now, now + (501 if outcome == 'expiry' else 5)]
                    if outcome == 'command_failure':
                        run.side_effect = RuntimeError('command failed')
                    def launch():
                        ci.run_admitted(candidate, root, directory, packet, current, env)
                    if outcome == 'pass':
                        launch()
                    else:
                        with self.assertRaises((ValueError, OSError, RuntimeError)):
                            launch()
                    if outcome in ('active', 'consumed', 'stale_tools'):
                        run.assert_not_called()
                    else:
                        self.assertNotIn('GH_TOKEN', run.call_args.args[1])
                self.assertEqual((directory / 'completed.json').exists(), outcome == 'pass')
                self.assertEqual(active.exists(), outcome in ('drift', 'expiry', 'command_failure', 'active'))
                if outcome == 'active':
                    self.assertEqual(active.read_text(), 'other')
                if outcome in ('pass', 'command_failure', 'expiry', 'drift'):
                    self.assertTrue(started.exists())

    def test_require_current_product_observations_and_guest_absence(self):
        head = '1' * 40
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            evidence = repo / 'evidence'
            evidence.mkdir()
            lab = repo / '.tools/server-contracts' / ('2' * 32)
            lab.mkdir(parents=True)
            name = 'codevium-b02-' + 'a' * 16
            def write(path, value):
                path.write_text(json.dumps(value))
            write(repo/'.tools/product-results.json', {'candidate': head})
            write(lab/'candidate.json', {'base':head})
            write(lab/'result.json', {'passed':True,'returncode':0})
            write(lab/'cleanup.json', {'container_absent':True,'volume_absent':True})
            write(lab/'owner.json', {'name':name,'volume':name+'-data','directory':'/var/tmp/'+name})
            write(lab/'inputs.json', {})
            sample = {'owned_data_bytes':200, 'vm_free_bytes':5 << 30}
            for samples in ([], [{'observer_error':'TimeoutError'}], [{**sample,'vm_free_bytes':0}]):
                write(lab/'resources.json', samples)
                with self.assertRaises((ValueError, KeyError)):
                    ci.collect(repo,evidence,head)
            write(lab/'resources.json',[sample])
            with patch.object(ci.subprocess, 'check_output', return_value=name+'\n') as inventory:
                with self.assertRaisesRegex(ValueError, 'guest cleanup'):
                    ci.collect(repo, evidence, head)
                inventory.return_value = ''
                with patch.object(ci.subprocess, 'run') as directory_check:
                    self.assertEqual(ci.collect(repo, evidence, head)['lab'], lab.name)
                    self.assertTrue(directory_check.call_args.kwargs['check'])
            with self.assertRaises(ValueError):
                ci.collect(repo,evidence,'3'*40)
