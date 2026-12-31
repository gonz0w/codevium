# SPDX-License-Identifier: BSD-3-Clause
import json
import hashlib
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

MODULE = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'native-resource/measure.py'))
PRODUCT = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'product-check.py'))


class NativeResourceTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'darwin', 'native observer trace sink')
    def test_trace_drain_preserves_order_and_rejects_incomplete_output(self):
        source = Path(__file__).resolve().parents[1] / 'native-resource/trace_test.c'
        with tempfile.TemporaryDirectory() as directory:
            probe = Path(directory) / 'trace-test'
            subprocess.run(['/usr/bin/clang', '-std=c11', '-D_DARWIN_C_SOURCE', '-Wall', '-Wextra',
                            '-Werror', str(source), '-o', str(probe)], check=True, timeout=30)
            for case in ('ordered', 'overflow', 'write', 'close'):
                with self.subTest(case=case):
                    capacity = subprocess.check_output([str(probe), case], timeout=5)
                    self.assertEqual(int(capacity), MODULE['TRACE_PENDING_BYTES'])

    def test_pending_trace_bytes_count_only_before_drain(self):
        with tempfile.TemporaryDirectory() as directory:
            measurement = MODULE['Measurement'].__new__(MODULE['Measurement'])
            measurement.directory = Path(directory)
            measurement.caches = set()
            measurement.disk_samples = []
            (measurement.directory / 'trace').write_bytes(b'abc')
            measurement._disk_sample()
            measurement._disk_sample(drained=True)
            self.assertEqual([row[1] for row in measurement.disk_samples], [3 + 5 * 65536, 3])

    def test_current_matrix_pass_is_independent_of_retained_history(self):
        budgets = json.loads((Path(__file__).resolve().parents[2] / 'docs/milestones/M2-local-kernel/budgets.json').read_text())
        metric_names = ('control_rss_bytes', 'trusted_executor_rss_bytes', 'control_cpu_seconds_upper_bound',
                        'trusted_build_cpu_seconds_upper_bound', 'trusted_build_user_seconds', 'trusted_build_system_seconds',
                        'managed_peak_bytes', 'scenario_ms_excluding_build', 'max_sample_gap_ms',
                        'trusted_build_ms', 'max_terminal_visibility_gap_ms')
        for kind, count in (('interrupted', 6), ('native', 30)):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / '.tools').mkdir()
                policy = root / 'docs/milestones/M2-local-kernel'
                policy.mkdir(parents=True)
                (policy / 'budgets.json').write_text(json.dumps(budgets))
                inputs = {'test-source': 'fixed'}
                path = root / ('.tools/' + kind + '-scenarios.json')
                previous = json.dumps(dict(input_sha256=inputs, all_runs_passed=False,
                                           runs=[dict(failures=['original sampling failure'])])) + '\n'
                path.write_text(previous)
                metrics = {key: 1 for key in metric_names}
                metrics['build_waits'] = []
                result = dict(resources=metrics, resource_trace=[])
                function = PRODUCT['exercise_interrupted_qualification' if kind == 'interrupted' else 'exercise_qualification']
                with mock.patch.dict(function.__globals__, ROOT=root, inputs=lambda: inputs,
                                     run=lambda *args: 'test-candidate',
                                     exercise_validation=mock.Mock(return_value=result),
                                     interrupted_failures=lambda result, _: PRODUCT['metric_failures'](result['resources'], budgets),
                                     resource_failures=lambda result, _: PRODUCT['metric_failures'](result['resources'], budgets)):
                    for _ in range(2):
                        function('binary', {}, inputs, False, {}, 'native-probe')
                        current = json.loads(path.read_text())
                        self.assertTrue(current['all_runs_passed'])
                        self.assertTrue(current['unresolved_prior_same_input_failure'])
                        self.assertEqual(len(current['runs']), count)
                    # A fresh numerical violation still fails, with every outcome retained.
                    metrics['max_sample_gap_ms'] = 50.001
                    with self.assertRaises(SystemExit):
                        function('binary', {}, inputs, False, {}, 'native-probe')
                current = json.loads(path.read_text())
                self.assertFalse(current['all_runs_passed'])
                self.assertTrue(all('sampling outside budget' in row['failures'][0] for row in current['runs']))
                prefix = 'failed-interrupted-' if kind == 'interrupted' else 'failed-qualification-'
                archive = root / ('.tools/' + prefix + hashlib.sha256(previous.encode()).hexdigest()[:16] + '.json')
                self.assertEqual(archive.read_text(), previous)

    def test_control_waits_cannot_substitute_foreign_or_duplicate_processes(self):
        measurement = MODULE['Measurement'].__new__(MODULE['Measurement'])
        measurement.control_pids = [11, 12]
        measurement.wait_usage = [dict(pid=11), dict(pid=12)]
        measurement._verify_waits()
        for receipts in ([dict(pid=11)], [dict(pid=11), dict(pid=11)], [dict(pid=11), dict(pid=13)]):
            with self.subTest(receipts=receipts):
                measurement.wait_usage = receipts
                with self.assertRaisesRegex(ValueError, 'control-root wait'):
                    measurement._verify_waits()

    def interrupted(self):
        return dict(started_ns=100, retired_ns=2000000100, cpu_count=4, cpu_count_end=4,
                    retired_sessions=[dict(id='owned-session', group=123, absent=True)])

    def test_lost_wait_is_charged_full_capacity(self):
        result = MODULE['build_accounting']([], self.interrupted())
        self.assertEqual(result['trusted_build_cpu_ns_upper_bound'], 8000000000)
        self.assertEqual(result['waited_build_cpu_ns'], 0)
        self.assertEqual(result['waited_build_user_seconds'], 0)
        self.assertFalse(result['wait_cpu_complete'])
        self.assertNotIn('trusted_build_user_seconds', result)

    def test_wait_cpu_is_added_without_refunding_overlap(self):
        receipt = dict(waited=True, exit_code=-1, user_us=300000, system_us=200000,
                       max_rss_bytes=4096, elapsed_ns=1000000000)
        result = MODULE['build_accounting']([receipt], self.interrupted())
        self.assertEqual(result['trusted_build_cpu_ns_upper_bound'], 8500000000)
        self.assertEqual(result['build_waits'][0]['exit_code'], -1)

    def test_missing_retirement_or_changed_capacity_cannot_pass(self):
        for change in (dict(retired_sessions=[]), dict(cpu_count_end=8), dict(retired_ns=50),
                       dict(cpu_count=0), dict(retired_sessions=[dict(id='owned', group=1, absent=False)])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                MODULE['build_accounting']([], dict(self.interrupted(), **change))

    def test_missing_waits_still_fail_normal_qualification(self):
        with self.assertRaises(ValueError):
            MODULE['build_accounting']([])

    def test_build_gate_uses_capacity_bound_with_no_wait_receipt(self):
        budgets = json.loads((Path(__file__).resolve().parents[2] / 'docs/milestones/M2-local-kernel/budgets.json').read_text())
        metrics = dict(control_rss_bytes=1, trusted_executor_rss_bytes=1, control_cpu_seconds_upper_bound=0,
                       trusted_build_cpu_seconds_upper_bound=181, trusted_build_user_seconds=0, trusted_build_system_seconds=0,
                       managed_peak_bytes=1, scenario_ms_excluding_build=1, max_sample_gap_ms=5,
                       max_terminal_visibility_gap_ms=0, build_waits=[])
        failures = PRODUCT['metric_failures'](metrics, budgets)
        self.assertTrue(any('trusted build CPU upper bound' in failure for failure in failures))

    def test_interrupted_matrix_retains_all_failures(self):
        function = PRODUCT['exercise_interrupted_qualification']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '.tools').mkdir()
            path = root / 'docs/milestones/M2-local-kernel'
            path.mkdir(parents=True)
            (path / 'budgets.json').write_text('{}')
            inputs = {'test-source': 'fixed'}
            with mock.patch.dict(function.__globals__, ROOT=root, inputs=lambda: inputs,
                                 run=lambda *args: 'test-candidate',
                                 exercise_validation=mock.Mock(side_effect=ValueError('deliberate case failure'))):
                with self.assertRaises(SystemExit):
                    function('binary', {}, inputs, False, {}, 'native-probe')
            result = json.loads((root / '.tools/interrupted-scenarios.json').read_text())
            self.assertFalse(result['all_runs_passed'])
            self.assertEqual({row['schedule'] for row in result['runs']},
                             {'controller', 'delivery-controller', 'verifier', 'cancel', 'rotation', 'budget'})
            self.assertTrue(all(row['failures'] == ['deliberate case failure'] for row in result['runs']))

    @unittest.skipUnless(sys.platform == 'darwin', 'native macOS qualification guard')
    def test_owned_power_assertions_release_on_failure(self):
        guard_pid = None
        with self.assertRaisesRegex(RuntimeError, 'deliberate qualification failure'):
            with PRODUCT['qualification_power']() as power:
                guard_pid = power['pid']
                self.assertEqual(power['assertions'], ['PreventSystemSleep', 'PreventUserIdleSystemSleep'])
                os.kill(guard_pid, 0)
                raise RuntimeError('deliberate qualification failure')
        self.assertIsNotNone(guard_pid)
        with self.assertRaises(ProcessLookupError):
            os.kill(guard_pid, 0)

    def rows(self):
        rows = []
        for tick in (100, 200):
            rows.append(dict(tick_ns=tick))
            for pid, role, rss in ((10, 0, 1000), (20, 1, 2000), (21, 1, 3000)):
                rows.append(dict(pid=pid, birth=pid, role=role, time_ns=tick, live=True,
                                 rss=rss, user_ns=tick, system_ns=tick // 2))
        rows.append(dict(tick_ns=300))
        for pid, role in ((10, 0), (20, 1), (21, 1)):
            rows.append(dict(pid=pid, birth=pid, role=role, time_ns=300, live=False))
        return rows

    def summarize(self, rows):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'samples'
            path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
            return MODULE['summarize_processes'](path, [10], 4)

    def test_descendant_rss_and_exit_tail_bound(self):
        rows = self.rows()
        rows[4].update(previous_work_ns=40, previous_wait_ns=60)
        summary, trace = self.summarize(rows)
        self.assertEqual(summary['trusted_executor_rss_bytes'], 5000)
        self.assertEqual(summary['control_rss_bytes'], 1000)
        self.assertAlmostEqual(summary['control_cpu_seconds_upper_bound'], 700 / 1e9)
        self.assertEqual(len(trace), 3)
        self.assertEqual(summary['max_observer_work_ms'], .00004)
        self.assertEqual(summary['max_observer_wait_ms'], .00006)

    def test_missing_live_and_invalid_data_cannot_pass(self):
        cases = []
        rows = self.rows()
        cases.append(rows[:-1])  # An executor has no proven exit.
        rows = self.rows()
        rows[5]['user_ns'] = -1
        cases.append(rows)
        rows = self.rows()
        rows[0]['previous_work_ns'] = -1
        cases.append(rows)
        rows = [r for r in self.rows() if r.get('pid') != 10]
        cases.append(rows)
        rows = self.rows()
        rows[-1] = dict(rows[-1], live=True, user_ns=400, system_ns=100, rss=1000)
        cases.append(rows)
        for rows in cases:
            with self.subTest(rows=rows):
                with self.assertRaises(ValueError):
                    self.summarize(rows)

    def test_counter_reset_charges_earlier_segment(self):
        rows = self.rows()
        rows[5]['user_ns'] = 50
        summary, _ = self.summarize(rows)
        self.assertEqual(summary['control_cpu_counter_segments'], 2)
        self.assertAlmostEqual(summary['control_user_seconds_sampled'], 150/1e9)
        self.assertAlmostEqual(summary['control_transition_cpu_bound_seconds'], 400/1e9)
        self.assertAlmostEqual(summary['control_cpu_seconds_upper_bound'], 1100/1e9)

    def test_exit_permission_gap_does_not_prove_absence(self):
        rows = self.rows()
        rows[-3] = dict(pid=10, birth=10, role=0, time_ns=300, unreadable=True)
        with self.assertRaises(ValueError):
            self.summarize(rows)

    def test_kernel_exit_snapshot_does_not_prove_pid_absence(self):
        rows = self.rows()
        rows[5]['kernel_exited'] = True
        del rows[-3]
        with self.assertRaises(ValueError):
            self.summarize(rows)

    def test_terminal_visibility_is_separate_but_cpu_gap_is_charged(self):
        rows = self.rows()[:8]
        for tick in range(10000200, 300000201, 10000000):
            rows.append(dict(tick_ns=tick))
        for pid, role in ((10, 0), (20, 1), (21, 1)):
            rows.append(dict(pid=pid, birth=pid, role=role, time_ns=300000200, live=False))
        summary, _ = self.summarize(rows)
        self.assertAlmostEqual(summary['max_terminal_visibility_gap_ms'], 300)
        self.assertLess(summary['max_sample_gap_ms'], 50)
        self.assertGreater(summary['control_cpu_seconds_upper_bound'], 1.2)
        # If a process is observed active again, that same long read gap is
        # still an active-sampling failure; it cannot be relabeled retirement.
        rows.insert(-3, dict(pid=10, birth=10, role=0, time_ns=300000200,
                             live=True, rss=1000, user_ns=1000, system_ns=500))
        summary, _ = self.summarize(rows)
        self.assertGreater(summary['max_sample_gap_ms'], 50)

    def test_seed_matrix_is_replayable_and_covers_both_provider_faults(self):
        schedules = [PRODUCT['qualification_schedule'](seed, rep) for seed in (17, 29, 43) for rep in range(10)]
        self.assertEqual(len(schedules), 30)
        self.assertEqual(schedules, [PRODUCT['qualification_schedule'](row['seed'], row['repetition']) for row in schedules])
        self.assertEqual({row['lost_reply_fault'] for row in schedules}, {'drop-next', 'exit-after-effect'})
        self.assertEqual({row['drift_adapter'] for row in schedules}, {'alpha', 'beta'})
        for row in schedules:
            self.assertEqual(sorted(row['agent_order']), list(range(8)))
        self.assertEqual(sorted(PRODUCT['qualification_schedule'](17, 0, builders=3)['agent_order']), [0, 1, 2])

    def test_interrupted_checkpoint_preserves_prior_completed_results(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'progress.json'
            first = dict(schema='test', all_runs_passed=False, runs=[dict(failures=['retained failure'])])
            PRODUCT['write_qualification'](path, first)
            with mock.patch('os.replace', side_effect=OSError('simulated interruption before publication')):
                with self.assertRaises(OSError):
                    PRODUCT['write_qualification'](path, dict(schema='test', all_runs_passed=True, runs=[]))
            self.assertEqual(json.loads(path.read_text()), first)

    def test_hardlink_inventory_and_no_symlink_following(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'blob').write_bytes(b'once')
            os.link(root / 'blob', root / 'artifact')
            self.assertEqual(MODULE['unique_bytes']([root]), 4)
            os.symlink(root / 'blob', root / 'alias')
            with self.assertRaises(ValueError):
                MODULE['unique_bytes']([root])
