# SPDX-License-Identifier: BSD-3-Clause
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest import mock

MODULE = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'native-resource/measure.py'))
PRODUCT = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'product-check.py'))


class NativeResourceTests(unittest.TestCase):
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
            self.assertEqual(sorted(row['agent_order']), [0, 1, 2])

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
