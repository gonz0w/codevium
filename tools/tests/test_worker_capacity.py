# SPDX-License-Identifier: BSD-3-Clause
"""Independent planning examples for the first worker. No guest or compiler."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / 'worker-capacity.py'
MIB = 1 << 20


class WorkerCapacity(unittest.TestCase):
    def check(self, expected, *args):
        result = subprocess.run([sys.executable, str(TOOL), *map(str, args)],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, expected, result.stderr)
        if expected == 2:
            self.assertEqual(result.stdout, '')
            return
        row = json.loads(result.stdout)
        self.assertEqual(row['planning_fit'], expected == 0)
        self.assertFalse(row['native_qualified'])
        return row

    def test_fixture_retains_separate_steady_and_hot_counts(self):
        r = self.check(0, '--artifact-bytes', 4 * MIB)
        self.assertEqual(r['round_robin_artifacts_per_project'], 9)
        self.assertEqual(r['stress_artifacts_per_hot_project'], 90)
        self.assertEqual(r['artifact_transfer_bytes_per_second'], 8 * MIB)
        self.assertEqual(r['full_artifact_reservations_per_api'], 8)
        self.assertEqual(r['stress_project_payload_bytes'], 90 * 4 * MIB + (326 + 10500) * 8192)
        self.assertEqual(r['steady_payload_bytes'], 200 * 326 * 8192 + 180000 * 8192 + 1800 * 4 * MIB)

    def test_bursts_keep_heartbeat_and_delivery_rates_fixed(self):
        r = self.check(0, '--artifact-bytes', 4 * MIB)
        # 6 x 30 seconds x 500 extra requests, 1/6 uploads and 1/6 checkpoints.
        self.assertEqual(r['burst_extra_payload_bytes'], 30000 * 8192)
        self.assertEqual(r['burst_window_payload_bytes'], r['steady_payload_bytes'] + 30000 * 8192)
        self.assertEqual(r['round_robin_hot_project_payload_bytes'], 9 * 4 * MIB + 10826 * 8192)
        self.assertEqual(r['stress_project_headroom_bytes'], 512 * MIB - 90 * 4 * MIB - 10826 * 8192)

    def test_historical_service_breaks_transfer_and_stress_quota(self):
        r = self.check(1, '--artifact-bytes', 5779626)
        self.assertEqual(r['artifact_transfer_bytes_per_second'], 11559252)
        self.assertEqual(r['full_artifact_reservations_per_api'], 5)
        self.assertEqual(r['stress_project_headroom_bytes'], 512 * MIB - 90 * 5779626 - 10826 * 8192)
        self.assertEqual(set(r['exceeded']), {'planning_artifact', 'artifact_transfer', 'stress_project_quota'})

    def test_eight_mib_proposal_exposes_costs_beyond_the_artifact_limit(self):
        r = self.check(1, '--artifact-bytes', 8 * MIB)
        self.assertEqual(r['artifact_transfer_bytes_per_second'], 16 * MIB)
        self.assertEqual(r['full_artifact_reservations_per_api'], 4)
        self.assertEqual(r['stress_project_headroom_bytes'], -306790400)
        self.assertEqual(r['burst_window_payload_bytes'], 17353932800)
        self.assertEqual(set(r['exceeded']), {'planning_artifact', 'artifact_transfer', 'stress_project_quota'})

    def test_overage_and_protocol_are_independent(self):
        r = self.check(1, '--artifact-bytes', 4 * MIB + 1)
        self.assertEqual(set(r['exceeded']), {'planning_artifact', 'artifact_transfer'})
        self.assertNotIn('worker_protocol', self.check(1, '--artifact-bytes', 16 * MIB)['exceeded'])
        self.assertIn('worker_protocol', self.check(1, '--artifact-bytes', 16 * MIB + 1)['exceeded'])
        self.assertIn('content_object', self.check(1, '--artifact-bytes', 32 * MIB + 1)['exceeded'])

    def test_rejects_changed_budget_before_calculating(self):
        tool = runpy.run_path(str(TOOL))
        raw = tool['BUDGET'].read_bytes().replace(b'4194304', b'8388608')
        with self.assertRaisesRegex(ValueError, 'B02 budget changed'):
            tool['plan'](8 * MIB, raw)

    def test_quota_boundaries_and_reservation_pressure(self):
        maximum = (512 * MIB - 10826 * 8192) // 90
        self.assertNotIn('stress_project_quota', self.check(1, '--artifact-bytes', maximum)['exceeded'])
        self.assertIn('stress_project_quota', self.check(1, '--artifact-bytes', maximum + 1)['exceeded'])
        r = self.check(1, '--artifact-bytes', 32 * MIB + 1)
        self.assertEqual(r['full_artifact_reservations_per_api'], 0)
        self.assertIn('single_api_reservation', r['exceeded'])

    def test_file_size_only_and_bad_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / 'service'
            with p.open('wb') as f:
                f.truncate(8 * MIB)
            self.assertEqual(self.check(1, '--artifact', p), self.check(1, '--artifact-bytes', 8 * MIB))
            link = p.with_suffix('.link')
            link.symlink_to(p)
            for name in (directory, link, p.with_suffix('.absent')):
                self.check(2, '--artifact', name)
            self.check(2, '--artifact', p, '--artifact-bytes', 1)
        for value in (0, -1, '1.5', 'unknown'):
            self.check(2, '--artifact-bytes', value)
