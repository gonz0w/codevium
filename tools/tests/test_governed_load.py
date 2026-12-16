# SPDX-License-Identifier: BSD-3-Clause
"""Recheck the recorded worker lane independently of the test-binary summary."""
import hashlib
import json
from pathlib import Path
import re
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = runpy.run_path(str(ROOT / 'tools/server-contracts.py'))
ARCHIVE = ROOT / 'docs/implementation/server-read-api/evidence'


class GovernedLoad(unittest.TestCase):
    def test_governed_records(self):
        for run, seconds, scheduled in [
                ('3b0de3a2c10242bb9b211ca684635f62', 90, False),
                ('880e911ca3e54f1bb7d095e37d016d86', 1800, False),
                ('be221e8fa3314b80990869c0b0cce3c6', 90, True),
                ('b1e0ddf055db4d1aa66b84bbeca52d7a', 1800, True),
                ('678195556d094315b761e3d1604cd43e', 90, True)]:
            with self.subTest(run=run):
                directory = ARCHIVE / run
                report = json.loads((directory / 'result.json').read_bytes())
                self.assertTrue(report['passed'])
                self.assertEqual(report['database_memory_events']['oom_kill'], 0)
                self.assertLessEqual(report['database_cgroup_peak_bytes'], 8 << 30)
                self.assertLessEqual(report['final_owned_data_bytes'], 24 << 30)
                self.check_output((directory / 'contracts.stdout').read_text(), seconds, scheduled)

    def check_output(self, output, seconds, scheduled):
        window = 'governed-sustained' if seconds == 1800 else 'governed-preflight'
        case = CONTRACTS['contract_test'](False, False, window=window)
        verify = CONTRACTS['require_test_pass']
        if not scheduled:
            # The first campaign seeded owned jobs. It cannot qualify the scheduler.
            with self.assertRaisesRegex(ValueError, 'worker queue census'):
                verify(output, case)
        else:
            with self.assertRaisesRegex(ValueError, 'worker queue census'):
                verify(output.replace('400 free slots', '399 free slots'), case)
        verify(output, case, scheduled=scheduled)
        for marker in (f'verified {seconds} governed deliveries', '120 overlapping pairs', '15 stale responses',
                       'one quiet-project build', 'leased checkpoint receipt'):
            with self.assertRaises(ValueError):
                verify(output.replace(marker, 'missing'), case, scheduled=scheduled)
        controllers = re.findall(r'controller (\d+) pid (\d+) slots 4$', output, re.MULTILINE)
        self.assertEqual([int(i) for i, _ in controllers], list(range(4)))
        self.assertEqual(len({pid for _, pid in controllers}), 4)
        capacity = re.findall(r'capacity 32 completions in ([0-9.]+)s rate', output)
        self.assertEqual(len(capacity), 1)
        self.assertGreaterEqual(32 / float(capacity[0]), 1.25)
        rows = [json.loads(line.split('governed record ', 1)[1]) for line in output.splitlines()
                if 'governed record ' in line]
        jobs = {row['N']: row for row in rows}
        self.assertEqual(len(rows), len(jobs))
        self.assertEqual(set(jobs), set(range(seconds)) | {2000, 2001} | set(range(2010, 2015)) | set(range(2100, 2132)))
        self.assertEqual(jobs[2000]['Evidence'], jobs[2001]['Prior'])
        self.assertEqual(jobs[2000]['Base'], jobs[2001]['Base'])
        self.assertNotEqual(jobs[2000]['Tree'], jobs[2001]['Tree'])
        for field in ('Digest', 'Blob', 'Source', 'Evidence', 'Revision', 'Operation'):
            self.assertEqual(len({row[field] for row in rows}), len(rows), field)
        for n, record in jobs.items():
            self.assertEqual(record['PID'], int(controllers[n % 4][1]))
            self.assertFalse(record['Failure'])
            self.assertTrue(0 < record['CPU'] <= 12_000_000_000)
            self.assertTrue(0 <= record['Lag'] <= 1_000_000_000)
            self.assertTrue(record['Lag'] < record['Wall'] <= 10_000_000_000)
            seed = 2000 if n == 2001 else n
            self.assertEqual(record['Values'], [
                int.from_bytes(hashlib.sha256(f'CV-T17/51/{seed}/{i}'.encode()).digest()[:4], 'big')
                for i in range(8)])
            self.assertEqual(len(record['Members']), 8)
            self.assertEqual(len(set(record['Members'])), 8)
            self.assertEqual(len(record['Revision']), 0 if n == 2000 else 64)
            self.assertEqual(len(record['Operation']), 0 if n == 2000 else 32)
            transfers = record['Transfers']
            if scheduled:
                self.assertIn(record['ClaimAttempts'], (1, 2, 3))
                self.assertGreater(record['ClaimTime'], 0)
                self.assertEqual(transfers[0]['Route'], '/load/enqueue')
                self.assertEqual(transfers[0]['Code'], 200)
                elapsed = transfers[1]['At'] - transfers[0]['At']
                self.assertGreaterEqual(elapsed, transfers[0]['Elapsed'] + record['ClaimTime'])
                self.assertLessEqual(elapsed, record['Lag'])
                transfers = transfers[1:]
            self.assertEqual([x['Route'] for x in transfers],
                             ['/load/build', 'upload', 'download'] + ['/load/promote'] * (16 if n == 2001 else 1)
                             + ([] if n == 2000 else ['/load/observe']))
            self.assertEqual(sorted(x['Code'] for x in transfers),
                             [200] * (4 if n == 2000 else 5) + [409] * (15 if n == 2001 else 0))
            self.assertEqual(transfers[0]['Received'], 1 << 20)
            self.assertEqual(transfers[1]['Sent'], 4 << 20)
            self.assertEqual(transfers[2]['Received'], 4 << 20)
        passed = seconds + 38
        self.assertIn(f'SQL accepted observed artifacts projects evidence uploads closed balanced '
                      f'{passed} {passed} {passed} {200 if seconds == 1800 else 122} '
                      f'{passed+1} {passed+1} {passed+1} 200', output)
