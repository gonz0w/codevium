# SPDX-License-Identifier: BSD-3-Clause
"""Exercise the independent saturation audit against the preserved run."""
import json
from pathlib import Path
import re
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[2]
DRIVER = runpy.run_path(str(ROOT / 'tools/server-contracts.py'))
ARCHIVE = ROOT / 'docs/implementation/server-read-api/evidence'


class Saturation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = ARCHIVE / '809c99657c264d428ea154a0b1459c36'
        cls.output = (cls.directory / 'contracts.stdout').read_text()
        cls.case = DRIVER['contract_test'](False, False, window='governed-saturation')

    def test_recorded_saturation(self):
        for run in (self.directory.name, '2c98b96cddcb44d291f923769e8464f8'):
            with self.subTest(run=run):
                self.check_run(ARCHIVE / run)

    def check_run(self, directory):
        output = (directory / 'contracts.stdout').read_text()
        report = json.loads((directory / 'result.json').read_text())
        self.assertTrue(report['passed'])
        capacity = re.findall(r'capacity 32 completions in ([0-9.]+)s rate', output)
        self.assertEqual(len(capacity), 1)
        self.assertGreaterEqual(32 / float(capacity[0]), 1.25)
        self.assertEqual(output.count('saturation HTTP 2404 calls,'), 1)
        self.assertEqual(len(re.findall(r'worker pid \d+ killed false RSS [1-9]\d* bytes', output)), 4)
        self.assertEqual(len(re.findall(r'worker pid \d+ killed true RSS [1-9]\d* bytes', output)), 1)
        workers = list(map(int, re.findall(r'worker pid \d+ killed \w+ RSS (\d+) bytes', output)))
        self.assertLessEqual(sum(workers), 1 << 30)
        self.assertIn(f'worker RSS sum {sum(workers)}', output)
        self.assertEqual(report['native_process_resources'], DRIVER['resource_evidence'](output))
        self.assertEqual(self.case, 'TestPostgresSaturationAPI')
        DRIVER['require_test_pass'](output, self.case)
        self.assertEqual(report['queue_cgroup'], DRIVER['saturation_resources'](output))
        self.assertEqual(report['database_memory_events']['oom_kill'], 0)
        self.assertLessEqual(report['database_cgroup_peak_bytes'], 8 << 30)
        self.assertLessEqual(report['final_owned_data_bytes'], 24 << 30)

    def test_missing_or_altered_evidence(self):
        verify = DRIVER['require_test_pass']
        for pattern, replacement in [
                ('overflow 3400', 'overflow 3401'), ('stale promotion rejected', 'missing'),
                ('401 claims', '402 claims'), ('API recovered original receipt', 'missing'),
                ('saturation record ', 'missing '), ('"Epoch":2', '"Epoch":1'),
                (r'"Ticket":\d+', '"Ticket":0'), (r'"Wait":\d+', '"Wait":400000000001'),
                (r'"PID":\d+(?=,"Ticket")', '"PID":0'), ('max opportunity gap 200,', 'max opportunity gap 199,'),
                ('oom_kill 0', 'oom_kill 1'), (r'cpu_us \d+', 'cpu_us 0'),
                (r'queue cgroup peak \d+', 'queue cgroup peak 17179869185')]:
            with self.subTest(pattern=pattern):
                changed = re.sub(pattern, replacement, self.output, count=1)
                self.assertNotEqual(changed, self.output)
                with self.assertRaises(ValueError):
                    verify(changed, self.case)

    def test_compiler_and_database_loss(self):
        case = DRIVER['contract_test'](False, False, window='governed-recovery')
        self.assertEqual(case, 'TestPostgresLoadRecoveryAPI')
        for run in ('77bba248a6184288b598fac1f038be3d', 'f6b333d6b9a44c6b956fd2be50e2f680'):
            directory = ARCHIVE / run
            output = (directory / 'contracts.stdout').read_text()
            result = json.loads((directory / 'result.json').read_text())
            with self.subTest(run=run):
                self.assertTrue(result['passed'])
                DRIVER['require_test_pass'](output, case)
                self.assertEqual(result['recovery'], DRIVER['recovery_records'](output))
                self.assertEqual(result['queue_cgroup'], DRIVER['saturation_resources'](output))
                self.assertEqual(result['native_process_resources'], DRIVER['resource_evidence'](output))
                self.assertLessEqual(result['recovery']['prior_peak_bytes'], result['database_cgroup_peak_bytes'])
                self.assertEqual(result['database_memory_events']['oom_kill'], 0)
                self.assertLessEqual(result['database_cgroup_peak_bytes'], 8 << 30)
                self.assertLessEqual(result['final_owned_data_bytes'], 24 << 30)

        for pattern, replacement in [
                (r'controller \d+ compiler', 'controller 0 compiler'), (r'compiler \d+ reaped', 'compiler 0 reaped'),
                (r'reaped \d+ descendants', 'reaped 1 descendants'), ('group absent', 'group present'),
                ('tls: bad record MAC', 'EOF'), ('response=false', 'response=true'),
                (r'elapsed 5[.][0-9]+s peer', 'elapsed 4.999999999s peer'),
                (r'elapsed 5[.][0-9]+s peer', 'elapsed 7.000000001s peer'),
                ('peer receipt committed bytes', '\npeer receipt committed bytes'),
                ('peer receipt committed bytes 4194304', 'peer receipt unknown'),
                (r'receipt stream exact \d+', 'receipt stream exact 0'), (r'unavailable \d+ total \d+', 'unavailable 1 total 1'),
                (r'SIGKILL active \d+', 'SIGKILL active 1'), (r'ready \d+ committed', 'ready 0 committed'),
                (r'committed \d+ digest', 'committed 399 digest'), (r'digest [a-f0-9]{64} pre-crash', 'digest ? pre-crash'),
                ('interrupted PUT 503', 'interrupted PUT 200'), ('rollback verified', 'unknown'),
                (r'pre-crash peak \d+', 'pre-crash peak 8589934593'), (r'RTO ms \d+', 'RTO ms 120001'),
                (r'cpu_us \d+', 'cpu_us 0'), ('stale promotion rejected', 'stale promotion accepted')]:
            with self.subTest(pattern=pattern):
                changed = re.sub(pattern, replacement, output, count=1)
                self.assertNotEqual(changed, output)
                with self.assertRaises(ValueError):
                    DRIVER['require_test_pass'](changed, case)

    def test_duplicate_bindings(self):
        lines = self.output.splitlines()
        indices = [i for i, line in enumerate(lines) if 'saturation record ' in line]
        a, b = indices[:2]
        left, right = (json.loads(lines[i].split('saturation record ', 1)[1]) for i in (a, b))
        for field in ('Ticket', 'N', 'Task', 'Artifact', 'Evidence', 'Revision', 'Operation', 'Source'):
            with self.subTest(field=field):
                lines[b] = 'saturation record ' + json.dumps({**right, field: left[field]})
                with self.assertRaises(ValueError):
                    DRIVER['check_queue_records']('\n'.join(lines))
