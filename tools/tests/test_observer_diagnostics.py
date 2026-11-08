# SPDX-License-Identifier: BSD-3-Clause
"""Research diagnostics cannot replace the required qualification check."""
import json
from pathlib import Path
import runpy
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
PROBE = runpy.run_path(str(ROOT / 'tools/observer-diagnostics.py'))


class ObserverDiagnostics(unittest.TestCase):
    def test_dispatch_uses_separate_check_and_exclusive_execution(self):
        workflow = yaml.safe_load((ROOT / '.github/workflows/repository.yml').read_text())
        events = workflow.get('on', workflow.get(True))  # YAML 1.1 represents `on` as True.
        option = events['workflow_dispatch']['inputs']['observer_diagnostics']
        self.assertEqual(option['type'], 'boolean')
        self.assertIs(option['default'], False)
        job = workflow['jobs']['hygiene']
        self.assertEqual(job['name'], "${{ github.event_name == 'workflow_dispatch' && inputs.observer_diagnostics && 'observer-diagnostics' || 'repo-hygiene' }}")
        # C01's initial rollout holds every non-PR before checkout. Diagnostics
        # keep a distinct name and cannot queue either native or source success.
        guard = job['steps'][0]
        self.assertTrue(guard['env']['TRUSTED_CANDIDATE'].startswith("${{ github.event_name == 'pull_request' &&"))
        self.assertIn('exit 1', guard['run'])
        commands = [step.get('run', '') for step in job['steps']]
        self.assertFalse(any(command == 'make verify' or 'tools/observer-diagnostics.py' in command
                             for command in commands))
        self.assertTrue(any('--mode standing' in command for command in commands))

    def test_changed_native_source_requires_instrumentation_review(self):
        source = (ROOT / 'tools/native-resource/sampler.c').read_text()
        result = PROBE['instrument'](source)
        self.assertIn('phase_cpu_ns', result)
        self.assertNotEqual(source, result)
        with self.assertRaisesRegex(ValueError, 'anchor changed'):
            PROBE['instrument'](source.replace('    last_sample_start = tick;', '    last_sample_start = 0;'))

    def test_slow_tick_retains_blocking_and_cpu_dimensions(self):
        values = dict(previous_work_ns=73000000, previous_wait_ns=2000,
                      phase_bsd_ns=1000, phase_usage_ns=72000000,
                      phase_children_ns=1000, phase_output_ns=1000, phase_cpu_ns=300000)
        rows = [dict(tick_ns=100000000, **{key: 0 for key in values}),
                dict(pid=123, birth=4, live=True),
                dict(tick_ns=173002000, **values)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'raw.ndjson'
            path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
            report = PROBE['summarize'](path)
        self.assertEqual(report['tick_count'], 2)
        self.assertEqual(report['max_tick_gap_ns'], 73002000)
        self.assertEqual(report['slow_ticks'][0]['phase_usage_ns'], 72000000)
        self.assertEqual(report['slow_ticks'][0]['phase_cpu_ns'], 300000)
        self.assertEqual(len(report['raw_sample_sha256']), 64)


if __name__ == '__main__':
    unittest.main()
