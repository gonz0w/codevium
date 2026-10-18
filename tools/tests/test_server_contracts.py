# SPDX-License-Identifier: BSD-3-Clause
"""Independent evidence cannot accept exit-zero with a missing/zero RSS emitter."""
import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location('server_contracts', Path(__file__).resolve().parents[1] / 'server-contracts.py')
SERVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SERVER)


def output(peaks=(16777216, 33554432, 16777216), control=67108864):
    return '\n'.join([f'Linux API process {i} kernel high-water RSS bytes: {n}' for i, n in enumerate(peaks, 1)] +
                     [f'Linux control kernel high-water RSS bytes: {control}',
                      f'conservative sum of all API process high-water RSS bytes (including restart): {sum(peaks)}'])


class NativeServerEvidence(unittest.TestCase):
    def test_complete_positive_record(self):
        self.assertEqual(SERVER.resource_evidence(output())['conservative_api_peak_sum_bytes'], 67108864)

    def test_exit_zero_with_zero_or_missing_emitter_fails(self):
        for raw in ['PASS', output((0, 0, 0)), output().replace('Linux API process 2', 'missing process 2')]:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                SERVER.resource_evidence(raw)

    def test_duplicates_inconsistent_sum_and_resource_caps_fail(self):
        for raw in [output() + '\nLinux API process 1 kernel high-water RSS bytes: 1',
                    output() + '\nLinux API process 4 kernel high-water RSS bytes: 1',
                    output().replace('including restart): 67108864', 'including restart): 1'),
                    output((536870913, 1, 1)), output((536870912, 536870912, 1)),
                    output(control=0), output(control=536870913)]:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                SERVER.resource_evidence(raw)
