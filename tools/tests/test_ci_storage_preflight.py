# SPDX-License-Identifier: BSD-3-Clause
"""Bounded fixtures: runner preflight must happen before attaching persistent output."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ci_cache', TOOLS / 'ci-cache.py')
cache = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cache)


class RunnerStorageTests(unittest.TestCase):
    def test_path_based_import_in_fresh_process(self):
        import subprocess
        import sys
        command = "import importlib.util; s=importlib.util.spec_from_file_location('cache', %r); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)" % str(TOOLS / 'ci-cache.py')
        subprocess.run([sys.executable, '-I', '-B', '-c', command], check=True, capture_output=True)

    def test_existing_cache_is_preflighted_before_reuse(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'repo'
            root.mkdir()
            (root / '.python-version').write_text('fixture')
            with patch.object(cache.platform, 'python_version', return_value='fixture'), patch.object(cache, 'preflight', side_effect=ValueError('budget exceeded')) as check:
                with self.assertRaisesRegex(ValueError, 'budget exceeded'):
                    cache.attach(root, Path(td) / 'cache', 'gonz0w/codevium')
                self.assertFalse((root / '.tools').is_symlink())
                self.assertEqual(check.call_count, 1)

    def test_linked_cache_is_checked_again(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'repo'
            root.mkdir()
            (root / '.python-version').write_text('fixture')
            with patch.object(cache.platform, 'python_version', return_value='fixture'), patch.object(cache, 'preflight') as check:
                cache.attach(root, Path(td) / 'cache', 'gonz0w/codevium')
                cache.attach(root, Path(td) / 'cache', 'gonz0w/codevium')
                self.assertEqual(check.call_count, 2)

    def test_free_space_reserve_blocks(self):
        from types import SimpleNamespace
        with patch.object(cache, 'allocated_bytes', return_value=0), patch.object(cache.shutil, 'disk_usage', return_value=SimpleNamespace(free=201_000_000_000)):
            with self.assertRaisesRegex(ValueError, 'reserve'):
                cache.preflight(Path('.'))

    def test_cache_budget_includes_peak(self):
        from types import SimpleNamespace
        with patch.object(cache, 'allocated_bytes', return_value=19_000_000_000), patch.object(cache.shutil, 'disk_usage', return_value=SimpleNamespace(free=900_000_000_000)):
            with self.assertRaisesRegex(ValueError, 'budget'):
                cache.preflight(Path('.'))

    def test_exact_limits_pass(self):
        from types import SimpleNamespace
        with patch.object(cache, 'allocated_bytes', return_value=18_000_000_000), patch.object(cache.shutil, 'disk_usage', return_value=SimpleNamespace(free=202_000_000_000)):
            cache.preflight(Path('.'))

    def test_measurement_error_stops(self):
        with patch.object(cache, 'allocated_bytes', side_effect=OSError('unavailable')):
            with self.assertRaises(OSError):
                cache.preflight(Path('.'))
