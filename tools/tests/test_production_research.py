# SPDX-License-Identifier: BSD-3-Clause
"""Regression: JSON-mode scanners can exit zero while emitting findings."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('production_research', Path(__file__).resolve().parents[1] / 'check-production-research.py')
REVIEW = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REVIEW)


class StructuredSecurityReview(unittest.TestCase):
    clean = b'{"config":{"scan_mode":"source"}}\n{"SBOM":{"modules":[]}}\n'

    def test_zero_exit_with_reachable_finding_is_rejected(self):
        raw = self.clean + b'{"finding":{"osv":"GO-2026-5970","trace":[{"function":"Span"}]}}\n'
        report = REVIEW.scan_summary(raw, 0)
        self.assertFalse(report['passed'])
        self.assertEqual(report['findings'][0]['osv'], 'GO-2026-5970')

    def test_module_only_finding_also_requires_review(self):
        raw = self.clean + b'{"finding":{"osv":"GO-2026-6629","trace":[{"module":"golang.org/x/text"}]}}'
        self.assertFalse(REVIEW.scan_summary(raw, 0)['passed'])

    def test_exit_status_and_complete_stream_are_required(self):
        self.assertTrue(REVIEW.scan_summary(self.clean, 0)['passed'])
        self.assertFalse(REVIEW.scan_summary(self.clean, 1)['passed'])
        self.assertFalse(REVIEW.scan_summary(b'{"config":{}}', 0)['passed'])
        with self.assertRaises(ValueError):
            REVIEW.scan_summary(self.clean + b'{"finding":', 0)
        with self.assertRaises(ValueError):
            REVIEW.scan_summary(b'{"config":{},"config":{}}', 0)

    def test_recorded_evidence_tampering_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'result.json').write_text('{"passed":false}\n')
            (root / 'manifest.json').write_text(json.dumps({'sha256': {'result.json': '0' * 64}}))
            with self.assertRaisesRegex(ValueError, 'evidence differs'):
                REVIEW.verify_manifest(root)

    def test_source_edits_require_exact_original_bytes(self):
        original = b'a\nb\nc\n'
        edits = [{'line': 1, 'old': 'b\n', 'new': 'x\ny\n'}]
        self.assertEqual(REVIEW.apply_source_edits(original, edits), b'a\nx\ny\nc\n')
        for broken in [[{'line': 1, 'old': 'wrong\n', 'new': ''}],
                       edits + [{'line': 1, 'old': 'b\n', 'new': ''}],
                       [{'line': 99, 'old': '', 'new': 'unbounded'}]]:
            with self.assertRaises(ValueError):
                REVIEW.apply_source_edits(original, broken)


class ArchiveReads(unittest.TestCase):
    def test_archive_bases_survive_squash_and_branch_deletion(self):
        # A local object or a PR parent can disappear on the next fresh checkout.
        # Use only merged history and the retained server-qualification evidence ref.
        archive = REVIEW.ROOT / 'docs/implementation/server-read-api/evidence'
        bases = {entry['base_commit'] for path in archive.glob('*/sources.json')
                 for entry in json.loads(path.read_bytes()).values()}
        retained = subprocess.check_output(
            ['git', 'rev-list', '2bea91846af48a1f25ab6ca02c5dd6bc1a8cd61e',
             '8428ed1f97abc940397954b32fe080c771495d47'], cwd=REVIEW.ROOT, text=True)
        self.assertEqual(bases.difference(retained.splitlines()), set())

    def test_git_batch_preserves_binary_empty_and_absent_sources(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, env, clear=True):
            root = Path(directory)

            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root)

            git('init', '-q', '--object-format=sha1')
            (root / 'a b').write_bytes(b'x\n\x00\xff')
            (root / 'empty').write_bytes(b'')
            git('add', '.')
            tree = git('write-tree').decode().strip()
            keys = {(tree, 'a b'): False, (tree, 'empty'): False, (tree, 'new'): True}
            actual = REVIEW.read_source_blobs(keys, root)
            self.assertEqual(actual, {(tree, 'a b'): b'x\n\x00\xff', (tree, 'empty'): b'', (tree, 'new'): b''})
            for path, absent in [('new', False), ('empty', True), ('a\nb', False)]:
                with self.assertRaises(ValueError):
                    REVIEW.read_source_blobs({(tree, path): absent}, root)

    def test_batch_framing_fails_closed(self):
        key = ('a' * 40, 'file')
        header = b'b' * 40 + b' blob 3\n'
        for output in (b'', header + b'xy\n', header + b'abc!', header + b'abc\nextra',
                       header.replace(b'blob', b'tree') + b'abc\n'):
            with patch.object(REVIEW.subprocess, 'check_output', return_value=output):
                with self.assertRaises(ValueError):
                    REVIEW.read_source_blobs({key: False}, REVIEW.ROOT)
