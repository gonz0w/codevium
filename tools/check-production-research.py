#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Check archived B01 evidence; JSON scanner exit zero does not mean no findings."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / 'docs/research/production-server'


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f'duplicate JSON key: {key}')
        value[key] = item
    return value


def scan_summary(raw, returncode):
    """Keep the scanner's actionable events, excluding unrelated advisory bodies."""
    remaining = raw.decode('utf-8')
    decoder = json.JSONDecoder(object_pairs_hook=unique_object)
    configs, sboms, findings, errors = [], [], [], []
    while remaining.strip():
        event, consumed = decoder.raw_decode(remaining.lstrip())
        remaining = remaining.lstrip()[consumed:]
        if not isinstance(event, dict):
            raise ValueError('scanner event must be an object')
        if 'config' in event:
            configs.append(event['config'])
        if 'SBOM' in event:
            sboms.append(event['SBOM'])
        if 'finding' in event:
            findings.append(event['finding'])
        if 'error' in event:
            errors.append(event['error'])
    complete = len(configs) == len(sboms) == 1
    return {'schema': 'codevium.vulnerability-review/v1',
            'raw_sha256': hashlib.sha256(raw).hexdigest(),
            'returncode': returncode, 'complete': complete,
            'config': configs[0] if len(configs) == 1 else None,
            'SBOM': sboms[0] if len(sboms) == 1 else None,
            'findings': findings, 'errors': errors,
            'passed': complete and returncode == 0 and not findings and not errors}


def verify_manifest(root):
    manifest = json.loads((root / 'manifest.json').read_text(), object_pairs_hook=unique_object)
    expected = manifest['sha256']
    actual_files = {str(p.relative_to(root)) for p in root.rglob('*')
                    if p.is_file() and p.name != 'manifest.json'}
    if actual_files != set(expected):
        raise ValueError('research manifest file inventory differs')
    for name, digest in expected.items():
        path = root / name
        if path.is_symlink() or path.resolve().is_relative_to(root.resolve()) is False:
            raise ValueError('unsafe research manifest path')
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f'research evidence differs: {name}')
    return manifest


def check():
    verify_manifest(EVIDENCE)
    results = json.loads((EVIDENCE / 'results.json').read_text())
    primary = EVIDENCE / results['primary_attempt']
    inputs = json.loads((primary / 'inputs.json').read_text())
    for name, digest in inputs.items():
        if name.startswith('module/'):
            source = EVIDENCE / 'experiments' / (name.removeprefix('module/') + '.txt')
            if hashlib.sha256(source.read_bytes()).hexdigest() != digest:
                raise ValueError(f'current experiment source differs from executed input: {name}')
    for name in ('source', 'binary'):
        report = json.loads((EVIDENCE / f'evidence/security-final-{name}.json').read_text())
        if not report['passed'] or not report['complete'] or report['findings'] or report['errors']:
            raise ValueError('final vulnerability report is incomplete or has findings')
    if not json.loads((primary / 'result.json').read_text())['passed']:
        raise ValueError('primary experiment did not pass')
    if results['passing_metadata_load']['governing_acceptances'] != 0 or results['passing_metadata_load']['observed_deliveries'] != 0:
        raise ValueError('metadata lab must not claim governing or delivery qualification')
    print('B01 source-bound evidence and structured security review passed; production qualification remains separate')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--raw', type=Path)
    parser.add_argument('--returncode', type=int, default=0)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.check:
        check()
        return
    if args.raw is None or args.report is None:
        parser.error('provide --raw and --report, or --check')
    report = scan_summary(args.raw.read_bytes(), args.returncode)
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    if not report['passed']:
        raise SystemExit('Structured vulnerability output has findings, errors or incomplete data')


if __name__ == '__main__':
    main()
