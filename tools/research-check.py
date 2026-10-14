#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Run the pinned, network-free kernel research fixtures and bind their inputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'docs/research/kernel-contracts/experiments'
RECORD = ROOT / 'docs/research/kernel-contracts/results.json'


def execute(command, environment, **kwargs):
    result = subprocess.run(command, cwd=FIXTURES, env=environment,
                            capture_output=True, text=True, timeout=120, **kwargs)
    if result.returncode:
        sys.exit(result.stdout + result.stderr)
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', action='store_true', help='record evidence from a clean fixture source commit')
    args = parser.parse_args()
    version = (ROOT / '.go-version').read_text().strip()
    binary = ROOT / '.tools/go/bin/go'
    if not binary.exists():
        sys.exit('Run make research-tools first.')
    inputs = sorted(list(FIXTURES.glob('*.go')) + [FIXTURES / 'go.mod', ROOT / '.go-version',
                    ROOT / 'tools/go-artifacts.json', ROOT / 'tools/bootstrap-go.py', Path(__file__).resolve()])
    digests = {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}
    paths = list(digests)
    source_revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT, text=True).strip()
    if args.record and dirty:
        sys.exit('Commit fixture inputs before recording exact-source evidence.')
    if not args.record and RECORD.exists():
        recorded = json.loads(RECORD.read_text())
        if recorded['input_sha256'] != digests:
            sys.exit('Fixture inputs changed; commit them and regenerate results with --record.')
    output = ROOT / '.tools/research'
    temporary = output / 'tmp'
    temporary.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ)
    environment.update({
        'GOTOOLCHAIN': 'local', 'GOENV': 'off', 'GOWORK': 'off', 'GOFLAGS': '-mod=readonly',
        'GOMAXPROCS': '4', 'GOPROXY': 'off', 'GOSUMDB': 'off',
        'GOCACHE': str(ROOT / '.tools/go-build-cache'), 'GOMODCACHE': str(ROOT / '.tools/go-mod-cache'),
        'TMPDIR': str(temporary), 'GOTMPDIR': str(temporary),
    })
    for name in ('CV_RESEARCH_WORKER', 'CV_RESEARCH_ROOT', 'CV_RESEARCH_STOP'):
        environment.pop(name, None)
    actual_version = execute([str(binary), 'version'], environment).strip()
    if not actual_version.startswith(f'go version go{version} '):
        sys.exit('Research toolchain does not match .go-version.')
    unformatted = execute([str(binary.with_name('gofmt')), '-l', *map(str, FIXTURES.glob('*.go'))], environment)
    if unformatted.strip():
        sys.exit('Run pinned gofmt on: ' + unformatted)
    execute([str(binary), 'vet', './...'], environment)
    transcript = execute([str(binary), 'test', '-race', '-count=1', '-timeout=60s', '-json', './...'], environment)
    (output / 'kernel-contracts.jsonl').write_text(transcript)
    events = [json.loads(line) for line in transcript.splitlines() if line.strip()]
    if any(event['Action'] == 'skip' for event in events):
        sys.exit('Research evidence cannot include skipped fixtures.')
    passed = sorted(event['Test'] for event in events if event['Action'] == 'pass' and 'Test' in event and event['Test'] != 'TestWorkerProcess')
    required = {'TestSourceRoundTrip', 'TestAuthorityRechecksImmediatelyBeforeDispatch',
                'TestProcessLossAcrossEffectBoundaries', 'TestNativeInfrastructureLifecycle'}
    if not required.issubset(passed):
        sys.exit('Required research experiments did not execute.')
    after = {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}
    if after != digests or subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip() != source_revision:
        sys.exit('Fixture inputs or source revision changed during execution; rerun on stable inputs.')
    report = {
        'scope': 'R01 R02 R05 R06 synthetic research fixtures; process loss, not power-loss/native-provider qualification',
        'source_revision': source_revision,
        'fixture_worktree_clean': not bool(dirty),
        'toolchain': actual_version, 'host': platform.system() + '/' + platform.machine(),
        'commands': ['gofmt -l <fixtures>', 'go vet ./...', 'go test -race -count=1 -timeout=60s -json ./...'],
        'network': 'no network calls or external dependencies in fixtures; GOPROXY=off and GOSUMDB=off',
        'input_sha256': digests,
        'passed_tests_and_subtests': passed,
        'observations': [event['Output'].strip() for event in events if 'encoding accounting' in event.get('Output', '')],
        'cleanup': 'testing.T temporary directories removed; checkpoint workers killed and waited; replacement workers waited',
    }
    encoded = json.dumps(report, indent=2) + '\n'
    (output / 'kernel-contracts.json').write_text(encoded)
    if args.record:
        RECORD.write_text(encoded)
    roots = sum('/' not in name for name in passed)
    print(f'Research: {roots} tests and {len(passed)-roots} subtests passed; pinned formatting, vet and race checks passed.')
    for observation in report['observations']:
        print(observation)


if __name__ == '__main__':
    main()
