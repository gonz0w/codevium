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
    parser.add_argument('--batch', choices=('kernel-contracts', 'state-composition'), default='kernel-contracts')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--record', action='store_true', help='record evidence from a clean fixture source commit')
    mode.add_argument('--explore', action='store_true', help='test changed inputs; write only ignored exploratory output')
    args = parser.parse_args()
    global FIXTURES, RECORD
    FIXTURES = ROOT / 'docs/research' / args.batch / 'experiments'
    RECORD = FIXTURES.parent / 'results.json'
    version = (ROOT / '.go-version').read_text().strip()
    binary = ROOT / '.tools/go/bin/go'
    if not binary.exists():
        sys.exit('Run make research-tools first.')
    def input_digests():
        fixture_inputs = [path for path in FIXTURES.rglob('*') if path.is_file() and
                          '__pycache__' not in path.parts and path.suffix not in ('.md', '.pyc')]
        if args.batch == 'state-composition':
            fixture_inputs += [ROOT / 'tools/inventory-suite.py',
                               ROOT / 'docs/research/qualification/suite-sources.json']
        inputs = sorted(fixture_inputs + [ROOT / '.go-version', ROOT / '.python-version',
                        ROOT / 'tools/go-artifacts.json', ROOT / 'tools/bootstrap-go.py', Path(__file__).resolve()])
        return {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}
    digests = input_digests()
    paths = list(digests)
    source_revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT, text=True).strip()
    if args.record and dirty:
        sys.exit('Commit fixture inputs before recording exact-source evidence.')
    if not (args.record or args.explore) and RECORD.exists():
        recorded = json.loads(RECORD.read_text())
        if recorded['input_sha256'] != digests:
            sys.exit('Fixture inputs changed; use --explore while developing, then commit inputs and regenerate with --record.')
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
    (output / (args.batch + '.jsonl')).write_text(transcript)
    events = [json.loads(line) for line in transcript.splitlines() if line.strip()]
    if any(event['Action'] == 'skip' for event in events):
        sys.exit('Research evidence cannot include skipped fixtures.')
    passed = sorted(event['Test'] for event in events if event['Action'] == 'pass' and 'Test' in event and event['Test'] != 'TestWorkerProcess')
    workloads = []
    for event in events:
        line = event.get('Output', '')
        if 'WORKLOAD_JSON ' in line:
            workloads.append(json.loads(line.split('WORKLOAD_JSON ', 1)[1]))
    required = ({'TestSourceRoundTrip', 'TestAuthorityRechecksImmediatelyBeforeDispatch',
                 'TestProcessLossAcrossEffectBoundaries', 'TestNativeInfrastructureLifecycle'} if args.batch == 'kernel-contracts' else
                {'TestCompositionFindsBehavioralConflictAndRepairs', 'TestSharedFileConflictRequiresExplicitRepair',
                 'TestCompositionWorkloadMeasurements', 'TestProviderNeutralDependenciesAndPartialFailure',
                 'TestDependencyPreflightReadinessAndAuthority', 'TestPlacementRequiresVerifiedCapabilities',
                 'TestDependencyReobservesReadinessAndRejectsForeignBinding',
                 'TestAgentProfilesDiscoverSameContractWithoutEffectAuthority', 'TestAgentCheckpointReplacementAndReplay',
                 'TestEvidenceRejectsForgeryRevocationAndSubstitution'})
    if not required.issubset(passed):
        sys.exit('Required research experiments did not execute.')
    if args.batch == 'state-composition':
        profile = json.loads((FIXTURES / 'workload.json').read_text())
        expected = {(mode, size, agents, repetition)
                    for mode in ('independent', 'shared') for size in profile['file_bytes']
                    for agents in profile['concurrency'] for repetition in range(profile['repetitions'])}
        observed = [(row['mode'], row['file_bytes'], row['agents'], row['repetition']) for row in workloads]
        if set(observed) != expected or len(observed) != len(expected):
            sys.exit('Composition workload matrix incomplete or duplicated.')
    storage = None
    if args.batch == 'state-composition':
        storage_report = output / 'sqlite-storage.json'
        execute([sys.executable, str(FIXTURES / 'storage_test.py'), '--report', str(storage_report)], environment)
        storage = json.loads(storage_report.read_text())
        if not storage['success'] or storage['skipped']:
            sys.exit('Storage experiments did not all execute successfully.')
        required_storage = {'test_killed_writer_before_and_after_commit',
                            'test_backup_restore_preserves_source_and_unfinished_effects',
                            'test_concurrent_acceptance_has_one_linearization_point',
                            'test_policy_and_trust_are_rechecked_inside_acceptance_transaction'}
        if not required_storage.issubset({name.rsplit('.', 1)[-1] for name in storage['passed']}):
            sys.exit('Required storage experiments did not execute.')
    after = input_digests()
    if after != digests or subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip() != source_revision:
        sys.exit('Fixture inputs or source revision changed during execution; rerun on stable inputs.')
    report = {
        'scope': ('R01 R02 R05 R06' if args.batch == 'kernel-contracts' else 'R03 R04 R07 R08') + ' synthetic research fixtures; process loss, not power-loss/native-provider qualification',
        'source_revision': source_revision,
        'fixture_worktree_clean': not bool(dirty),
        'toolchain': actual_version, 'host': platform.system() + '/' + platform.machine(),
        'commands': ['gofmt -l <fixtures>', 'go vet ./...', 'go test -race -count=1 -timeout=60s -json ./...'],
        'network': 'no network calls or Go module dependencies; GOPROXY=off and GOSUMDB=off; storage uses the recorded Python/SQLite runtime',
        'input_sha256': digests,
        'passed_tests_and_subtests': passed,
        'observations': [event['Output'].strip() for event in events if 'encoding accounting' in event.get('Output', '')],
        'cleanup': 'testing.T temporary directories removed; checkpoint workers killed and waited; replacement workers waited',
    }
    if storage is not None:
        report['followup_scope'] = 'R09 R10 qualification research; suite inventory and console mapping are documented separately'
        report['workloads'] = workloads
        report['storage'] = storage
        report['commands'].append('python3 storage_test.py --report <sanitized-output>')
        report['cleanup'] = 'Go testing.T and Python TemporaryDirectory cleanup; SQLite workers killed and communicated; watchdogs cancelled and joined'
    encoded = json.dumps(report, indent=2) + '\n'
    (output / (args.batch + '.json')).write_text(encoded)
    if args.record:
        RECORD.write_text(encoded)
    roots = sum('/' not in name for name in passed)
    print(f'Research: {roots} tests and {len(passed)-roots} subtests passed; pinned formatting, vet and race checks passed.')
    if storage is not None:
        print(f"Storage: {len(storage['passed'])} tests passed; SQLite {storage['sqlite']} / Python {storage['python']}.")
    for observation in report['observations']:
        print(observation)


if __name__ == '__main__':
    main()
