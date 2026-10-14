#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Pinned native product checks; record exact clean inputs, or verify that record."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PINS = ROOT / 'docs/research/admission/experiments/pins.json'
REPORT = ROOT / 'docs/implementation/source-results.json'
SECURITY = ROOT / 'docs/implementation/security-review.json'


def inputs():
    paths = [ROOT / 'go.mod', ROOT / 'go.sum', ROOT / '.go-version', Path(__file__).resolve(), ROOT / 'tools/scan-product.py', PINS,
             ROOT / 'docs/milestones/M2-local-kernel/schema.sql', ROOT / 'docs/milestones/M2-local-kernel/budgets.json']
    for name in ('cmd', 'internal'):
        paths.extend(p for p in (ROOT / name).rglob('*') if p.is_file())
    return {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(paths)}


def environment():
    pins = json.loads(PINS.read_text())
    env = dict(os.environ)
    for key in list(env):
        if key.startswith(('CGO_', 'CODEVIUM_TEST_')) or key in (
                'GOPRIVATE', 'GONOSUMDB', 'GONOPROXY', 'SDKROOT', 'CPATH', 'LIBRARY_PATH',
                'GOEXPERIMENT', 'GOOS', 'GOARCH'):
            env.pop(key, None)
    env.update({'PATH': str(ROOT / '.tools/go/bin') + os.pathsep + env.get('PATH', ''),
                'GOTOOLCHAIN': 'local', 'GOENV': 'off', 'GOWORK': 'off',
                'GOPROXY': 'off', 'GOSUMDB': 'off', 'GOMAXPROCS': '4',
                'GOMODCACHE': str(ROOT / '.tools/go-mod-cache'),
                'GOCACHE': str(ROOT / '.tools/go-build-cache'),
                'STATICCHECK_CACHE': str(ROOT / '.tools/staticcheck-cache'),
                'CGO_ENABLED': '1', 'CC': pins['profile']['cc'],
                'GOFLAGS': '-mod=readonly -tags=' + pins['profile']['tags']})
    return env


def run(args, env, timeout=180):
    result = subprocess.run(args, cwd=ROOT, env=env, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        raise SystemExit(result.stdout + result.stderr)
    return result.stdout


def exercise_cli(binary, env):
    with tempfile.TemporaryDirectory(prefix='source-cli-', dir=ROOT / '.tools') as directory:
        base = Path(directory)
        project, source, restored = base / 'project', base / 'input', base / 'restored'
        source.mkdir(mode=0o700)
        content = b'\x00\xffsource bytes; never execute\n'
        (source / 'sample').write_bytes(content)
        (source / 'sample').chmod(0o755)
        def call(command, root=project, **flags):
            args = [binary, command, '--root', str(root)]
            for key, value in flags.items():
                args.extend(['--' + key, str(value)])
            return json.loads(run(args, env))
        call('init')
        published = call('snapshot', input=source, intent='compiled CLI source round trip')
        call('inspect', revision=published['revision_id'])
        history = call('history')
        if len(history) != 1 or history[0]['revision_id'] != published['revision_id']:
            raise SystemExit('Compiled CLI history lost source identity.')
        view = Path(call('materialize', revision=published['revision_id'])['scratch_path'])
        if (view / 'sample').read_bytes() != content or (view / 'sample').stat().st_mode & 0o777 != 0o755:
            raise SystemExit('Compiled CLI changed bytes or executable mode.')
        backup = call('backup')['backup_path']
        call('restore', root=restored, backup=backup)
        if call('history', root=restored) != history or not call('verify', root=restored)['valid']:
            raise SystemExit('Compiled CLI restore changed history or failed integrity.')
    return ['init', 'snapshot', 'inspect', 'history', 'materialize', 'backup', 'restore', 'history(restored)', 'verify(restored)']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--explore', action='store_true')
    args = parser.parse_args()
    if args.record and args.explore:
        parser.error('choose record or explore')
    before = inputs()
    if args.record:
        changed = run(['git', 'status', '--porcelain', '--', *before], os.environ)
        if changed:
            raise SystemExit('Commit executable inputs before recording product evidence.\n' + changed)
    if not args.explore:
        review = json.loads(SECURITY.read_text())
        if review['input_sha256'] != before:
            raise SystemExit('Security review inputs differ; scan implemented runtime first.')
    if not args.record and not args.explore:
        if json.loads(REPORT.read_text())['input_sha256'] != before:
            raise SystemExit('Product evidence differs; record the exact clean candidate.')
    env = environment()
    go = str(ROOT / '.tools/go/bin/go')
    pins = json.loads(PINS.read_text())
    profile = pins['profile']
    actual_go = run([go, 'version'], env).strip()
    if (platform.system(), platform.machine(), platform.mac_ver()[0], platform.release()) != ('Darwin', 'arm64', profile['os_version'], profile['kernel']) or not actual_go.startswith('go version go1.27.2 '):
        raise SystemExit('Native product lane requires admitted macOS ARM64 / Go 1.27.2 profile.')
    if (ROOT / 'internal/store/schema.sql').read_bytes() != (ROOT / 'docs/milestones/M2-local-kernel/schema.sql').read_bytes():
        raise SystemExit('Embedded DDL differs from the admitted schema.')
    if run([profile['cc'], '--version'], env).splitlines()[0] != profile['compiler_first_line'] or run(['xcrun', '--show-sdk-version'], env).strip() != profile['sdk']:
        raise SystemExit('Native compiler/SDK differs from admitted profile.')
    files = [str(p) for name in ('cmd', 'internal') for p in (ROOT / name).rglob('*.go')]
    if run([str(ROOT / '.tools/go/bin/gofmt'), '-l', *files], env).strip():
        raise SystemExit('Product Go formatting differs.')
    run([go, 'mod', 'verify'], env)
    run([go, 'vet', './...'], env)
    staticcheck = str(ROOT / '.tools/admission-bin/staticcheck')
    if run([staticcheck, '-version'], env).strip() != 'staticcheck 2026.2.2 (0.8.2)':
        raise SystemExit('Unexpected Staticcheck version.')
    analysis = pins['staticcheck']
    expected = '\tmod\t' + analysis['module'] + '\t' + analysis['version'] + '\t' + analysis['sum']
    if expected not in run([go, 'version', '-m', staticcheck], env).splitlines():
        raise SystemExit('Staticcheck module integrity differs.')
    run([staticcheck, './...'], env)
    raw = run([go, 'test', '-count=1', '-race', '-json', './...'], env)
    records = [json.loads(line) for line in raw.splitlines()]
    passed = [r['Package'] + ':' + r['Test'] for r in records if r.get('Action') == 'pass' and 'Test' in r]
    packages = [r['Package'] for r in records if r.get('Action') == 'pass' and 'Test' not in r]
    binary = str(ROOT / '.tools/codevium')
    run([go, 'build', '-trimpath', '-buildvcs=false', '-o', binary, './cmd/codevium'], env)
    cli_commands = exercise_cli(binary, env)
    for target in ('FuzzCanonicalTree', 'FuzzSymlinkBoundary'):
        run([go, 'test', './internal/source', '-run=^$', '-fuzz=^' + target + '$', '-fuzztime=5s', '-parallel=2'], env)
    if inputs() != before:
        raise SystemExit('Product inputs changed while executing; repeat checks.')
    report = {'candidate': run(['git', 'rev-parse', 'HEAD'], env).strip(),
              'input_sha256': before, 'go': actual_go,
              'os': platform.platform(), 'umask': run(['/bin/sh', '-c', 'umask'], env).strip(), 'compiler': run([profile['cc'], '--version'], env).splitlines()[0],
              'sdk': run(['xcrun', '--show-sdk-version'], env).strip(),
              'driver': 'github.com/mattn/go-sqlite3 v1.14.52; bundled SQLite 3.53.4',
              'tags': profile['tags'], 'compiled_cli_commands': cli_commands,
              'binary_sha256': hashlib.sha256(Path(binary).read_bytes()).hexdigest(), 'race_packages': packages, 'passed_tests_including_subtests_and_fuzz_seeds': passed,
              'commands': ['gofmt -l', 'go mod verify', 'go vet ./...', 'staticcheck ./...',
                           'go test -count=1 -race -json ./...', 'go build -trimpath -buildvcs=false ./cmd/codevium',
                           'go test -fuzz=FuzzCanonicalTree -fuzztime=5s -parallel=2',
                           'go test -fuzz=FuzzSymlinkBoundary -fuzztime=5s -parallel=2'],
              'limits': 'K01 source-only native component evidence. Five-second fuzz smoke runs are not exhaustive. No authenticated agent operations, independent acceptance, execution, provider effects, full authority restore, performance SLO or integrated M2 qualification.'}
    target = REPORT if args.record else ROOT / '.tools/product-results.json'
    target.write_text(json.dumps(report, indent=2) + '\n')
    print(f'Product: {len(packages)} race-tested packages, {len(passed)} passing cases; build, vet, Staticcheck and two bounded fuzz targets passed.')


if __name__ == '__main__':
    main()
