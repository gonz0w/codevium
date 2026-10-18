#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Prepare only the reviewed driver source; execution stays in the offline lane."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'docs/research/admission/experiments'


def reviewed_downloads(raw, sums):
    decoder, records, seen = json.JSONDecoder(), [], set()
    while raw.strip():
        row, end = decoder.raw_decode(raw.lstrip())
        raw = raw.lstrip()[end:]
        key = (row.get('Path'), row.get('Version'))
        if row.get('Error') or key in seen or not row.get('Sum') or not row.get('GoModSum') or sums.get(key) != row['Sum'] or sums.get((key[0], key[1] + '/go.mod')) != row['GoModSum']:
            raise ValueError('Runtime module download differs from reviewed go.sum')
        seen.add(key)
        records.append({name: row[name] for name in ['Path', 'Version', 'Sum', 'GoModSum']})
    if not records:
        raise ValueError('Runtime module download returned no integrity records')
    return records


def prepare_runtime_graph(root, go, env):
    """Populate a clean CI cache before the product lane disables networking."""
    original = {name: (root / name).read_bytes() for name in ['go.mod', 'go.sum']}
    sums = {(path, version): digest for path, version, digest in
            (line.split() for line in original['go.sum'].decode().splitlines())}
    online = dict(env, GOPROXY='https://proxy.golang.org', GOSUMDB='sum.golang.org',
                  GOFLAGS='-mod=readonly')
    # Download in a disposable copy, so a Go command cannot rewrite tracked pins.
    with tempfile.TemporaryDirectory(prefix='runtime-modules-', dir=root / '.tools') as directory:
        stage = Path(directory)
        for name, body in original.items():
            (stage / name).write_bytes(body)
        raw = subprocess.check_output([go, 'mod', 'download', '-json'], cwd=stage,
                                      env=online, text=True, timeout=120)
        records = reviewed_downloads(raw, sums)
        if any((stage / name).read_bytes() != body for name, body in original.items()):
            raise ValueError('Runtime module bootstrap attempted to change reviewed pins')
    offline = dict(env, GOPROXY='off', GOSUMDB='off', GOFLAGS='-mod=readonly')
    subprocess.run([go, 'mod', 'verify'], cwd=root, env=offline, check=True, timeout=120)
    if any((root / name).read_bytes() != body for name, body in original.items()):
        raise ValueError('Runtime module verification changed reviewed pins')
    (root / '.tools/runtime-module-bootstrap.json').write_text(json.dumps(
        {'schema': 'codevium.runtime-module-bootstrap/v1', 'modules': records}, indent=2) + '\n')
    print('Pinned complete runtime graph verified; product execution remains offline.')


def main():
    pins = json.loads((FIXTURES / 'pins.json').read_text())
    profile = pins['profile']
    if (platform.system(), platform.machine(), platform.mac_ver()[0], platform.release()) != ('Darwin', 'arm64', profile['os_version'], profile['kernel']):
        raise SystemExit('Admission fixtures require the declared native macOS ARM64 profile.')
    compiler = subprocess.check_output([profile['cc'], '--version'], text=True).splitlines()[0]
    sdk = subprocess.check_output(['xcrun', '--show-sdk-version'], text=True).strip()
    if compiler != profile['compiler_first_line'] or sdk != profile['sdk']:
        raise SystemExit('Compiler/SDK differs from the reviewed admission profile.')
    env = dict(os.environ)
    env.update({'GOTOOLCHAIN': 'local', 'GOENV': 'off', 'GOWORK': 'off',
                'GOMODCACHE': str(ROOT / '.tools/go-mod-cache'),
                'GOPATH': str(ROOT / '.tools/admission-gopath'),
                'GOPROXY': 'https://proxy.golang.org', 'GOSUMDB': 'sum.golang.org'})
    for key in ('GOPRIVATE', 'GONOSUMDB', 'GONOPROXY', 'GOFLAGS'):
        env.pop(key, None)
    go = str(ROOT / '.tools/go/bin/go')
    receipt = json.loads(subprocess.check_output(
        [go, 'mod', 'download', '-json', pins['module'] + '@' + pins['version']],
        cwd=FIXTURES, env=env, text=True, timeout=120))
    if receipt.get('Sum') != pins['sum'] or receipt.get('GoModSum') != pins['go_mod_sum']:
        raise SystemExit('Driver module integrity differs from the reviewed pin.')
    module = Path(receipt['Dir'])
    for file, expected in pins['file_sha256'].items():
        if hashlib.sha256((module / file).read_bytes()).hexdigest() != expected:
            raise SystemExit('Driver source/license changed: ' + file)
    env['GOPROXY'] = 'off'
    subprocess.run([go, 'mod', 'verify'], cwd=FIXTURES, env=env, check=True, timeout=120)
    analysis = pins['staticcheck']
    target = ROOT / '.tools/admission-bin/staticcheck'
    expected = '\tmod\t' + analysis['module'] + '\t' + analysis['version'] + '\t' + analysis['sum']
    def matches():
        return target.exists() and expected in subprocess.check_output([go, 'version', '-m', str(target)], text=True).splitlines()
    if not matches():
        env.update({'GOPROXY': 'https://proxy.golang.org', 'GOBIN': str(target.parent),
                    'GOCACHE': str(ROOT / '.tools/go-build-cache'), 'GOMAXPROCS': '4'})
        subprocess.run([go, 'install', analysis['module'] + '/cmd/staticcheck@' + analysis['version']],
                       cwd=FIXTURES, env=env, check=True, timeout=120)
    if not matches():
        raise SystemExit('Staticcheck does not match its reviewed module pin.')
    prepare_runtime_graph(ROOT, go, env)
    print('Pinned SQLite driver source and native compiler/SDK profile verified.')


if __name__ == '__main__':
    main()
