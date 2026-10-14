#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Prepare only the reviewed driver source; execution stays in the offline lane."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'docs/research/admission/experiments'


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
    print('Pinned SQLite driver source and native compiler/SDK profile verified.')


if __name__ == '__main__':
    main()
