#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Explicit networked security review; ordinary CI only binds its dated evidence."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'docs/research/admission/experiments'


def messages(source):
    decoder, result = json.JSONDecoder(), []
    while source.strip():
        source = source.lstrip()
        item, end = decoder.raw_decode(source)
        result.append(item)
        source = source[end:]
    return result


def main():
    pins = json.loads((FIXTURES / 'pins.json').read_text())
    paths = sorted(FIXTURES.glob('*.go')) + [FIXTURES / 'go.mod', FIXTURES / 'go.sum', ROOT / 'docs/milestones/M2-local-kernel/schema.sql']
    before = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    go = str(ROOT / '.tools/go/bin/go')
    env = dict(os.environ)
    env.update({'PATH': str(ROOT / '.tools/go/bin') + os.pathsep + env.get('PATH', ''),
                'GOTOOLCHAIN': 'local', 'GOENV': 'off', 'GOWORK': 'off',
                'GOPROXY': 'https://proxy.golang.org', 'GOSUMDB': 'sum.golang.org',
                'GOMODCACHE': str(ROOT / '.tools/go-mod-cache'), 'GOCACHE': str(ROOT / '.tools/go-build-cache'),
                'GOPATH': str(ROOT / '.tools/admission-gopath'), 'GOBIN': str(ROOT / '.tools/admission-bin'),
                'CGO_ENABLED': '1', 'CC': pins['profile']['cc'], 'GOFLAGS': '-mod=readonly'})
    for key in ('GOPRIVATE', 'GONOSUMDB', 'GONOPROXY', 'GOEXPERIMENT', 'CGO_CFLAGS', 'CGO_CPPFLAGS', 'CGO_LDFLAGS'):
        env.pop(key, None)
    def run(args):
        return subprocess.check_output(args, cwd=FIXTURES, env=env, text=True, timeout=120)
    run([go, 'install', 'golang.org/x/vuln/cmd/govulncheck@' + pins['govulncheck']])
    scanner = str(ROOT / '.tools/admission-bin/govulncheck')
    build = run([go, 'version', '-m', scanner]).splitlines()[1:]
    expected = '\tmod\tgolang.org/x/vuln\t' + pins['govulncheck'] + '\t' + pins['govulncheck_sum']
    if expected not in build:
        raise SystemExit('Scanner build does not match the reviewed pin.')
    env['GOPROXY'], env['GOSUMDB'] = 'off', 'off'
    binary = str(ROOT / '.tools/admission.test')
    run([go, 'test', '-c', '-tags=' + pins['profile']['tags'], '-o', binary])
    records = []
    for name, args in [('source', ['-test', '-tags=' + pins['profile']['tags'], './...']),
                       ('binary', ['-mode=binary', binary])]:
        raw = run([scanner, '-json', *args])
        parsed = messages(raw)
        findings = [item['finding'] for item in parsed if 'finding' in item]
        if findings:
            raise SystemExit('Advisory findings require review before admission: ' + json.dumps(findings))
        record = {'mode': name, 'raw_sha256': hashlib.sha256(raw.encode()).hexdigest(),
                  'config': next(x['config'] for x in parsed if 'config' in x),
                  'sbom': next(x['SBOM'] for x in parsed if 'SBOM' in x), 'findings': findings}
        if name == 'binary' and not any(x.get('path') == pins['module'] and x.get('version') == pins['version'] for x in record['sbom']['modules']):
            raise SystemExit('Linked driver absent from binary scan coverage.')
        records.append(record)
        (ROOT / '.tools' / ('admission-security-' + name + '.json')).write_text(raw)
    after = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    if before != after or set(FIXTURES.glob('*.go')) != {p for p in paths if p.suffix == '.go'}:
        raise SystemExit('Security scan inputs changed while executing; rerun on stable inputs.')
    report = {'reviewed_on': '2026-10-14', 'scanner_build': build,
              'input_sha256': after,
              'scans': records,
              'limits': 'Dated Go advisory evidence, not a guarantee of safety. Source SBOM omits the cgo module; binary SBOM explicitly includes it. Go scanning does not analyze bundled SQLite C; upstream release/CVE review is separate. Repeat against the implemented runtime before release.'}
    (FIXTURES.parent / 'security-review.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Pinned scanner: zero reported Go findings; linked driver explicitly present in binary SBOM.')


if __name__ == '__main__':
    main()
