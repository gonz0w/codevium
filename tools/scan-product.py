#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Dated structured Go advisory scan of actual source and both linked runtimes."""
import datetime
import hashlib
import json
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parents[1]
HELPERS = runpy.run_path(str(ROOT / 'tools/product-check.py'))


def messages(raw):
    decoder, result = json.JSONDecoder(), []
    while raw.strip():
        raw = raw.lstrip()
        item, end = decoder.raw_decode(raw)
        result.append(item)
        raw = raw[end:]
    return result


def main():
    before = HELPERS['inputs']()
    env, run = HELPERS['environment'](), HELPERS['run']
    pins = json.loads((ROOT / 'docs/research/admission/experiments/pins.json').read_text())
    go = str(ROOT / '.tools/go/bin/go')
    scanner = str(ROOT / '.tools/admission-bin/govulncheck')
    build = run([go, 'version', '-m', scanner], env).splitlines()[1:]
    expected = '\tmod\tgolang.org/x/vuln\t' + pins['govulncheck'] + '\t' + pins['govulncheck_sum']
    if expected not in build:
        raise SystemExit('Scanner build differs from reviewed pin; bootstrap pinned govulncheck first.')
    binary = str(ROOT / '.tools/codevium-security')
    run([go, 'build', '-trimpath', '-buildvcs=false', '-o', binary, './cmd/codevium'], env)
    server_binary = str(ROOT / '.tools/codevium-server-security')
    server_env = dict(env, GOOS='linux', GOARCH='arm64', CGO_ENABLED='0')
    run([go, 'build', '-trimpath', '-buildvcs=false', '-o', server_binary, './cmd/codevium-server'], server_env)
    scans = []
    summarize = runpy.run_path(str(ROOT / 'tools/check-production-research.py'))['scan_summary']
    for name, args in [('source', ['-test', './...']), ('binary', ['-mode=binary', binary]),
                       ('server-binary', ['-mode=binary', server_binary])]:
        raw = run([scanner, '-json', *args], env)
        summary = summarize(raw.encode(), 0)
        if not summary['passed']:
            raise SystemExit('Go advisory scan has findings, errors or incomplete output: ' + name)
        findings = summary['findings']
        record = {'mode': name, 'raw_sha256': hashlib.sha256(raw.encode()).hexdigest(),
                  'config': summary['config'], 'sbom': summary['SBOM'], 'findings': findings}
        if name == 'binary' and not any(x.get('path') == pins['module'] and x.get('version') == pins['version'] for x in record['sbom']['modules']):
            raise SystemExit('Actual linked SQLite driver missing from binary scan.')
        if name == 'server-binary':
            modules = record['sbom']['modules']
            if not any(x.get('path') == 'github.com/jackc/pgx/v5' and x.get('version') == 'v5.11.0' for x in modules):
                raise SystemExit('Actual linked PostgreSQL driver missing from server scan.')
            if any(x.get('path') == pins['module'] for x in modules):
                raise SystemExit('Historical SQLite driver unexpectedly linked into production server.')
        scans.append(record)
        (ROOT / '.tools' / ('product-security-' + name + '.json')).write_text(raw)
    if HELPERS['inputs']() != before:
        raise SystemExit('Inputs changed during scan; repeat on stable source.')
    report = {'reviewed_on': datetime.datetime.now(datetime.timezone.utc).date().isoformat(),
              'input_sha256': before, 'scanner_build': build, 'scans': scans,
              'limits': 'Dated zero-reported-finding Go advisory snapshot of actual source/tests, historical linked CLI and Linux ARM64 pure-Go server. Source SBOM may omit cgo; historical binary explicitly includes its pinned SQLite driver; server explicitly links reviewed pgx and excludes SQLite. Bundled SQLite C and PostgreSQL image OS packages are not analyzed by govulncheck. Cross-building a scanned binary grants no native platform/provider/production qualification.'}
    (ROOT / 'docs/implementation/security-review.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Actual source and both linked runtimes: zero structured Go findings; PostgreSQL server excludes the historical SQLite driver.')


if __name__ == '__main__':
    main()
