#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Explicit dated Go advisory scan of the actual K01/K02/K03 source and linked CLI."""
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
    scans = []
    for name, args in [('source', ['-test', './...']), ('binary', ['-mode=binary', binary])]:
        raw = run([scanner, '-json', *args], env)
        parsed = messages(raw)
        findings = [x['finding'] for x in parsed if 'finding' in x]
        if findings:
            raise SystemExit('Go findings require review: ' + json.dumps(findings))
        record = {'mode': name, 'raw_sha256': hashlib.sha256(raw.encode()).hexdigest(),
                  'config': next(x['config'] for x in parsed if 'config' in x),
                  'sbom': next(x['SBOM'] for x in parsed if 'SBOM' in x), 'findings': findings}
        if name == 'binary' and not any(x.get('path') == pins['module'] and x.get('version') == pins['version'] for x in record['sbom']['modules']):
            raise SystemExit('Actual linked SQLite driver missing from binary scan.')
        scans.append(record)
        (ROOT / '.tools' / ('product-security-' + name + '.json')).write_text(raw)
    if HELPERS['inputs']() != before:
        raise SystemExit('Inputs changed during scan; repeat on stable source.')
    report = {'reviewed_on': datetime.datetime.now(datetime.timezone.utc).date().isoformat(),
              'input_sha256': before, 'scanner_build': build, 'scans': scans,
              'limits': 'Dated zero-reported-finding Go advisory snapshot of actual source/tests and linked CLI. Source SBOM may omit cgo; binary explicitly includes the pinned driver. Bundled SQLite C is not analyzed by govulncheck; unchanged core and compiler profile retain R13 upstream/license review. No guarantee of safety, hostile-host isolation, provider or production qualification.'}
    (ROOT / 'docs/implementation/security-review.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Actual product source and linked CLI: zero reported Go advisory findings; pinned cgo driver present in binary SBOM.')


if __name__ == '__main__':
    main()
