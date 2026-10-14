#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Read pinned committed suite files without loading credentials or executing siblings."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    'fws-core': ('DEV/FWS/bsdcloud-core', '46713e661fcd7c0588d4be3c6f7b869cfc7c38f3', [
        'README.md', '.go-version', 'Makefile', 'docs/engineering/standards.md',
        'docs/milestones/M1-compatibility-identity/operation-scope.md',
        'internal/queryapi/handler.go', 'internal/identity/store.go', 'internal/devserver/server.go']),
    'fws-console': ('DEV/FWS/bsdcloud-console', 'fdb5bfd84bc1ec24d04aab00bd37617b234ea396', [
        'README.md', 'docs/aws-familiar-ux.md']),
    'dns': ('DNS', '33c95c1609e38ea69e75ba3b2e347e8e604176e5', [
        'README.md', '.go-version', 'Makefile', 'docs/engineering/development.md', 'docs/ui/baseline.md']),
    'nas': ('DEV/NAS', '97d2781f37325938003ca63206ae46409ea8f0b3', [
        'README.md', 'internal/admin/http.go']),
    'waf': ('WAF', '7e34dd5fd243a96c5ecd69bba9f31cd5f6ff24d0', ['README.md']),
    'edgewall': ('DEV/EdgeWall/arxwall-core', '9cb27d09159c24e9177de93d9acbe9642e3e7b96', [
        'README.md', 'internal/management/server.go']),
}


def git(repo, *args):
    return subprocess.check_output(['git', '--no-optional-locks', '-C', str(repo), *args], timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-root', type=Path, default=Path.home())
    parser.add_argument('--output', type=Path, default=ROOT / 'docs/research/qualification/suite-sources.json')
    args = parser.parse_args()
    sources = []
    for name, (relative, revision, files) in SOURCES.items():
        repo = args.reference_root / relative
        records = {file: hashlib.sha256(git(repo, 'show', revision + ':' + file)).hexdigest() for file in files}
        sources.append({'name': name, 'reference_path': '~/' + relative, 'revision': revision,
                        'committed_file_sha256': records,
                        'uncommitted_reference_files_excluded': bool(git(repo, 'status', '--porcelain', '--', *files).strip())})
    report = {'schema': 'suite-source-inventory/v1', 'date': '2026-10-14',
              'method': 'git show <pinned-revision>:<file>; read-only; no sibling code execution or service calls',
              'sources': sources}
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'Inventoried {len(sources)} pinned repositories; uncommitted reference edits excluded.')


if __name__ == '__main__':
    main()
