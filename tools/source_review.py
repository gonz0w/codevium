#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Read exact candidate Git objects as data; no candidate code or native dispatch.

Run an admitted immutable copy outside the candidate. This v1 reports bounded
snapshot checks and an inert lane plan, never overall source/merge acceptance.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import resource
import runpy
import subprocess
import sys
import tempfile
import time

GIT = Path('/usr/bin/git')
MAX_FILES = 4096
MAX_FILE = 8 << 20
MAX_TREE = 64 << 20
MAX_LIST = 2 << 20
TRUSTED = Path(__file__).resolve().parent
ENV = {'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'LANG': 'C',
       'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
       'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_NO_LAZY_FETCH': '1',
       'GIT_GRAFT_FILE': '/dev/null', 'GIT_TERMINAL_PROMPT': '0',
       'GIT_OPTIONAL_LOCKS': '0', 'PYTHONDONTWRITEBYTECODE': '1'}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def digest(value, width=64):
    if not isinstance(value, str) or re.fullmatch('[0-9a-f]{' + str(width) + '}', value) is None:
        raise ValueError('noncanonical object/digest identity')


def verifier_digest():
    # Pin every local executable helper, not just this entry point. Import it
    # only after admission; isolated Python need not add tools/ to sys.path.
    return hashlib.sha256(b''.join(name.encode() + b'\0' + bytes.fromhex(sha(TRUSTED / name))
                                  for name in ('source_review.py', 'qualification_plan.py'))).hexdigest()


def bounded(argv, cwd, limit, timeout=15):
    def limits():
        resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
        cap = max(limit, 65536) + 1
        resource.setrlimit(resource.RLIMIT_FSIZE, (cap, cap))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    # Capture to a bounded file: no unbounded communicate()/PIPE accumulation.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(argv, cwd=cwd, env=ENV, stdout=output, stderr=errors,
                                   start_new_session=True, preexec_fn=limits)
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, 9)
            process.wait(timeout=3)
            raise ValueError('trusted data checker exceeded wall bound') from None
        output.seek(0)
        result = output.read(limit + 1)
        errors.seek(0)
        diagnostic = errors.read(65537)
    if code or len(result) > limit or len(diagnostic) > 65536:
        # Candidate diagnostics may contain secrets; do not echo their content.
        raise ValueError('trusted data command failed or exceeded output bound')
    return result


class Objects:
    def __init__(self, repository):
        # Repository metadata/configuration is an independently trusted local
        # object store. Never accept a candidate-owned .git directory as trust.
        self.repository = Path(repository).resolve(strict=True)
        self.deadline = time.monotonic() + 60

    def git(self, *args, limit=MAX_LIST):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError('total object-read time bound')
        return bounded([str(GIT), '--no-pager', '--no-replace-objects', '-c', 'core.fsmonitor=false',
                        '-c', 'core.hooksPath=/dev/null', '-c', 'protocol.allow=never',
                        '-c', 'gc.auto=0', '-C', str(self.repository), *args], TRUSTED, limit, min(15, remaining))

    def object(self, kind, oid, limit):
        digest(oid, 40)
        body = self.git('cat-file', kind, oid, limit=limit)
        preimage = kind.encode() + b' ' + str(len(body)).encode() + b'\0' + body
        if hashlib.sha1(preimage).hexdigest() != oid:
            raise ValueError('Git object identity differs')
        return body

    def tree(self, commit):
        body = self.object('commit', commit, 1 << 20)
        first = body.split(b'\n', 1)[0]
        if not re.fullmatch(rb'tree [0-9a-f]{40}', first):
            raise ValueError('invalid commit tree header')
        tree = first[5:].decode('ascii')
        root = self.object('tree', tree, MAX_LIST)
        tree_bytes, verified, files, directories = len(root), {tree}, [], set()
        raw = self.git('ls-tree', '-r', '-t', '-l', '-z', '--full-tree', tree)
        if raw and not raw.endswith(b'\0'):
            raise ValueError('truncated recursive tree inventory')
        for record in raw.split(b'\0')[:-1]:
            metadata, name = record.split(b'\t', 1)
            mode, kind, oid, size = metadata.split()
            if kind == b'tree':
                if mode != b'040000' or size != b'-':
                    raise ValueError('malformed subtree inventory')
                if name in directories:
                    raise ValueError('duplicate directory record')
                directories.add(name)
                # Check directory paths even if their tree contains no files.
                parse_tree(b'100644 blob ' + oid + b' 0\t' + name + b'\0')
                identity = oid.decode('ascii')
                if identity not in verified:
                    subtree = self.object('tree', identity, MAX_LIST)
                    if not subtree:
                        raise ValueError('empty subtrees are outside v1 source scope')
                    tree_bytes += len(subtree)
                    verified.add(identity)
                    if tree_bytes > MAX_LIST or len(verified) > MAX_FILES:
                        raise ValueError('recursive tree metadata bound')
            else:
                files.append(record + b'\0')
        entries = parse_tree(b''.join(files))
        return tree, entries


def parse_tree(raw):
    entries, prefixes, directories, total = {}, {}, set(), 0
    if raw and not raw.endswith(b'\0'):
        raise ValueError('truncated tree inventory')
    for record in raw.split(b'\0')[:-1]:
        metadata, name = record.split(b'\t', 1)
        mode, kind, oid, size = metadata.split()
        path = name.decode('ascii')
        parts = PurePosixPath(path).parts
        if (not re.fullmatch(r'[A-Za-z0-9._/-]+', path) or not parts or
                path != '/'.join(parts) or path.startswith('/') or
                any(p.casefold() in ('.', '..', '.git', '.tools', '__pycache__') for p in parts) or
                path in entries or path in directories):
            raise ValueError('unsafe, excluded or colliding tree path')
        for index in range(1, len(parts) + 1):
            prefix = '/'.join(parts[:index])
            previous = prefixes.setdefault(prefix.casefold(), prefix)
            if previous != prefix or (index < len(parts) and prefix in entries):
                raise ValueError('case/prefix collision')
            if index < len(parts):
                directories.add(prefix)
        if mode not in (b'100644', b'100755') or kind != b'blob':
            raise ValueError('unsupported Git mode/type; no symlink/submodule materialization')
        digest(oid.decode('ascii'), 40)
        if not re.fullmatch(rb'0|[1-9][0-9]*', size):
            raise ValueError('invalid blob size')
        length = int(size)
        total += length
        if len(entries) >= MAX_FILES or length > MAX_FILE or total > MAX_TREE:
            raise ValueError('candidate inventory/byte bound')
        entries[path] = {'mode': mode.decode('ascii'), 'oid': oid.decode('ascii'), 'size': length}
    return entries


def changes(base, head):
    # Rename is conservatively delete+add. Both sides and mode/type changes
    # participate; no extension, label, candidate config or docs exemption.
    return [{'path': name, 'before': base.get(name), 'after': head.get(name)}
            for name in sorted(base.keys() | head.keys()) if base.get(name) != head.get(name)]


def inspect(repository, base, head, expected_verifier, expected_checker, expected_git, expected_python):
    for oid in (base, head):
        digest(oid, 40)
    for value in (expected_verifier, expected_checker, expected_git, expected_python):
        digest(value)
    checker = TRUSTED / 'check-repo.py'
    if (verifier_digest() != expected_verifier or sha(checker) != expected_checker or
            sha(GIT.resolve()) != expected_git or sha(Path(sys.executable).resolve()) != expected_python):
        raise ValueError('admitted verifier/checker bytes differ')
    validation_plan = runpy.run_path(str(TRUSTED / 'qualification_plan.py'))['validation_plan']
    objects = Objects(repository)
    _, before = objects.tree(base)
    tree, after = objects.tree(head)
    binding = {'repository': 'gonz0w/codevium', 'base': base, 'head': head, 'tree': tree,
               'verifier_sha256': expected_verifier, 'checker_sha256': expected_checker,
               'python_sha256': expected_python, 'git_sha256': expected_git}
    with tempfile.TemporaryDirectory(prefix='codevium-source-data-') as directory:
        snapshot = Path(directory)
        os.chmod(snapshot, 0o700)
        for name, entry in sorted(after.items()):
            body = objects.object('blob', entry['oid'], min(MAX_FILE, entry['size']))
            if len(body) != entry['size']:
                raise ValueError('blob size differs')
            path = snapshot / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(body)
        # Isolated Python and trusted checker path; never snapshot cwd/imports.
        bounded([sys.executable, '-I', '-B', str(checker), '--snapshot-root', str(snapshot)], TRUSTED, 1 << 20)
    return {'schema': 'codevium.source-data-review/v1', 'binding': binding,
            'candidate_data_checks': 'PASS', 'inventory_files': len(after),
            'changes': changes(before, after), 'native_exemptions': [],
            'plan': validation_plan(binding)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', type=Path, required=True)
    parser.add_argument('--base', required=True)
    parser.add_argument('--head', required=True)
    parser.add_argument('--expected-verifier-sha256', required=True)
    parser.add_argument('--expected-checker-sha256', required=True)
    parser.add_argument('--expected-git-sha256', required=True)
    parser.add_argument('--expected-python-sha256', required=True)
    args = parser.parse_args()
    try:
        report = inspect(args.repository, args.base, args.head,
                         args.expected_verifier_sha256, args.expected_checker_sha256,
                         args.expected_git_sha256, args.expected_python_sha256)
    except (ValueError, OSError, UnicodeError, RecursionError) as error:
        print(json.dumps({'schema': 'codevium.source-data-review/v1', 'candidate_data_checks': 'FAILED',
                          'merge_eligible': False, 'error_type': type(error).__name__}))
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
