#!/usr/bin/env python3
"""Optional retention for flat, runner-owned logs in a private POSIX directory."""
import argparse
from collections import Counter
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import sys
import tempfile

from storage_guard import allocated_bytes, check_capacity


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def validate(policy):
    require(isinstance(policy, dict) and
            set(policy) == {'keep', 'budget_bytes', 'peak_bytes', 'reserve_bytes'} and
            all(type(v) is int and v >= 0 for v in policy.values()) and
            policy['keep'] > 0 and 0 < policy['peak_bytes'] <= policy['budget_bytes'],
            'invalid retention limits')


def location(root):
    path = Path(root).absolute()
    require(path == path.resolve() and '.git' not in path.parts, 'use a direct path outside Git')
    for parent in (path, *path.parents):
        try:
            (parent / '.git').lstat()
        except FileNotFoundError:
            continue
        raise ValueError('store cannot be in a worktree')
    return path


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(data):
    return hashlib.sha256(encode(data)).hexdigest()


def save(root, state):
    # A leftover staging file or unrecorded log blocks the next operation.
    with (root / 'pending').open('xb') as out:
        out.write(encode(dict(state=state, checksum=digest(state))))
        out.flush()
        os.fsync(out.fileno())
    os.replace(root / 'pending', root / 'cycles.json')


def identity(info):
    return [info.st_dev, info.st_ino]


def create(root, policy):
    """Initialize once. Never adopt an existing directory."""
    validate(policy)
    path = location(root)
    path.mkdir(mode=0o700)
    save(path, dict(schema=1, directory=identity(path.stat()), policy=policy, reports=[]))


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
            info.st_uid == os.geteuid(), 'expected a private regular file')
    return info


def private_directory(root):
    directory = location(root).lstat()
    require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.geteuid()
            and directory.st_mode & 0o077 == 0, 'store must be private')
    return directory


def ledger_version(root):
    info = regular(root / 'cycles.json')
    return identity(info), info.st_ctime_ns, info.st_size


def inventory(root, state):
    require(state['directory'] == identity(private_directory(root)), 'store identity changed')
    expected = {'cycles.json'}
    for report in state['reports']:
        key = report['id']
        require(len(key) == 32 and all(c in '0123456789abcdef' for c in key), 'invalid id')
        if not report['retired']:
            name = key + '.log'
            require(name not in expected, 'duplicate id')
            expected.add(name)
            info = regular(root / name)
            require(identity(info) == report['file'] and info.st_size == report['bytes'],
                    'output changed')
    require(set(os.listdir(root)) == expected, 'unknown or missing output, reconcile before use')


@contextmanager
def exclusive(path):
    root = location(path)
    directory = private_directory(root)
    # The directory lock survives atomic replacement of the report file.
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.path.samestat(os.fstat(fd), directory), 'store changed during open')
        regular(root / 'cycles.json')
        packet = json.loads((root / 'cycles.json').read_bytes())
        state = packet['state']
        require(state['schema'] == 1 and packet['checksum'] == digest(state),
                'invalid report checksum or schema')
        validate(state['policy'])
        inventory(root, state)
        yield root, state
    finally:
        os.close(fd)


def measure(root):
    return allocated_bytes([root]), shutil.disk_usage(root).free


def capacity(root, policy):
    used, free = measure(root)
    problems = check_capacity(used, free, policy['peak_bytes'], policy['budget_bytes'],
                              policy['reserve_bytes'])
    require(not problems, '; '.join(problems))
    return used, free


def candidates(state):
    counts = Counter()
    eligible = []
    for row in reversed(state['reports']):
        group = row['suite'], row['platform'], row['arch']
        if counts[group] >= state['policy']['keep'] and not row['hold'] and not row['retired']:
            eligible.append(row)
        if row['result'] != 'interrupted':
            counts[group] += 1
    return eligible[::-1]


def set_hold(root, key, hold, reason):
    """Record an authorized change without retiring any output."""
    require(type(hold) is bool and isinstance(reason, str) and reason.strip()
            and len(reason) <= 256, 'supply a hold decision and reason')
    with exclusive(root) as (root, state):
        for row in state['reports']:
            if row['id'] == key and not row['retired']:
                row.setdefault('decisions', []).append(dict(hold=hold, reason=reason))
                row['hold'] = hold
                save(root, state)
                return
        raise ValueError('no retained output with this id')


def inspect(root, *, preflight=False):
    with exclusive(root) as (root, state):
        used, free = capacity(root, state['policy']) if preflight else measure(root)
        return dict(state, allocated_bytes=used, free_bytes=free, plan=digest(state),
                    held=[r['id'] for r in state['reports'] if r['hold']],
                    eligible=[r['id'] for r in candidates(state)])


def remove_expired(root, state):
    rows = candidates(state)
    # Check the entire batch before the first unlink. Never walk a directory for deletion.
    inventory(root, state)
    for row in rows:
        with (root / (row['id'] + '.log')).open('rb') as log:
            require(hashlib.file_digest(log, 'sha256').hexdigest() == row['sha256'],
                    'log content changed')
    for row in rows:
        path = root / (row['id'] + '.log')
        require(identity(regular(path)) == row['file'], 'log identity changed')
        path.unlink()
        row['retired'] = True
    if rows:
        save(root, state)
    return [r['id'] for r in rows]


def retire(root, plan):
    with exclusive(root) as (root, state):
        require(plan == digest(state), 'stale retirement plan')
        before, _ = measure(root)
        retired = remove_expired(root, state)
        after, free = measure(root)
        return dict(retired=retired, before_bytes=before, after_bytes=after, free_bytes=free)


def run(root, execute, *, suite, platform, arch, source, command, policy=None, hold=False):
    """Call a trusted, synchronous runner. It writes a disposable log and returns an exit code."""
    fields = dict(suite=suite, platform=platform, arch=arch, source=source, command=command)
    require(all(isinstance(s, str) and s.strip() and len(s) <= 256 for s in fields.values()),
            'supply short, nonempty cycle metadata')
    require(type(hold) is bool, 'use an explicit boolean hold')
    with exclusive(root) as (root, state):
        if policy is not None:
            validate(policy)
            require(policy == state['policy'], 'store policy differs from runner policy')
        before, _ = capacity(root, state['policy'])
        version = ledger_version(root)
        key = secrets.token_hex(16)
        path = root / (key + '.log')
        code = None
        with path.open('x+b') as log:
            original = identity(os.fstat(log.fileno()))
            try:
                with tempfile.TemporaryFile(dir=root) as scratch:
                    status = execute(log, scratch)
                    require(type(status) is int, 'runner must return an integer status')
                    code = status
            finally:
                require(identity(private_directory(root)) == state['directory']
                        and ledger_version(root) == version, 'store changed during run')
                log.flush()
                os.fsync(log.fileno())
                require(identity(regular(path)) == original, 'runner output replaced')
                log.seek(0)
                result = 'interrupted' if code is None or code < 0 else 'passed' if code == 0 else 'failed'
                report = dict(fields, id=key, file=original, bytes=path.stat().st_size,
                              sha256=hashlib.file_digest(log, 'sha256').hexdigest(),
                              result=result, exit_code=code, hold=hold or code != 0, retired=False)
                state['reports'].append(report)
                inventory(root, state)
                save(root, state)
        after, free = measure(root)
        return dict(id=key, exit_code=code, before_bytes=before,
                    after_bytes=after, free_bytes=free)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('inspect', 'preflight', 'retire'))
    parser.add_argument('root', type=Path)
    parser.add_argument('--apply', metavar='PLAN', help='apply only this reviewed retirement plan')
    args = parser.parse_args()
    if args.apply is not None and args.operation != 'retire':
        parser.error('--apply requires retire')
    try:
        if args.apply is None:
            result = inspect(args.root, preflight=args.operation == 'preflight')
        else:
            result = retire(args.root, args.apply)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        print(f'retention stopped: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
