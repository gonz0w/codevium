#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Run the reviewed product composition on a separately admitted local worker."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import signal
import stat
import subprocess
import time


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read_json(path):
    def unique(pairs):
        data = dict(pairs)
        require(len(data) == len(pairs), 'duplicate JSON field')
        return data
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def owner_only(path, kind):
    info = path.lstat()
    require(kind(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            'product admission needs private operator-owned storage')


def git(repo, *args):
    return subprocess.check_output(['/usr/bin/git', '-C', repo, *args], timeout=20, text=True).strip()


def check_binding(pr, env, controller, candidate):
    rid = '1419631179'
    require(env['GITHUB_REPOSITORY_ID'] == rid and env['GITHUB_REPOSITORY_OWNER_ID'] == '15675079'
            and env['GITHUB_REPOSITORY'] == 'gonz0w/codevium' and env['GITHUB_ACTOR_ID'] == '15675079'
            and env['RUNNER_NAME'] == 'codevium-local-product' and env['GITHUB_RUN_ATTEMPT'] == '1',
            'unapproved product runner or actor')
    require(pr['state'] == 'open' and str(pr['number']) == env['PRODUCT_PR']
            and pr['user']['id'] == 15675079 and pr['base']['ref'] == 'main'
            and str(pr['base']['repo']['id']) == rid and str(pr['head']['repo']['id']) == rid,
            'unapproved PR or repository')
    base, head, merge = pr['base']['sha'], pr['head']['sha'], pr['merge_commit_sha']
    require(all(isinstance(s, str) and re.fullmatch('[0-9a-f]{40}', s) for s in (base, head, merge)),
            'provider merge identity unavailable')
    controller_sha = git(controller, 'rev-parse', 'HEAD')
    workflow = env['GITHUB_WORKFLOW_SHA']
    if env['GITHUB_EVENT_NAME'] == 'workflow_dispatch':
        require(env['GITHUB_REF'] == 'refs/heads/main'
                and env['GITHUB_WORKFLOW_REF'] == 'gonz0w/codevium/.github/workflows/local-product.yml@refs/heads/main'
                and controller_sha == workflow == env['GITHUB_SHA'] == base, 'unapproved dispatch context')
    else:
        ref = f"refs/pull/{pr['number']}/merge"
        path = '.github/workflows/repository.yml'
        require(env['GITHUB_EVENT_NAME'] == 'pull_request' and env['GITHUB_REF'] == ref
                and env['GITHUB_WORKFLOW_REF'] == f'gonz0w/codevium/{path}@{ref}'
                and workflow == env['GITHUB_SHA'] == merge and any(
                    label['name'] == 'codevium-product' for label in pr['labels']),
                'unapproved PR workflow context')
        require(git(controller, 'rev-parse', 'HEAD:' + path) == git(candidate, 'rev-parse', merge + ':' + path),
                'PR workflow differs from independently installed controller')
    require(git(candidate, 'rev-parse', 'HEAD') == merge
            and git(candidate, 'show', '-s', '--format=%P', merge).split() == [base, head],
            'unexpected merge or parent order')
    tree = git(candidate, 'rev-parse', merge + '^{tree}')
    require(tree == git(candidate, 'rev-parse', head + '^{tree}'), 'update candidate to current main')
    subprocess.run(['/usr/bin/git', '-C', candidate, 'merge-base', '--is-ancestor', base, head], check=True)
    for repo in (controller, candidate):
        require(not git(repo, 'status', '--porcelain', '--untracked-files=all'), 'unclean checkout')
    result = dict(repository=env['GITHUB_REPOSITORY'], pr=pr['number'], base=base, head=head, merge=merge,
                tree=tree, workflow=env['GITHUB_WORKFLOW_SHA'], run=env['GITHUB_RUN_ID'],
                runner=env['RUNNER_NAME'])
    if env['GITHUB_EVENT_NAME'] == 'pull_request':
        result.update(controller=controller_sha, event='pull_request')
    return result


def admit(packet, binding, now):
    require(set(packet) == {'binding', 'expires_at'} and json.dumps(packet['binding'], sort_keys=True) == json.dumps(binding, sort_keys=True),
            'missing or stale operator approval')
    expires = packet['expires_at']
    require(type(expires) is int and now < expires <= now + 2400, 'invalid product admission lifetime')
    return expires


def execute(candidate, env, log, deadline):
    for target in ('tools', 'verify'):
        remaining = deadline - time.monotonic()
        require(remaining > 0, 'product admission expired')
        with subprocess.Popen(['/usr/bin/make', target], cwd=candidate, env=env, stdin=subprocess.DEVNULL,
                              stdout=log, stderr=subprocess.STDOUT, start_new_session=True, umask=0o022) as proc:
            try:
                require(proc.wait(timeout=remaining) == 0, 'make ' + target + ' failed')
            finally:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                else:
                    raise RuntimeError('surviving command group terminated; reconcile worker custody')


def collect(candidate, directory, merge):
    product = candidate / '.tools/product-results.json'
    labs = list((candidate / '.tools/server-contracts').iterdir())
    require(read_json(product)['candidate'] == merge and len(labs) == 1, 'missing fresh product or lab result')
    lab = labs[0]
    require(re.fullmatch('[0-9a-f]{32}', lab.name) and read_json(lab / 'candidate.json')['base'] == merge,
            'lab revision mismatch')
    result, samples, cleanup = (read_json(lab / f) for f in ('result.json', 'resources.json', 'cleanup.json'))
    require(result['passed'] is True and result['returncode'] == 0 and not result.get('resource_breaches')
            and samples and all(0 < row['owned_data_bytes'] <= 256 << 20 and row['vm_free_bytes'] >= 4 << 30
                                and 'observer_error' not in row for row in samples), 'incomplete lab observation')
    require(cleanup['container_absent'] is True and cleanup['volume_absent'] is True, 'incomplete lab cleanup')
    owner = read_json(lab / 'owner.json')
    name = owner['name']
    require(re.fullmatch('codevium-b02-[0-9a-f]{16}', name) and owner['volume'] == name + '-data'
            and owner['directory'] == '/var/tmp/' + name, 'unexpected lab identity')
    for argv, absent in ((['podman', 'ps', '-a', '--format', '{{.Names}}'], name),
                         (['podman', 'volume', 'ls', '--format', '{{.Name}}'], owner['volume'])):
        names = subprocess.check_output(['podman', 'machine', 'ssh', '--', shlex.join(argv)],
                                        text=True, timeout=20).splitlines()
        require(absent not in names, 'guest cleanup unconfirmed')
    subprocess.run(['podman', 'machine', 'ssh', '--', shlex.join(['test', '!', '-e', owner['directory']])],
                   check=True, timeout=20)
    files = [product, lab / 'result.json', lab / 'resources.json', lab / 'inputs.json', lab / 'cleanup.json']
    hashes = {}
    for f in files:
        raw = f.read_bytes()
        (directory / f.name).write_bytes(raw)
        hashes[f.name] = hashlib.sha256(raw).hexdigest()
    return {'lab': lab.name, 'sha256': hashes}


def run_admitted(candidate, root, directory, packet_path, binding, env):
    def approval():
        owner_only(packet_path, stat.S_ISREG)
        require(packet_path.stat().st_size <= 8192, 'product admission too large')
        return read_json(packet_path)

    packet = approval()
    initial = binding()
    expires = admit(packet, initial, time.time())
    require(not os.path.lexists(candidate / '.tools') and not git(candidate, 'ls-files', '--others', '--ignored', '--exclude-standard'),
            'candidate already contains ignored inputs')
    require(not os.path.lexists(directory / 'started'), 'run already consumed')
    active = root / 'active'
    with active.open('x') as lock:
        lock.write(env['GITHUB_RUN_ID'] + '\n')
        slot = os.fstat(lock.fileno())
    # Keep both markers on failure. The controller reconciles the Mac and VM before another launch.
    (directory / 'started').touch(exist_ok=False)
    child = {k: env[k] for k in ('HOME', 'PATH', 'TMPDIR', 'LANG', 'RUNNER_TRACKING_ID') if k in env}
    child['PATH'] = os.pathsep.join([str(candidate / '.tools/go/bin'), str(candidate / '.tools/venv/bin'), child['PATH']])
    with (directory / 'commands.log').open('xb') as log:
        execute(candidate, child, log, time.monotonic() + expires - time.time())
    evidence = collect(candidate, directory, initial['merge'])
    require(approval() == packet and binding() == initial, 'approval or PR changed during execution')
    admit(packet, initial, time.time())
    receipt = json.dumps({'binding': initial, 'evidence': evidence}, indent=2)
    require(os.path.samestat(slot, active.lstat()) and active.read_text().strip() == initial['run'],
            'worker reservation changed; retain for reconciliation')
    with (directory / 'completed.json').open('x') as out:
        out.write(receipt + '\n')
    active.unlink()
    print(receipt)


def main():
    env = os.environ
    require((platform.system(), platform.machine()) == ('Darwin', 'arm64'), 'expected macOS ARM64')
    require(re.fullmatch('[1-9][0-9]*', env['GITHUB_RUN_ID']) and re.fullmatch('[1-9][0-9]*', env['PRODUCT_PR']),
            'invalid run or pull request number')
    controller = Path(__file__).resolve().parents[1]
    workspace = Path(env['GITHUB_WORKSPACE']).resolve()
    candidate = workspace / ('product-' + env['GITHUB_RUN_ID']) / 'candidate'
    root = Path(env['RUNNER_TOOL_CACHE']) / 'codevium/product-ci'
    require(root.is_absolute() and root.resolve() == root and not root.is_relative_to(Path(env['GITHUB_WORKSPACE']).resolve()),
            'admission must be external')
    if env['GITHUB_EVENT_NAME'] == 'pull_request':
        require(controller == root.parent / 'product-controller', 'product controller must be installed externally')
    directory = root / env['GITHUB_RUN_ID']
    packet_path = directory / 'admission.json'
    owner_only(root, stat.S_ISDIR)
    owner_only(directory, stat.S_ISDIR)
    os.umask(0o077)

    def binding():
        raw = subprocess.check_output(['gh', 'api', 'repos/gonz0w/codevium/pulls/' + env['PRODUCT_PR']],
                                      timeout=20)
        return check_binding(json.loads(raw), env, controller, candidate)

    run_admitted(candidate, root, directory, packet_path, binding, env)


if __name__ == '__main__':
    main()
