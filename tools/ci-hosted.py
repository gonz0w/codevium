#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""External reviewer signature and disposable hosted admission for C01."""
import argparse
import base64
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import time

REPO = 'gonz0w/codevium'
PROFILE = 'macos-15-arm64'
NAMESPACE = 'codevium-c01-v1'
FIELDS = {'repository', 'pr', 'head', 'base', 'tree', 'profile', 'run',
          'expires_at', 'contracts', 'toolchain_sha256'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sign(record, key):
    """Reviewer only. The key remains outside Actions and the candidate."""
    require(set(record) == FIELDS, 'invalid review fields')
    data = json.dumps(record, sort_keys=True, separators=(',', ':')).encode()
    sig = subprocess.check_output(['ssh-keygen', '-Y', 'sign', '-f', str(key), '-n', NAMESPACE],
                                  input=data, timeout=30)
    return ' '.join([NAMESPACE, base64.b64encode(data).decode(), base64.b64encode(sig).decode()])


def watch(review, key):
    """Bind a pre-reviewed record to a fresh PR run, outside Actions."""
    require(set(review) == FIELDS - {'run'} and review['repository'] == REPO and
            review['profile'] == PROFILE and type(review['pr']) is int and review['pr'] > 0 and
            type(review['expires_at']) is int and time.time() < review['expires_at'] <= time.time() + 1200
            and all(re.fullmatch('[0-9a-f]{40}', review[x]) for x in ('base', 'head', 'tree')),
            'invalid or stale preapproval')

    def get(path):
        return json.loads(subprocess.check_output(['gh', 'api', f'repos/{REPO}/{path}'], timeout=15))

    def candidates():
        data = get(f"actions/workflows/repository.yml/runs?event=pull_request&head_sha={review['head']}&per_page=100")
        require(data['total_count'] == len(data['workflow_runs']), 'incomplete run inventory')
        return {run['id']: run for run in data['workflow_runs']}

    prior = candidates()
    print('Waiting for a fresh PR event', file=sys.stderr, flush=True)
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline and time.time() < review['expires_at']:
        time.sleep(5)
        runs = candidates()
        fresh = runs.keys() - prior.keys()
        if not fresh:
            continue
        run_id, = fresh
        run = runs[run_id]
        pr = get(f"pulls/{review['pr']}")
        merge = get("git/commits/" + pr['merge_commit_sha'])
        require(run['run_attempt'] == 1 and run['status'] in ('queued', 'in_progress') and
                run['head_sha'] == review['head'] and run['head_branch'] == pr['head']['ref'] and
                [p['number'] for p in run['pull_requests']] == [review['pr']] and
                pr['state'] == 'open' and not pr['draft'] and pr['base']['ref'] == 'main' and
                pr['head']['repo']['full_name'] == REPO and pr['user']['id'] == 15675079 and
                pr['base']['sha'] == review['base'] and pr['head']['sha'] == review['head'] and
                [p['sha'] for p in merge['parents']] == [review['base'], review['head']] and
                merge['tree']['sha'] == review['tree'] and time.time() < review['expires_at'],
                'provider source or run drift')
        return sign(dict(review, run=run_id), key)
    raise ValueError('no fresh matching run')


def verify(body, public, expected, now):
    require(len(body) <= 64000, 'oversized review')
    tag, payload, signature = body.split()
    require(tag == NAMESPACE, 'unknown review')
    data = base64.b64decode(payload, validate=True)
    pub = public.split()
    require(len(pub) >= 2 and pub[0] == 'ssh-ed25519' and re.fullmatch('[a-zA-Z0-9+/]+=*', pub[1]),
            'expected a pinned Ed25519 public key')
    with tempfile.TemporaryDirectory() as tmp:
        allowed, sig = Path(tmp) / 'allowed', Path(tmp) / 'sig'
        allowed.write_text(f'c01 ssh-ed25519 {pub[1]}\n')
        sig.write_bytes(base64.b64decode(signature, validate=True))
        result = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', str(allowed), '-I', 'c01',
                                 '-n', NAMESPACE, '-s', str(sig)], input=data, capture_output=True, timeout=5)
        require(result.returncode == 0, 'invalid reviewer signature')
    record = json.loads(data)
    require(isinstance(record, dict) and set(record) == FIELDS and
            all(type(record[k]) is type(v) and record[k] == v for k, v in expected.items()),
            'review does not match this run')
    require(type(record['expires_at']) is int and now < record['expires_at'] <= now + 1200,
            'expired or overlong approval')
    return record


def approval(expected, public):
    # Read only the current PR. Incomplete inventories and duplicate grants stop execution.
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        pages = json.loads(subprocess.check_output(
            ['gh', 'api', '--paginate', '--slurp',
             f"repos/{REPO}/issues/{expected['pr']}/comments?per_page=100"], timeout=15))
        matches = []
        for page in pages:
            for comment in page:
                body = comment['body']
                if body.startswith(NAMESPACE + ' '):
                    try:
                        matches.append(verify(body, public, expected, int(time.time())))
                    except ValueError:
                        continue
        if matches:
            require(len(matches) == 1, 'ambiguous approvals')
            return matches[0]
        time.sleep(10)
    raise ValueError('no signed approval for this run within three minutes')


TRANSITION_BASE = '997846fd5c5f165b3674f63453150bafcb28db4a'


def transition(profile, number, base, head, tree):
    if profile == 'v1':
        return None
    prefix = f'179-{base}-{head}-{tree}-'
    digest = profile.removeprefix(prefix)
    require(number == 179 and base == TRANSITION_BASE and profile.startswith(prefix)
            and re.fullmatch('[a-f0-9]{64}', digest), 'invalid one-time transition')
    return dict(pr_number=number, base=base, head=head, tree=tree, patch_sha256=digest)


def admit():
    env = os.environ
    require((platform.system(), platform.machine(), platform.python_version()) == ('Darwin', 'arm64', '3.14.7')
            and env['EXECUTOR_TYPE'] == 'github-hosted' and env['GITHUB_RUN_ATTEMPT'] == '1'
            and env['GITHUB_REPOSITORY'] == REPO and env['GITHUB_EVENT_NAME'] == 'pull_request',
            'unapproved hosted profile or event')
    event = json.loads(Path(env['GITHUB_EVENT_PATH']).read_bytes())
    pr = event['pull_request']
    require(not pr['draft'] and pr['base']['ref'] == 'main' and pr['state'] == 'open' and
            pr['base']['repo']['id'] == pr['head']['repo']['id'] == 1419631179 and
            pr['user']['id'] == 15675079, 'require owner PR ready for review')
    base, head, merge = pr['base']['sha'], pr['head']['sha'], env['GITHUB_SHA']
    adapter = runpy.run_path('tools/ci_actions.py')
    policy = adapter['POLICY']
    tree = policy._git('.', 'rev-parse', merge + '^{tree}').decode().strip()
    grant = transition(env['HOSTED_PROFILE'], event['number'], base, head, tree)
    expected = dict(repository=REPO, pr=event['number'], base=base, head=head, tree=tree,
                    profile=PROFILE, run=int(env['GITHUB_RUN_ID']))
    record = approval(expected, env['REVIEW_KEY'])
    rules = dict(schema=1, repository_id=1419631179, owner_id=15675079,
                 target_ref='refs/heads/main', contracts=record['contracts'])
    dossier = dict(schema=1, repository_id=1419631179, owner_id=15675079, trusted_revision=head if grant else base,
                   policy=rules, bootstrap=grant, native_hold='Hosted source only. Native held.',
                   expires_at=record['expires_at'], toolchain_sha256=record['toolchain_sha256'],
                   executor_profile=env['RUNNER_NAME'])
    selected = adapter['prepare']('.', event, env, dossier, record['toolchain_sha256'], int(time.time()),
                                  'bootstrap' if grant else 'standing')
    require(selected['route'] == ('POLICY_REVIEW' if grant else 'SOURCE_ONLY'), 'separate policy transition or full qualification required')
    # Toolchain identity is checked again from actual bytes by ci_actions after cold setup.
    free = shutil.disk_usage('.').free
    print('hosted_free_bytes_before_setup', free)
    require(free >= 4_000_000_000, 'need 2 GB setup allowance plus 2 GB reserve')
    path = Path(env['RUNNER_TOOL_CACHE']) / 'codevium/c01/admission.json'
    require(path.is_absolute() and not path.resolve().is_relative_to(Path.cwd()), 'external cache required')
    os.umask(0o077)
    path.parent.mkdir(mode=0o700, parents=True)
    with path.open('x') as output:
        json.dump(dossier, output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sign', type=Path, help='reviewed record JSON, outside Actions')
    parser.add_argument('--watch', action='store_true', help='bind review to one new matching run')
    parser.add_argument('--key', type=Path)
    args = parser.parse_args()
    if args.sign and args.key and 'GITHUB_ACTIONS' not in os.environ:
        print((watch if args.watch else sign)(json.loads(args.sign.read_bytes()), args.key))
    elif not args.sign and not args.key and not args.watch:
        admit()
    else:
        parser.error('signing requires an independent reviewer outside Actions')
