#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Manage the private Codevium bootstrap runner without exposing registration tokens."""
import argparse
import hashlib
import json
import os
import platform
import signal
import subprocess
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / '.tools/local-runner'
REPOSITORIES = ('codevium',)
VERSION = '2.337.0'
ARCHIVE_SHA = '5a2cd92908a93d7276a194e1de6008099f3e7946f3f8e14aa7a1a7b4a31fdec2'


def runner_directory(repository):
    if repository not in REPOSITORIES:
        raise ValueError('unrecognized repository')
    return STATE / repository



def process_environment():
    return {key: value for key, value in os.environ.items()
            if not key.startswith(('AWS_', 'GH_', 'GITHUB_')) and key != 'SSH_AUTH_SOCK'}


def alive(pid, directory):
    try:
        os.kill(pid, 0)
        command = subprocess.run(['ps', '-p', str(pid), '-o', 'command='], capture_output=True, check=True).stdout.decode()
        # Never signal an unrelated process if the OS has reused an old PID.
        return str(directory / 'run.sh') in command
    except ProcessLookupError:
        return False


def install():
    if platform.system() != 'Darwin' or platform.machine() != 'arm64':
        raise ValueError('this reviewed runner archive supports macOS ARM64 only')
    expected = (ROOT / '.python-version').read_text().strip()
    if platform.python_version() != expected:
        raise ValueError('install the exact pinned Python version first')
    metadata = subprocess.run(['gh', 'api', 'repos/gonz0w/codevium'], capture_output=True, check=True)
    if not json.loads(metadata.stdout)['private']:
        raise ValueError('this runner is scoped to trusted private code only')
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    archive = STATE / ('actions-runner-osx-arm64-' + VERSION + '.tar.gz')
    if not archive.exists() or hashlib.file_digest(archive.open('rb'), 'sha256').hexdigest() != ARCHIVE_SHA:
        request = urllib.request.Request('https://github.com/actions/runner/releases/download/v' + VERSION + '/' + archive.name,
                                         headers={'User-Agent': 'codevium-local-runner'})
        temporary = archive.with_suffix('.part')
        with urllib.request.urlopen(request, timeout=60) as response, temporary.open('wb') as output:
            while block := response.read(1 << 20):
                output.write(block)
        with temporary.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != ARCHIVE_SHA:
                temporary.unlink()
                raise ValueError('runner archive checksum mismatch')
        temporary.replace(archive)
    for repository in REPOSITORIES:
        directory = runner_directory(repository)
        directory.mkdir(exist_ok=True, mode=0o700)
        if not (directory / 'config.sh').exists():
            with tarfile.open(archive) as bundle:
                bundle.extractall(directory, filter='tar')
        if not (directory / '.runner').exists():
            response = subprocess.run(['gh', 'api', '--method', 'POST', 'repos/gonz0w/' + repository + '/actions/runners/registration-token'],
                                      capture_output=True, check=True)
            token = json.loads(response.stdout)['token']
            result = subprocess.run([str(directory / 'config.sh'), '--unattended', '--url', 'https://github.com/gonz0w/' + repository,
                                     '--token', token, '--name', 'codevium-local-' + repository, '--labels', 'codevium-local', '--work', '_work'],
                                    cwd=directory, env=process_environment(), capture_output=True)
            if result.returncode:
                raise ValueError('runner registration failed; inspect GitHub repository runner settings')
        print(repository + ': registered')


def manage(mode):
    for repository in REPOSITORIES:
        directory = runner_directory(repository)
        marker = directory / 'listener.pid'
        pid = int(marker.read_text()) if marker.exists() else None
        running = pid is not None and alive(pid, directory)
        if mode == 'start' and not running:
            if not (directory / '.runner').exists():
                raise ValueError('install/register the runners first')
            with (directory / 'listener.log').open('ab') as log:
                process = subprocess.Popen([str(directory / 'run.sh')], cwd=directory,
                                           env=process_environment(), stdin=subprocess.DEVNULL,
                                           stdout=log, stderr=log, start_new_session=True)
            marker.write_text(str(process.pid) + '\n')
            running = True
        elif mode == 'stop' and running:
            os.killpg(pid, signal.SIGINT)
            marker.unlink()
            running = False
        print(repository + (': listener running' if running else ': listener stopped'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=('install', 'start', 'stop', 'status'))
    args = parser.parse_args()
    os.umask(0o077)
    try:
        install() if args.mode == 'install' else manage(args.mode)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Local runner setup failed; no registration token is printed. Check permissions, network and pinned prerequisites.')
