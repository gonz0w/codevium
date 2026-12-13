#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Attach a repository/platform/Python-scoped local development tool cache."""
import os
import importlib.util
import platform
import shutil
from pathlib import Path

# Keep path-based loaders working without changing the caller's import path.
_guard_spec = importlib.util.spec_from_file_location('codevium_storage_guard', Path(__file__).with_name('storage_guard.py'))
_guard = importlib.util.module_from_spec(_guard_spec)
_guard_spec.loader.exec_module(_guard)
allocated_bytes = _guard.allocated_bytes
check_capacity = _guard.check_capacity


def preflight(destination):
    # Local decimal-byte defaults. Changes require reviewed local policy, not a retry override.
    used = allocated_bytes([destination])
    free = shutil.disk_usage(destination).free
    problems = check_capacity(used, free, 2_000_000_000, 20_000_000_000, 200_000_000_000)
    print(f'runner_cache_allocated_bytes={used} host_free_bytes={free} peak_bytes=2000000000')
    if problems:
        raise ValueError('; '.join(problems))


def attach(root, tool_cache, repository):
    if repository != 'gonz0w/codevium':
        raise ValueError('unrecognized repository')
    version = (root / '.python-version').read_text().strip()
    if platform.python_version() != version:
        raise ValueError('install the exact .python-version on the local runner')
    profile = platform.system() + '-' + platform.machine() + '-' + version
    destination = tool_cache.resolve() / 'codevium' / profile
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    preflight(destination)
    link = root / '.tools'
    if link.is_symlink() and link.resolve() == destination:
        return
    if link.exists() or link.is_symlink():
        raise ValueError('checkout must clean .tools before attaching the cache')
    link.symlink_to(destination, target_is_directory=True)


if __name__ == '__main__':
    attach(Path.cwd(), Path(os.environ['RUNNER_TOOL_CACHE']), os.environ['GITHUB_REPOSITORY'])
