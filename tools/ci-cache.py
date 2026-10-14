#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Attach a repository/platform/Python-scoped local development tool cache."""
import os
import platform
from pathlib import Path


def attach(root, tool_cache, repository):
    if repository != 'gonz0w/codevium':
        raise ValueError('unrecognized repository')
    version = (root / '.python-version').read_text().strip()
    if platform.python_version() != version:
        raise ValueError('install the exact .python-version on the local runner')
    profile = platform.system() + '-' + platform.machine() + '-' + version
    destination = tool_cache.resolve() / 'codevium' / profile
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    link = root / '.tools'
    if link.is_symlink() and link.resolve() == destination:
        return
    if link.exists() or link.is_symlink():
        raise ValueError('checkout must clean .tools before attaching the cache')
    link.symlink_to(destination, target_is_directory=True)


if __name__ == '__main__':
    attach(Path.cwd(), Path(os.environ['RUNNER_TOOL_CACHE']), os.environ['GITHUB_REPOSITORY'])
