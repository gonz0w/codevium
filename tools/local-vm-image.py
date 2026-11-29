# SPDX-License-Identifier: BSD-3-Clause
"""Build the closed two-image Linux ARM64 local worker fixture."""
import gzip
import hashlib
import json
from pathlib import Path
import stat
import sys
import tarfile


def align(out, size):
    out.write(bytes(-size % 4))


def entry(out, name, mode, payload=b''):
    name = name.encode() + b'\0'
    fields = (0, mode, 0, 0, 1, 0, len(payload), 0, 0, 0, 0, len(name), 0)
    out.write(b'070701' + ''.join(f'{value:08x}' for value in fields).encode())
    out.write(name)
    align(out, 110 + len(name))
    out.write(payload)
    align(out, len(payload))


def image(path, init, archive=None, proxy=None):
    with path.open('xb') as raw, gzip.GzipFile(mode='wb', fileobj=raw, filename='', mtime=0, compresslevel=1) as out:
        for directory in ('dev', 'proc', 'work'):
            entry(out, directory, stat.S_IFDIR | 0o755)
        entry(out, 'init', stat.S_IFREG | 0o755, init)
        if archive is not None:
            for member in archive:
                if member.isdir():
                    entry(out, member.name, stat.S_IFDIR | member.mode)
                elif member.isfile():
                    entry(out, member.name, stat.S_IFREG | member.mode, archive.extractfile(member).read())
                else:
                    raise ValueError('unexpected Go distribution member type')
        if proxy is not None:
            directories = {'module-proxy'}
            files = []
            total = 0
            for path in sorted(proxy.rglob('*')):
                if path.parent.name != '@v' or path.suffix not in ('.mod', '.info', '.zip'):
                    continue
                if not path.is_file() or path.is_symlink():
                    raise ValueError('invalid offline module input')
                name = Path('module-proxy') / path.relative_to(proxy)
                directories.update(str(parent) for parent in name.parents if parent != Path('.'))
                total += path.stat().st_size
                if total > 64 << 20 or len(files) >= 512:
                    raise ValueError('offline module input exceeds build image budget')
                files.append((str(name), path))
            if not files:
                raise ValueError('empty offline module proxy')
            for directory in sorted(directories):
                entry(out, directory, stat.S_IFDIR | 0o555)
            for name, path in files:
                entry(out, name, stat.S_IFREG | 0o444, path.read_bytes())
        entry(out, 'TRAILER!!!', 0)


def main(init, go, output, proxy=''):
    output = Path(output)
    pins = json.loads(Path(__file__).with_name('go-artifacts.json').read_text())
    with open(go, 'rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != pins['artifacts']['linux_arm64']['sha256']:
            raise ValueError('wrong Go distribution')
    init = Path(init).read_bytes()
    with tarfile.open(go) as archive:
        files = ('bin/go', 'pkg/tool/linux_arm64/asm', 'pkg/tool/linux_arm64/compile',
                 'pkg/tool/linux_arm64/link', 'VERSION')
        tool = dict(Platform='linux/arm64', Version=pins['version'], Binary='/go/bin/go',
                    Argv=['build', '-trimpath', '-buildvcs=false', '-mod=vendor', '-p=2',
                          '-ldflags=-s -w', '-o', '/work/build/service', '.'],
                    Files={path: hashlib.sha256(archive.extractfile('go/' + path).read()).hexdigest()
                           for path in files})
        with (output / 'vm-tool.json').open('x') as stream:
            json.dump({key.lower(): value for key, value in tool.items()}, stream)
    with tarfile.open(go) as archive:
        image(output / 'vm-build.cpio.gz', init, archive, Path(proxy) if proxy else None)
    image(output / 'vm-test.cpio.gz', init)


if __name__ == '__main__':
    main(*sys.argv[1:])
