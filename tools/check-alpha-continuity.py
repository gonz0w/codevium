# SPDX-License-Identifier: BSD-3-Clause
"""Compare one offline L06 capture against independently retained inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import stat

REPLIES = ('projects', 'second', 'status', 'proof', 'export',
           'import', 'agent-a', 'agent-b', 'conflict', 'receipt')


# server.writeFault serializes the zero-value wire.Response with this category.
DENIAL = (b'{"category":"scope-rejected","data":null,"incarnation":"","next_action":null,'
          b'"reason":null,"request_id":"","schema":"codevium.responses/v1",'
          b'"versions":{"objective":0,"task":0}}')


def regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError('expected an independent regular file')
    return info


def digest(path):
    info = regular(path)
    with path.open('rb') as stream:
        return info.st_size, hashlib.file_digest(stream, 'sha256').hexdigest()


def inventory(root):
    files = {}

    def visit(directory):
        if not stat.S_ISDIR(directory.lstat().st_mode):
            raise ValueError('expected a directory')
        for path in directory.iterdir():
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                visit(path)
            else:
                files[path.relative_to(root).as_posix()] = (bool(mode & 0o111), *digest(path))

    visit(root)
    if not files:
        raise ValueError('empty source inventory')
    return files


def compare(reference, capture):
    for directory in (reference, capture):
        if not stat.S_ISDIR(directory.lstat().st_mode):
            raise ValueError('expected a capture directory')
    if reference.samefile(capture):
        raise ValueError('capture must be separate from reference')

    hashes = {}
    for name in (*REPLIES, 'epoch'):
        expected = reference / name
        observed = capture / name
        size, checksum = digest(expected)
        if not size or digest(observed) != (size, checksum):
            raise ValueError(f'{name} missing content or changed')
        hashes[name] = checksum

    status = capture / 'revoked-status'
    body = capture / 'revoked-body'
    if (regular(status).st_size > 4 or status.read_bytes() not in (b'403', b'403\n')
            or regular(body).st_size != len(DENIAL) or body.read_bytes() != DENIAL):
        raise ValueError('expected revoked blob denial with exact scope error')

    files = inventory(reference / 'tree')
    if inventory(capture / 'tree') != files:
        raise ValueError('export paths, modes or bytes changed')
    return {'epoch_sha256': hashes.pop('epoch'), 'comparison_sha256': hashes,
            'file_count': len(files), 'total_bytes': sum(item[1] for item in files.values()),
            'revoked_blob_http_status': 403}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reference', type=Path)
    parser.add_argument('capture', type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(compare(args.reference, args.capture), sort_keys=True))
    except ValueError as error:
        parser.exit(1, f'hold: {error}\n')
    except (OSError, RecursionError):
        parser.exit(1, 'hold: incomplete or unreadable capture\n')


if __name__ == '__main__':
    main()
