#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Preview or apply an authorized device-number correction for one idle log group."""
import argparse
import fcntl
import hashlib
import json
import os
import re
import sys

import retention as rt
import run_retained as runner


def recover(suite, previous, current, apply=None):
    rt.require(re.fullmatch(r"[A-Za-z0-9_.-]{1,96}", suite), "invalid suite")
    rt.require(previous != current and min(previous, current) >= 0, "expected distinct devices")
    _, policy = runner.settings()
    host = os.uname()
    group = dict(suite=suite, platform=host.sysname, arch=host.machine,
                 command=runner.PROJECT + "/" + suite)
    root = runner.prepare(group, policy, migrate=True)
    # Use the normal directory lock. Ordinary exclusive() rightly rejects
    # the old device before the corrected inventory can be checked.
    directory = rt.private_directory(root)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        rt.require(os.path.samestat(directory, os.fstat(fd)) and directory.st_dev == current,
                   "unexpected directory device")
        version = rt.ledger_version(root)
        packet = json.loads((root / "cycles.json").read_bytes())
        state = packet["state"]
        original = rt.digest(state)
        rt.require(set(packet) == {"state", "checksum"} and packet["checksum"] == original
                   and state["schema"] == 1 and state["policy"] == policy, "unexpected ledger")
        rt.require(state["directory"] == [previous, directory.st_ino], "directory identity changed")
        rt.require(state["reports"], "no suite evidence")
        rt.capacity(root, policy)
        state["directory"][0] = current
        live = []
        for row in state["reports"]:
            rt.require(all(row[k] == v for k, v in group.items()), "wrong suite")
            rt.require(type(row["retired"]) is bool and type(row["hold"]) is bool, "invalid disposition")
            if not row["retired"]:
                rt.require(row["file"][0] == previous, "mixed log devices")
                row["file"][0] = current
                live.append(row)
        # Only the device numbers in memory changed. The pinned inventory
        # still requires exact names, inodes, sizes, owners and link counts.
        rt.inventory(root, state)
        versions = {}
        for row in live:
            path = root / (row["id"] + ".log")
            with path.open("rb") as stream:
                info = os.fstat(stream.fileno())
                rt.require(rt.identity(info) == row["file"], "log replaced")
                versions[path] = info.st_ctime_ns
                rt.require(hashlib.file_digest(stream, "sha256").hexdigest() == row["sha256"],
                           "log content changed")
        receipt = dict(suite=suite, previous=previous, current=current, before=original,
                       after=rt.digest(state), reports=len(state["reports"]), logs=len(live),
                       held=[r["id"] for r in live if r["hold"]])
        plan = rt.digest(dict(receipt=receipt, ledger=version, root=str(root)))
        if apply is not None:
            rt.require(apply == plan, "stale recovery plan")
            rt.inventory(root, state)
            rt.require(all(rt.regular(p).st_ctime_ns == stamp for p, stamp in versions.items())
                       and rt.ledger_version(root) == version, "store changed during recovery")
            rt.save(root, state)
        return dict(receipt, plan=plan, applied=apply is not None)
    finally:
        os.close(fd)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite")
    parser.add_argument("previous", type=int)
    parser.add_argument("current", type=int)
    parser.add_argument("--apply", metavar="PLAN")
    try:
        print(json.dumps(recover(**vars(parser.parse_args()))))
    except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
        print("recovery stopped:", error, file=sys.stderr)
        raise SystemExit(125)
