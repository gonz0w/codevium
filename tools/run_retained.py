#!/usr/bin/env python3
"""Wrap one synchronous POSIX suite. Usage: run_retained.py SUITE -- COMMAND [ARGS...] or run_retained.py --migrate SUITE"""
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import time
import tomllib

import retention as rt
from storage_guard import allocated_bytes

PROJECT = 'codevium'
CANCEL = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)
TRUNCATED = b"\n[log truncated]\n"


def settings():
    script = Path(__file__).resolve()
    for root in script.parents:
        path = root / "retention.toml"
        if path.is_symlink():
            raise ValueError("unsafe policy path")
        if path.is_file():
            policy = tomllib.loads(path.read_text(encoding="utf-8"))
            rt.require(policy.pop("runner", None) == script.relative_to(root).as_posix(),
                       "wrong retention entry point")
            rt.validate(policy)
            rt.require(policy["keep"] == 2, "expected two completed cycles")
            rt.require(policy["peak_bytes"] >= len(TRUNCATED), "log limit cannot hold a marker")
            return root, policy
        if (root / ".git").exists():
            break
    raise ValueError("missing retention.toml")


def prepare(group, policy, *, migrate=False):
    home = Path.home()
    rt.require(home.is_absolute() and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", PROJECT),
               "invalid home or project")
    base = rt.location(home / ".temper-test-logs-v1")
    project = base / PROJECT
    for directory in (base, project):
        if not migrate:
            directory.mkdir(mode=0o700, exist_ok=True)
        rt.private_directory(directory)
    store = project / rt.digest(group)
    if not migrate and not store.exists():
        rt.create(store, policy)
    # Every checkout shares the same suite window. Account for all project suites.
    rt.require(allocated_bytes([project]) + policy["peak_bytes"] <= policy["budget_bytes"],
               "project log budget exceeded across suites")
    return store


def source(root):
    if (root / ".git").exists():
        commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
                                         timeout=10, stderr=subprocess.DEVNULL).decode().strip()
        rt.require(re.fullmatch(r"[a-f0-9]{40,64}", commit), "invalid base revision")
        return "HEAD:" + commit
    return "unversioned:runner:" + hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def stream(command, log, limit):
    """Forward both byte streams. Reap the direct child before the report closes."""
    cancelled = 0
    forwarded = False
    truncated = False

    def cancel(sig, frame):
        nonlocal cancelled
        cancelled = sig

    handlers = {sig: signal.signal(sig, cancel) for sig in CANCEL}
    try:
        # Preserve the outer supervisor process group and inherited Make jobserver.
        with selectors.DefaultSelector() as streams, subprocess.Popen(
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                close_fds=False) as child:
            try:
                streams.register(child.stdout, selectors.EVENT_READ, sys.stdout.buffer)
                streams.register(child.stderr, selectors.EVENT_READ, sys.stderr.buffer)
                while streams.get_map() or child.poll() is None:
                    # The outer controller owns the deadline and whole process group.
                    # Do not shorten the product or database cleanup window.
                    if cancelled and not forwarded:
                        child.send_signal(cancelled)
                        forwarded = True
                    if not streams.get_map():
                        time.sleep(0.05)
                        continue
                    for key, _ in streams.select(0.2):
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            streams.unregister(key.fd)
                            continue
                        key.data.write(chunk)
                        key.data.flush()
                        if truncated:
                            continue
                        remaining = limit - log.tell()
                        log.write(chunk[:remaining])
                        if len(chunk) > remaining:
                            # Keep draining both pipes so the suite can finish its own cleanup.
                            log.seek(limit - len(TRUNCATED))
                            log.write(TRUNCATED)
                            truncated = True
                status = child.wait()
            except BaseException:
                child.kill()
                raise
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
    if truncated:
        print("retention: log truncated at capture limit", file=sys.stderr)
        status = status or 125
    if cancelled:
        return -cancelled
    return 128 - status if status in {128 + sig for sig in (*CANCEL, signal.SIGKILL)} else status


def migrate_window(store, group, policy):
    """Rebind an idle, verified group. A second invocation reconciles surplus logs."""
    with rt.exclusive(store) as (root, state):
        old = state["policy"]
        rt.require(old in (policy, dict(policy, keep=3)), "unexpected store limits")
        rt.capacity(root, policy)
        version = rt.ledger_version(root)
        for row in state["reports"]:
            rt.require(all(row[key] == value for key, value in group.items()), "wrong suite")
            if not row["retired"]:
                with (root / (row["id"] + ".log")).open("rb") as log:
                    actual = hashlib.file_digest(log, "sha256").hexdigest()
                rt.require(actual == row["sha256"], "log content changed")
        rt.inventory(root, state)
        rt.require(rt.ledger_version(root) == version, "store changed during migration")
        if old != policy:
            state["policy"] = policy
            rt.save(root, state)
        plan = rt.digest(state)
    # Reacquire the lock and require a fresh matching plan before any removal.
    receipt = rt.retire(store, plan)
    receipt.update(group, previous_keep=old["keep"], keep=policy["keep"])
    print("retention", json.dumps(receipt), file=sys.stderr)
    return 0


def main(args):
    migrate = len(args) == 2 and args[0] == "--migrate"
    if not migrate and (len(args) < 3 or args[1] != "--"):
        raise ValueError(__doc__)
    suite = args[1] if migrate else args[0]
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,96}", suite):
        raise ValueError(__doc__)
    root, policy = settings()
    host = os.uname()
    group = dict(suite=suite, platform=host.sysname, arch=host.machine, command=PROJECT + "/" + suite)
    store = prepare(group, policy, migrate=migrate)
    if migrate:
        return migrate_window(store, group, policy)
    status = None

    def execute(log, scratch):
        nonlocal status
        status = stream(args[2:], log, policy["peak_bytes"])
        return status

    try:
        rt.run(store, execute, source=source(root), policy=policy, **group)
        preview = rt.inspect(store)
        rt.require(preview["policy"] == policy and all(
            all(r[k] == v for k, v in group.items()) for r in preview["reports"]),
            "unrecognized runner or policy")
        if preview["eligible"]:
            receipt = rt.retire(store, preview["plan"])
            print("retention", json.dumps(receipt), file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        if not status:
            raise
        print("retention stopped after a failed check, inspect the store", file=sys.stderr)
    return 128 - status if status < 0 else status


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print("retention stopped:", error, file=sys.stderr)
        raise SystemExit(125)
