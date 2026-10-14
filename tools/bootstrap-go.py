#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Install the reviewed Go archive in .tools; never change the system toolchain."""
import hashlib
import io
import json
import platform
import shutil
import tarfile
import urllib.request
from pathlib import Path

root = Path(__file__).resolve().parent.parent
pins = json.loads((root / "tools/go-artifacts.json").read_text())
machine = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64", "amd64": "amd64"}.get(platform.machine())
target = f"{platform.system().lower()}_{machine}"
artifact = pins["artifacts"].get(target)
if not artifact:
    raise SystemExit(f"No reviewed Go archive for {target}")
destination = root / ".tools/go"
marker = root / ".tools/go-archive.sha256"
if (destination / "bin/go").exists() and marker.exists() and marker.read_text().strip() == artifact["sha256"]:
    print(f"Pinned {pins['version']} ready")
    raise SystemExit(0)
print(f"Downloading {pins['version']} for {target}", flush=True)
with urllib.request.urlopen(artifact["url"], timeout=60) as response:
    data = response.read()
if hashlib.sha256(data).hexdigest() != artifact["sha256"]:
    raise SystemExit("Go archive checksum mismatch")
destination.parent.mkdir(exist_ok=True)
staging = root / ".tools/go-stage"
if staging.exists():
    shutil.rmtree(staging)
staging.mkdir()
try:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive.getmembers():
            parts = Path(member.name).parts
            if not parts or parts[0] != "go" or ".." in parts or not (member.isfile() or member.isdir()):
                raise SystemExit("Unexpected Go archive member")
        archive.extractall(staging, filter="data")
    if destination.exists():
        shutil.rmtree(destination)
    (staging / "go").rename(destination)
    marker.write_text(artifact["sha256"] + "\n")
finally:
    shutil.rmtree(staging)
print(f"Pinned {pins['version']} ready")
