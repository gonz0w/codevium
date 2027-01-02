#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Run the bounded actual PostgreSQL/TLS publication/recovery contract on the owned Linux lab."""
from contextlib import contextmanager
from pathlib import Path
import argparse
import hashlib
import importlib.util
import io
import json
import os
import re
import runpy
import select
import shlex
import shutil
import subprocess
import tarfile
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / 'docs/research/server-admission/evidence/attempt-20261018-082330'


def record(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


READ_API_ROOTS = (
    'internal/source', 'internal/security', 'internal/server', 'internal/wire',
    'internal/serverclient', 'cmd/codevium-server', 'cmd/codevium-install',
    'cmd/codevium-client', 'internal/worker', 'cmd/codevium-job-guest',
    'examples/first-go-service', 'internal/toolchain', 'internal/localrelease', 'internal/validation',
)


def is_read_api_source(name):
    return (name.endswith(('.go', '.sql')) or name.startswith('examples/first-go-service/')
            or name.startswith('cmd/codevium-client/') and name.endswith(('.html', '.css')))


def read_api_source_paths(root):
    """Select the same source and service fixtures for capture and verification."""
    return sorted(path for folder in READ_API_ROOTS for path in (root / folder).rglob('*')
                  if path.is_file() and is_read_api_source(path.relative_to(root).as_posix()))


def resource_evidence(stdout, first_workflow=False):
    """Independent budget oracle: an exit-zero test with no emitter cannot pass."""
    rows = re.findall(r'Linux API process ([0-9]+) kernel high-water RSS bytes: ([0-9]+)', stdout)
    controls = re.findall(r'Linux control kernel high-water RSS bytes: ([0-9]+)', stdout)
    totals = re.findall(r'conservative sum of all API process high-water RSS bytes \(including restart\): ([0-9]+)', stdout)
    if len(rows) != 3 or {name for name, _ in rows} != {'1', '2', '3'} or len(controls) != 1 or len(totals) != 1:
        raise ValueError('missing or duplicate native process resource evidence')
    peaks = {name: int(value) for name, value in rows}
    admin_rows = re.findall(r'Linux Admin process ([0-9]+) kernel high-water RSS bytes: ([0-9]+)', stdout)
    expected_admin = {'1', '2'} if first_workflow else set()
    admin = {name: int(value) for name, value in admin_rows}
    if set(admin) != expected_admin or len(admin_rows) != len(expected_admin):
        raise ValueError('unexpected, missing or duplicate Admin resource evidence')
    observed = [*peaks.values(), *admin.values()]
    total, control = int(totals[0]), int(controls[0])
    if any(not 0 < value <= 512 << 20 for value in observed) or not 0 < control <= 512 << 20 or total != sum(observed) or total > 1 << 30:
        raise ValueError('native process resources are zero, inconsistent or over budget')
    result = {'api_kernel_high_water_bytes': peaks, 'control_kernel_high_water_bytes': control,
            'conservative_api_peak_sum_bytes': total}
    if first_workflow:
        result['admin_kernel_high_water_bytes'] = admin
    return result


def first_workflow_bootstrap(template):
    """Reuse owned setup with the already-present pinned image; never pull it."""
    begin = template.index("  token_url=")
    end = template.index("  password=", begin)
    adapted = template[:begin] + "  local=json.loads(remote(['podman','image','inspect',owner['image']]).stdout)\n  if len(local)!=1 or owner['image'] not in local[0].get('RepoDigests',[]) or local[0].get('Architecture')!='arm64' or local[0].get('Os')!='linux':raise RuntimeError('Existing exact local image unavailable; no pull or cache substitution permitted')\n  owner['image_inspect']=local[0]['Id'];owner['image_acquisition']='existing exact local RepoDigest only; no registry contact/pull';owner['compressed_layer_bytes']=0\n" + template[end:]
    old_run = "command=['podman','run','-d'"
    if adapted.count(old_run) != 1:
        raise ValueError('owned setup run boundary changed; stop for review')
    return adapted.replace(old_run, "command=['podman','run','--pull=never','-d'", 1)


def stop_first_workflow(lab, owner):
    """Stop only this recorded immutable container ID; retain every owned byte."""
    identifier = owner.get('container_id', '')
    if not re.fullmatch(r'[0-9a-f]{64}', identifier):
        raise RuntimeError('Recorded container identity unavailable; retain UNKNOWN')
    before = json.loads(lab.remote(['podman', 'container', 'inspect', identifier]).stdout)
    if len(before) != 1 or before[0].get('Id') != identifier or before[0].get('Name') != owner['name'] or before[0].get('Config', {}).get('Labels', {}).get('io.codevium.b02.owner') != owner['token']:
        raise RuntimeError('Recorded container identity changed; no stop permitted')
    lab.remote(['podman', 'stop', '--time', '5', identifier], timeout=15)
    after = json.loads(lab.remote(['podman', 'container', 'inspect', identifier]).stdout)
    if len(after) != 1 or after[0].get('Id') != identifier or after[0].get('State', {}).get('Running') is not False:
        raise RuntimeError('Recorded container stop unconfirmed; retain UNKNOWN')
    return {'container_id': identifier, 'container_stopped': True, 'container_volume_private_directory_image_retained': True, 'private_credentials_retained_0600': True, 'disposal': 'not performed; separately authorized inspection/disposal required'}


# The complete guest test and all API, controller, compiler and service
# descendants share this group. PostgreSQL has its own cgroup.
SATURATION_GROUP = r"""
set -eu
umask 022
cat /proc/self/cgroup > workflow.cgroup
group=/sys/fs/cgroup$(cut -d: -f3 workflow.cgroup)
rc=0
"$@" || rc=$?
printf 'queue cgroup peak %s cpu_us %s oom_kill %s read_bytes %s write_bytes %s\n' \
 "$(cat "$group/memory.peak")" "$(awk '$1=="usage_usec"{print $2}' "$group/cpu.stat")" \
 "$(awk '$1=="oom_kill"{print $2}' "$group/memory.events")" \
 "$(awk -F '[ =]' '{for(i=1;i<NF;i++) if ($i=="rbytes") b+=$(i+1)} END{printf "%.0f",b}' "$group/io.stat")" \
 "$(awk -F '[ =]' '{for(i=1;i<NF;i++) if ($i=="wbytes") b+=$(i+1)} END{printf "%.0f",b}' "$group/io.stat")"
exit "$rc"
"""


def saturation_resources(stdout):
    rows = re.findall(r'^queue cgroup peak (\d+) cpu_us (\d+) oom_kill (\d+) read_bytes (\d+) write_bytes (\d+)$',
                      stdout, re.MULTILINE)
    if len(rows) != 1:
        raise ValueError('missing queue resource census')
    peak, cpu, oom, read, write = map(int, rows[0])
    if not 0 < peak <= 16 << 30 or cpu <= 0 or oom:
        raise ValueError('queue cgroup budget')
    return dict(peak_bytes=peak, cpu_us=cpu, oom_kill=oom, read_bytes=read, write_bytes=write)


def run_first_workflow(lab, owner, argv, *, saturation=False):
    """Contain all verifier/compiler process groups in one transient user service."""
    unit = owner['name'] + '-workflow.service'
    marker = owner['directory'] + '/workflow.cgroup'
    runtime = 640 if saturation else 125
    limits = ['--property=MemoryMax=16G', '--property=CPUQuota=1600%'] if saturation else []
    wrapper = SATURATION_GROUP if saturation else 'umask 022; cat /proc/self/cgroup > workflow.cgroup && exec "$@"'
    command = ['systemd-run', '--user', '--wait', '--collect', '--pipe',
               '--service-type=exec', '--unit=' + unit, '--working-directory=' + owner['directory'],
               '--property=KillMode=control-group', f'--property=RuntimeMaxSec={runtime}s', *limits,
               '--property=TimeoutStopSec=5s', 'sh', '-c',
               wrapper, 'workflow', *argv]
    ran = lab.remote(command, timeout=runtime + 20, check=False)
    membership = lab.remote(['cat', marker]).stdout.strip()
    if not membership.startswith('0::/') or '\n' in membership:
        raise RuntimeError('missing unified workflow cgroup identity; retain lab')
    group = Path(membership[3:])
    if group.name != unit or '..' in group.parts:
        raise RuntimeError('unexpected workflow cgroup identity; retain lab')
    lab.remote(['test', '!', '-e', '/sys/fs/cgroup' + str(group)])
    return ran, str(group)


# During long HTTP runs keep the VM connection open. The owned data measurement
# still runs inside the database container and free space is for the guest's /var.
DISK_COMMAND = r'''
while IFS= read -rt 12 sequence; do
    if [[ "$sequence" == stop ]]; then exit 0; fi
    used=$(timeout 8 podman exec "$1" du -sb /var/lib/postgresql </dev/null)
    free=$(df -Pk /var | awk 'END {print $4}')
    printf '%s %s %s\n' "$sequence" "${used%%[[:space:]]*}" "$free"
done
exit 1
'''


def disk_sample(process, sequence):
    deadline = time.monotonic() + 10
    message = f'{sequence}\n'.encode()
    if process.stdin.write(message) != len(message):
        raise RuntimeError('incomplete disk observation request')
    data = b''
    while not data.endswith(b'\n'):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
            raise TimeoutError('disk observation timed out')
        part = process.stdout.read(128)
        if not part or len(data) + len(part) > 128:
            raise ValueError('missing or oversized disk observation')
        data += part
    if not re.fullmatch(rb'[1-9][0-9]* [1-9][0-9]* [0-9]+\n', data):
        raise ValueError('invalid disk observation')
    reply, size, free = map(int, data.split())
    if reply != sequence:
        raise ValueError('out of order disk observation')
    return size, free * 1024


@contextmanager
def disk_reader(lab, name, streaming, seconds, ssh=('podman', 'machine', 'ssh', '--'), *, recovery=False):
    if not streaming:
        def once(_):
            size = int(lab.remote(['podman', 'exec', name, 'du', '-sb', '/var/lib/postgresql'], timeout=10).stdout.split()[0])
            free = int(lab.remote(['df', '-Pk', '/var'], timeout=10).stdout.splitlines()[-1].split()[3]) * 1024
            return size, free
        yield once
        return

    script = DISK_COMMAND
    if recovery:
        # Keep sampling the same named volume while its container is down.
        if not re.fullmatch(r'codevium-b02-[0-9a-f]{16}', name) or not lab.owned(name + '-data', name[-16:], 'volume'):
            raise ValueError('unconfirmed database volume')
        script = ('volume=$(podman volume inspect --format "{{.Mountpoint}}" "$1-data")\n'
                  'test -n "$volume"\n' + script.replace('podman exec "$1" du -sb /var/lib/postgresql',
                                                         'podman unshare du -sb -- "$volume"'))
    command = ['timeout', str(seconds + 15), 'bash', '-euo', 'pipefail', '-c', script, 'disk-reader', name]
    with subprocess.Popen([*ssh, shlex.join(command)],
                          bufsize=0, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            yield lambda sequence: disk_sample(process, sequence)
            process.stdin.write(b'stop\n')
            if process.wait(timeout=3) != 0:
                raise RuntimeError('disk observation session failed')
        finally:
            if process.poll() is None:
                process.kill()



def finish_contract(directory, lab, first_workflow, result, measured, observer, samples, breaches):
    """Finish the observer before deciding acceptance or disposing of its lab."""
    observer_pending = False
    try:
        if observer is not None:
            observer.join(timeout=15)
            observer_pending = observer.is_alive()
            if observer_pending:
                breaches.append('observer did not quiesce; custody UNKNOWN')

        observed = list(samples)
        failures = list(breaches)
        if any('observer_error' in row for row in observed):
            failures.append('mandatory resource observation failed')
        if measured is not None:
            result.setdefault('measured_seconds', time.monotonic() - measured)
            if not observed:
                failures.append('mandatory resource observations missing')
        if failures:
            result['passed'] = False
            result['resource_breaches'] = failures
        record(directory / 'resources.json', observed)
        if observer_pending:
            raise RuntimeError('Observer remains unresolved; no concurrent cleanup permitted')
        if (directory / 'owner.json').exists():
            if first_workflow:
                owner = json.loads((directory / 'owner.json').read_text())
                record(directory / 'cleanup.json', stop_first_workflow(lab, owner))
            else:
                lab.down()
        if not first_workflow:
            (directory / 'private.env').unlink(missing_ok=True)
    except BaseException as cleanup_error:
        result['passed'] = False
        result['cleanup_error'] = type(cleanup_error).__name__
        result['ownership'] = 'UNKNOWN; retain all evidence; no automatic retry or disposal'
        raise
    finally:
        record(directory / 'result.json', result)


def contract_test(first_workflow, production_server, worker=False, resilience=False, window=None):
    if window is not None:
        if first_workflow or production_server or worker or resilience or window not in ('preflight', 'sustained', 'leased-preflight', 'leased-sustained', 'governed-preflight', 'governed-sustained', 'governed-saturation', 'governed-recovery'):
            raise ValueError('HTTP window requires an independent lab')
        if window == 'governed-recovery':
            return 'TestPostgresLoadRecoveryAPI'
        if window == 'governed-saturation':
            return 'TestPostgresSaturationAPI'
        if window.startswith('governed-'):
            return 'TestPostgresGovernedPreflightAPI' if window == 'governed-preflight' else 'TestPostgresGovernedSustainedAPI'
        if window.startswith('leased-'):
            return 'TestPostgresLeasedPreflightAPI' if window == 'leased-preflight' else 'TestPostgresLeasedSustainedAPI'
        return 'TestPostgresLoadPreflightAPI' if window == 'preflight' else 'TestPostgresSustainedAPI'
    if resilience:
        if first_workflow or production_server or worker:
            raise ValueError('resilience needs a separate, disposable publication lab')
        return 'TestPostgresResilienceAPI'
    if worker:
        if first_workflow or production_server:
            raise ValueError('worker custody is an independent owned fixture')
        return 'TestPostgresWorkerRecoveryAPI'
    if production_server:
        if not first_workflow:
            raise ValueError('--production-server requires --first-workflow')
        return 'TestPostgresProductionFirstWorkAPI'
    if first_workflow:
        return 'TestPostgresFirstWorkflowRecoveryAPI'
    return 'TestPostgresMultiProcessPublicationRecoveryAPI'


def worker_input(path):
    """Read only the pinned opaque fixture, never an executable or arbitrary project archive."""
    if path.is_symlink() or not path.is_file():
        raise ValueError('expected a regular service artifact')
    with path.open('rb') as stream:
        data = stream.read((6 << 20) + 1)
    expected = '4ed94a9abe4a435b149beb4147b3b80188b788f699713918dc8526f2225e63d5'
    if len(data) != 5800106 or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('artifact differs from the Go 1.27.5 service measurement')
    return data


def check_queue_records(stdout):
    """Recompute the service bound in committed ticket order, independently of Go."""
    records = [json.loads(line.split('saturation record ', 1)[1]) for line in stdout.splitlines()
               if 'saturation record ' in line]
    if len(records) != 400 or {r['N'] for r in records} != set(range(3000, 3400)):
        raise ValueError('missing or duplicate saturated job')
    previous, gap, ticket = {}, 0, 0
    owners = {}
    recovered = []
    for position, row in enumerate(records, 1):
        n = row['N']
        project = 1 if n < 3100 else n - 3098 if n < 3299 else 2 + (n - 3299) % 9
        if (row['Project'] != project or row['Task'] != format(80000+n, '032x')
                or row['Ticket'] <= ticket or row['PID'] <= 0 or row['Epoch'] not in (1, 2)
                or not 0 < row['Wall'] <= 10_000_000_000 or not 0 < row['CPU'] <= 12_000_000_000
                or not 0 <= row['Wait'] <= 400_000_000_000):
            raise ValueError('bad dispatch identity or timing')
        ticket = row['Ticket']
        gap = max(gap, position - previous.get(project, 0))
        previous[project] = position
        if owners.setdefault(row['Runner'], row['PID']) != row['PID']:
            raise ValueError('controller identity changed after replacement')
        if row['Epoch'] == 2:
            recovered.append(row)
    if (len(previous) != 200 or gap > 200 or len(recovered) != 1 or len(set(owners.values())) != 4
            or set(owners) != {format(60000+i, '032x') for i in range(4)}):
        raise ValueError('missing fair turns or replacement')
    for field in ('Source', 'Revision', 'Evidence', 'Artifact', 'Operation'):
        values = {row[field] for row in records}
        size = 32 if field == 'Operation' else 64
        if len(values) != 400 or not all(re.fullmatch('[0-9a-f]{%d}' % size, value) for value in values):
            raise ValueError('invalid or duplicate binding: ' + field)
    job = recovered[0]
    match = re.findall(r'worker (\d+) lost after durable claim (\d+), replacement (\d+) denied before expiry', stdout)
    if (len(match) != 1 or int(match[0][0]) in owners.values()
            or tuple(map(int, match[0][1:])) != (job['N'], job['PID'])
            or job['Runner'] != format(60000, '032x') or stdout.count(f'max opportunity gap {gap},') != 1):
        raise ValueError('missing original and replacement identities')


def recovery_records(stdout):
    """Cross-check the fault observations against the independent queue census."""
    lost = re.findall(r'worker (\d+) lost after durable claim', stdout)
    compiler = re.findall(r'compiler loss controller (\d+) compiler (\d+) reaped (\d+) descendants group absent', stdout)
    if len(compiler) != 1 or lost != [compiler[0][0]]:
        raise ValueError('missing compiler loss')
    controller, pid, reaped = map(int, compiler[0])
    if pid <= 1 or pid == controller or reaped < 2:
        raise ValueError('invalid process retirement')
    # Go logs one duration with nanosecond precision, inclusive of 5s and 7s.
    probes = [line for line in stdout.splitlines() if 'deadline probe HTTP' in line]
    if len(probes) != 1 or not re.search(
            r'deadline probe HTTP 0 reused=true written=true response=false elapsed '
            r'(?:[56](?:\.[0-9]{1,9})?|7)s peer receipt committed bytes 4194304 '
            r'error Put "[^"]+": local error: tls: bad record MAC$', probes[0]):
        raise ValueError('missing lost upload receipt')
    reads = re.findall(r'recovery receipt stream exact ([1-9]\d*) unavailable ([1-9]\d*) total (\d+)', stdout)
    if len(reads) != 1 or sum(map(int, reads[0][:2])) != int(reads[0][2]):
        raise ValueError('incomplete database outage reads')
    rows = re.findall(r'PostgreSQL SIGKILL active (\d+) ready (\d+) committed (\d+) digest ([a-f0-9]{64}) '
                      r'pre-crash peak (\d+) oom_kill 0, interrupted PUT 503 both APIs 503, '
                      r'rollback verified same-key committed RTO ms (\d+)', stdout)
    if len(rows) != 1:
        raise ValueError('missing database loss')
    active, ready, count, digest, peak, ms = rows[0]
    if (int(active) < 2 or int(ready) < 1 or int(active) + int(ready) > 368 or int(count) < 400
            or not 0 < int(peak) <= 8 << 30 or not 0 < int(ms) <= 120000):
        raise ValueError('database recovery outside budget')
    return dict(active=int(active), ready=int(ready), committed=int(count), digest=digest,
                prior_peak_bytes=int(peak), recovery_ms=int(ms), reaped=reaped)


def check_turn_order(stdout):
    """Recompute gaps and claim counts from the 200-project fixture's ticket order."""
    traces = [line.split('dispatch projects in ticket order ', 1)[1] for line in stdout.splitlines()
              if 'dispatch projects in ticket order ' in line]
    if len(traces) != 1 or not re.fullmatch('[0-9a-f]{700}', traces[0]):
        raise ValueError('missing or malformed worker turn order')
    order = bytes.fromhex(traces[0])
    if order[:3] != bytes([5, 3, 6]):
        raise ValueError('unexpected locked or recovery turns')
    previous, counts, gap = {}, {}, 0
    for position, project in enumerate(order, 1):
        counts[project] = counts.get(project, 0) + 1
        gap = max(gap, position - previous.get(project, 0))
        previous[project] = position
    if counts != {i: 16 if i <= 10 else 1 for i in range(1, 201)}:
        raise ValueError('unexpected per-project claim counts')
    if gap > 200 or re.findall(r'max opportunity gap ([0-9]+),', stdout) != [str(gap)]:
        raise ValueError('worker turn gap exceeded or misreported')


def require_snapshot_writes(stdout, total):
    matches = re.findall(r'snapshot bracket ns (\d+)/(\d+), dispatch/completion/restored by key:'
                         r'((?: \d+/\d+/(?:true|false)){120})$', stdout, re.MULTILINE)
    if len(matches) != 1 or stdout.count('snapshot bracket ns') != 1:
        raise ValueError('missing or duplicate snapshot receipt trace')
    lo, hi, trace = matches[0]
    lo, hi = int(lo), int(hi)
    if not 35_000_000_000 <= lo <= hi < 65_000_000_000:
        raise ValueError('invalid snapshot acquisition interval')
    content = []
    present = earlier = later = 0
    for n, entry in enumerate(trace.split()):
        sent, done, found = entry.split('/')
        sent, done = int(sent), int(done)
        # The two writes per thousand arrive at offsets 1 and 500.
        i = n // 2 * 1000 + (1 if n % 2 == 0 else 500)
        due_ms = i + min(i, 15000) + max(0, i - 45000)
        if not due_ms * 1_000_000 <= sent <= done:
            raise ValueError('impossible scheduled write timing')
        if (done < lo and found != 'true') or (sent > hi and found != 'false'):
            raise ValueError('restored write outside snapshot boundary')
        earlier += done < lo
        later += sent > hi
        present += found == 'true'
        if n >= 30:
            content.append('1' if found == 'true' else '0')
    if not earlier or not later or present + 4 != total:
        raise ValueError('inconsistent snapshot receipt inventory')
    blobs = re.findall(r'restored new blobs by key ([01]{90}), charged bytes (\d+), '
                       r'both APIs verified 90 new blobs, live charged bytes (\d+)$', stdout, re.MULTILINE)
    expected = (''.join(content), str(content.count('1') * 8192), str(90 * 8192))
    if (stdout.count('restored new blobs by key') != 1 or blobs != [expected]
            or set(content) != {'0', '1'}):
        raise ValueError('inconsistent snapshot content or quota proof')
    replay = re.findall(r'post-drain survivor/replacement exact 120/120 conflicts 120/120, '
                        r'expired at start (\d+), snapshot keys (\d+), unchanged tables (\d+)$', stdout, re.MULTILINE)
    tables = re.findall(r'fresh anchor refused restored authority, (\d+) application tables', stdout)
    if (len(replay) != 1 or stdout.count('post-drain survivor/replacement') != 1
            or not 0 < int(replay[0][0]) < 120 or int(replay[0][1]) != present
            or tables != [replay[0][2]] or int(tables[0]) < 34):
        raise ValueError('inconsistent post-drain replay proof')
    live = re.findall(r'live revocation survivor/replacement warm receipts 1/1, '
                      r'denied 3/3, allowed 3/3, unchanged tables (\d+)$', stdout, re.MULTILINE)
    if stdout.count('live revocation survivor/replacement') != 1 or live != tables:
        raise ValueError('missing or inconsistent live revocation proof')
    waits = re.findall(r'publication membership wait commit=(false|true), continued ([24]), '
                       r'blocked ([24]), verified ([24]), fresh ([02]), matched tables (\d+)$', stdout, re.MULTILINE)
    if (stdout.count('publication membership wait') != 2
            or waits != [('false', '2', '2', '2', '0', tables[0]),
                          ('true', '4', '4', '4', '2', tables[0])]):
        raise ValueError('missing or inconsistent publication membership waits')


def require_test_pass(stdout, test, *, scheduled=True):
    # A skipped or unmatched -test.run also exits zero.
    passes = re.findall(r'^--- PASS: (\w+) \(', stdout, re.MULTILINE)
    if passes != [test]:
        raise ValueError('missing unique pass for ' + test)
    if test == 'TestPostgresMultiProcessPublicationRecoveryAPI':
        proofs = {
            'authentication': ('warm connections 2, body-mismatch 400 controls 2, same membership waiters '
                               'across DB deadline 2, identity-rejected 401 replies 2, matched tables 34'),
            'publication': ('warm connections 2, fresh uploads 2, same quota waiters across DB deadline 2, '
                            'expired-authority 409 replies 2, matched tables 34'),
            'receipt wait': ('warm connections 6, historical replays 2, committed lookups 2, unknown lookups 2, '
                             'same waiters across DB deadline 6, scope-rejected 403 replies 6, charter live, matched tables 34'),
            'read wait': ('warm connections 6, content 200 controls 2, missing 404 controls 2, discovery 200 controls 2, '
                          'same waiters across DB deadline 6, scope-rejected 403 replies 6, charter live, matched tables 34'),
        }
        def require_expiry(subject, stage, proof):
            marker = f'{subject} expiry during {stage}:'
            if stdout.count(marker) != 1 or not any(line.endswith(f'{marker} {proof}') for line in stdout.splitlines()):
                raise ValueError(f'missing or inconsistent {subject} expiry during {stage}')

        for stage, proof in proofs.items():
            for role in ('leaf', 'intermediate', 'root'):
                require_expiry(f'client {role}', stage, proof)
        for stage in ('receipt wait', 'read wait'):
            require_expiry('project charter', stage, proofs[stage].replace('charter live', 'authenticated empty pages 2'))
        for role in ('leaf', 'intermediate', 'root'):
            require_expiry(f'client {role}', 'empty discovery',
                           'warm connections 2, empty controls 2, same waiters across DB deadline 2, '
                           'scope-rejected 403 replies 2, charter live, matched tables 34')
        for role in ('returned', 'lookahead'):
            require_expiry(f'{role} charter', 'pagination',
                           'warm connections 2, cursor controls 2, same waiters across DB deadline 2, '
                           'scope-rejected 403 replies 2, survivor pages 2, prior cursor checks 2, matched tables 34')
        heartbeat = re.findall(
            r'same-key heartbeat: B committed in ([1-9][0-9]{0,9}) ns while A blocked, stale A unknown, '
            r'distinct commits 2, lookups 6, exact replays 4, matched tables 34$', stdout, re.MULTILINE)
        if stdout.count('same-key heartbeat:') != 1 or len(heartbeat) != 1 or int(heartbeat[0]) > 1_000_000_000:
            raise ValueError('missing or inconsistent same-key heartbeat proof')
        marker = 'same-key heartbeat revocation:'
        proof = (marker + ' A denied lookups 2, denied replays 2, B exact lookups 2, exact replays 2, '
                 'restored lookups 4, restored replays 4, matched tables 34 in both phases')
        if stdout.count(marker) != 1 or not any(line.endswith(proof) for line in stdout.splitlines()):
            raise ValueError('missing or inconsistent same-key heartbeat revocation proof')
        wait = 'heartbeat membership wait'
        for commit, outcome in (('false', 'original'), ('true', 'scope-rejected')):
            marker = f'{wait} commit={commit}:'
            proof = (f'{marker} same waiters 4, B exact lookups 2, B exact replays 2, '
                     f'A {outcome} lookups 2, A {outcome} replays 2, matched tables 34')
            if not any(line.endswith(proof) for line in stdout.splitlines()):
                raise ValueError('missing or inconsistent ' + marker)
        if stdout.count(wait) != 2:
            raise ValueError('unexpected heartbeat membership wait count')
        wait = 'fresh heartbeat wait'
        for commit, outcome in (('true', 'scope-rejected 2, receipts 0'),
                                ('false', 'renewed 1, exact replay 1, receipts 1')):
            proof = (f'{wait} commit={commit}: same waiters 2, B exact lookups 2, B exact replays 2, '
                     f'A {outcome}, matched tables 34')
            if not any(line.endswith(proof) for line in stdout.splitlines()):
                raise ValueError('missing or inconsistent ' + wait)
        if stdout.count(wait) != 2:
            raise ValueError('unexpected fresh heartbeat wait count')
    if test in ('TestPostgresSaturationAPI', 'TestPostgresLoadRecoveryAPI'):
        saturation_resources(stdout)
        for marker in ('overflow 3400 rejected HTTP 429 queue-full zero effects',
                       'overflow 3401 rejected HTTP 429 queue-full zero effects',
                       'saturated 400 jobs across 200 projects, busiest 100, occupied slots 400',
                       'denied before expiry', 'stale promotion rejected', 'API recovered original receipt',
                       'saturation verified 400 signed and observed deliveries, 401 claims, 400 free slots, 200 balanced projects'):
            if stdout.count(marker) != 1:
                raise ValueError('missing saturation proof: ' + marker)
        check_queue_records(stdout)
        if test == 'TestPostgresLoadRecoveryAPI':
            recovery_records(stdout)
    if test in ('TestPostgresGovernedPreflightAPI', 'TestPostgresGovernedSustainedAPI'):
        seconds = 1800 if 'Sustained' in test else 90
        if stdout.count(f'verified {seconds} governed deliveries across 4 controllers and 16 slots') != 1:
            raise ValueError('missing governed load proof')
        for marker in ('16 distinct same-base publications, 120 overlapping pairs rejected, 48 durable receipts',
                       'wrong value failed check3, linked repair accepted, 16 concurrent promotions yielded one winner and 15 stale responses',
                       'four simultaneous hot-project builds and one quiet-project build verified'):
            if stdout.count(marker) != 1:
                raise ValueError('missing governed contention proof')
        if scheduled and stdout.count(f'verified {seconds+39} durable enqueue and claim pairs, 400 free slots, balanced project tickets') != 1:
            raise ValueError('missing worker queue census')
        test = test.replace('Governed', 'Leased')
    if test in ('TestPostgresLeasedPreflightAPI', 'TestPostgresLeasedSustainedAPI'):
        total = 990000 if test == 'TestPostgresLeasedSustainedAPI' else 60000
        counts = ([360000, 105000, 52500, 105000, 52500, 105000, 105000, 52500, 52500] if total == 990000
                  else [18000, 7000, 3500, 7000, 3500, 7000, 7000, 3500, 3500])
        mix = '[' + ' '.join(map(str, counts)) + ']'
        agents = re.findall(r'agent process (\d+) pid (\d+) identities 250 attempts (\d+) peak RSS bytes (\d+)$', stdout, re.MULTILINE)
        peak = sum(int(row[3]) for row in agents)
        if (len(agents) != 8 or {int(row[0]) for row in agents} != set(range(8))
                or len({int(row[1]) for row in agents}) != 8 or any(min(map(int, row[1:])) < 1 for row in agents)
                or sum(int(row[2]) for row in agents) != total or peak > 1 << 30):
            raise ValueError('invalid independent client evidence')
        for marker in (f'verified {total} leased arrivals across 8 processes, 2000 owners and 200 projects, aggregate agent peak RSS bytes {peak}',
                       f'scheduled {mix} verified {mix} errors map[]',
                       'replacement API verified leased checkpoint receipt',
                       f'SQL live leases 2000 agents 2000 projects 200 charged 200 versions {4000+counts[1]} receipts {2000+counts[0]+counts[1]+counts[6]+counts[7]} '
                       f'[heartbeat checkpoint upload publish] [{counts[0]} {2000+counts[1]} {counts[6]} {counts[7]}] revisions {20000+counts[7]}'):
            if stdout.count(marker) != 1:
                raise ValueError('missing unique leased workload proof: ' + marker)
    if test in ('TestPostgresLoadPreflightAPI', 'TestPostgresSustainedAPI'):
        total = 990000 if test == 'TestPostgresSustainedAPI' else 60000
        receipts = 3980 if total == 990000 else 2120
        marker = f'verified {total} scheduled HTTP outcomes, 2000 identities, 200 projects, {receipts} receipts in '
        if stdout.count(marker) != 1:
            raise ValueError('missing HTTP load proof')
        waves = re.findall(r'warm read wave bounded=(true|false) verified=([0-9]+) HTTP429=([0-9]+)$', stdout, re.MULTILINE)
        if total == 60000:
            if (len(waves) != 2 or stdout.count('warm read wave') != 2 or waves[0][0] != 'false'
                    or int(waves[0][1]) + int(waves[0][2]) != 256 or not 1 <= int(waves[0][2]) <= 128
                    or waves[1] != ('true', '256', '0')):
                raise ValueError('missing paired admission proof')
        elif 'warm read wave' in stdout:
            raise ValueError('fault probe inside sustained run')
    if test == 'TestPostgresResilienceAPI':
        check_turn_order(stdout)
        loss = re.findall(r'client killed at first reply byte: peer receipt before replay, one 8192-byte charge, '
                          r'peak RSS (\d+) bytes, elapsed (\d+) us$', stdout, re.MULTILINE)
        aborted = re.findall(r'client killed at quota wait: transaction retired, zero effects, peer unknown, '
                             r'original key committed once, peak RSS (\d+) bytes, elapsed (\d+) us$', stdout, re.MULTILINE)
        traffic = re.findall(r'scheduled completions during quota wait probe: (\d+)$', stdout, re.MULTILINE)
        overlap = re.findall(r'scheduled completions during client loss: (\d+)$', stdout, re.MULTILINE)
        control = re.findall(r'Linux control kernel high-water RSS bytes: (\d+)$', stdout, re.MULTILINE)
        snapshot = re.findall(r'all 60000 scheduled responses verified, snapshot receipts (\d+), final receipts (12[56])$',
                              stdout, re.MULTILINE)
        if (len(loss) != 1 or stdout.count('client killed at first reply byte') != 1
                or len(aborted) != 1 or stdout.count('client killed at quota wait') != 1
                or len(traffic) != 1 or not 0 < int(traffic[0]) <= 15000
                or int(aborted[0][0]) <= 0 or not 0 < int(aborted[0][1]) <= 5_000_000
                or len(overlap) != 1 or not 0 < int(overlap[0]) <= 15000
                or len(control) != 1 or not 0 < int(control[0]) <= (512 << 20) - int(loss[0][0]) - int(aborted[0][0])
                or int(loss[0][0]) <= 0 or not 0 < int(loss[0][1]) <= 5_000_000
                or len(snapshot) != 1 or not 4 < int(snapshot[0][0]) < 124):
            raise ValueError('missing or out-of-budget client loss proof')
        recovery = re.findall(r'API killed at quota wait: unresolved PUT, zero effects, replacement committed once '
                              r'and verified both seeds in (\d+) us$', stdout, re.MULTILINE)
        progress = re.findall(r'survivor completions during API recovery: (\d+)$', stdout, re.MULTILINE)
        if (len(recovery) != 1 or not 0 < int(recovery[0]) <= 30_000_000
                or len(progress) != 1 or not 0 < int(progress[0]) <= (int(recovery[0]) // 2000 + 1)):
            raise ValueError('missing or inconsistent API recovery proof')
        routes = re.findall(r'scheduled calls (\d+), retry/rejoin arrivals by odd lane:((?: \d+/\d+)+)$',
                            stdout, re.MULTILINE)
        if len(routes) != 1 or routes[0][0] != '60016' or stdout.count('retry/rejoin arrivals') != 1:
            raise ValueError('missing or duplicate API handoff trace')
        pairs = routes[0][1].split()
        if len(pairs) != 16:
            raise ValueError('incomplete API handoff trace')
        transitions = {}
        for lane, pair in zip(range(1, 32, 2), pairs):
            retry, rejoin = map(int, pair.split('/'))
            if not (45000 <= retry < rejoin < 60000 and retry % 32 == rejoin % 32 == lane):
                raise ValueError('invalid API handoff arrival or lane')
            if retry % 1000 == 1:
                raise ValueError('fresh write cannot trigger a handoff')
            transitions[lane] = retry, rejoin
        # The nth pair of keys is written at arrivals 1000*n+1 and 1000*n+500.
        # Derive the first origin from that lane's actual switch points.
        expected = []
        for arrival in range(1, 60000, 1000):
            retry, rejoin = transitions[arrival % 32]
            expected.append('K' if arrival < retry else 'R' if arrival >= rejoin else 'S')
            expected.append('S')
        writes = re.findall(r'survivor and replacement verified 120 scheduled write acknowledgments, '
                            r'origins by key: ([SKR]{120})$', stdout, re.MULTILINE)
        if (writes != [''.join(expected)] or set(expected) != set('SKR')
                or stdout.count('scheduled write acknowledgments') != 1):
            raise ValueError('missing or inconsistent peer write origins')
        require_snapshot_writes(stdout, int(snapshot[0][0]))
        progress = re.findall(r'project B committed during revocation in (\d+) us, authorized 2, fresh 1, replays 1, reads verified 2, '
                              r'same waiters 4, new receipts 1, charged bytes 0$', stdout, re.MULTILINE)
        if (stdout.count('project B committed during revocation') != 1 or len(progress) != 1
                or not 0 < int(progress[0]) <= 1_000_000 or snapshot[0][1] != '126'):
            raise ValueError('missing or inconsistent project B progress')
        mixed = re.findall(r'project B mixed retries during revocation: authorized 4, survivor/replacement exact 1/1, '
                           r'body conflicts 1/1, receipt reads 1/1, unchanged tables 34$', stdout, re.MULTILINE)
        if stdout.count('project B mixed retries') != 1 or len(mixed) != 1:
            raise ValueError('missing or inconsistent project B mixed retries')
        for marker in ('claim COMMIT lost: project 3 original receipt recovered, replay dispatch fenced',
                       'claimant killed before dispatch: project 6 original receipt recovered, replay dispatch fenced',
                       'four workers verified 350 claims', 'fresh anchor refused restored authority',
                       'all 60000 scheduled responses verified'):
            if stdout.count(marker) != 1:
                raise ValueError('missing unique resilience proof: ' + marker)
    if test == 'TestPostgresWorkerRecoveryAPI':
        marker = 'lost finish COMMIT reply, fresh worker pool and replacement API recovered 5800106 identical bytes over mTLS'
        if stdout.count(marker) != 1:
            raise ValueError('missing worker custody or restart evidence')
    if test == 'TestPostgresProductionFirstWorkAPI':
        for marker in ('production client verified the checkpoint revision, tree and both Go service files',
                       'production first-work: --config replicas and replacement passed'):
            if stdout.count(marker) != 1:
                raise ValueError('missing production proof: ' + marker)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--first-workflow', action='store_true', help='explicit first-workflow case (staged by default); local exact image only, retain owned data after stop; separate native admission required')
    parser.add_argument('--go-archive', type=Path, help='pinned Linux ARM64 Go archive for first-workflow or governed builds')
    parser.add_argument('--production-server', action='store_true',
                        help='exercise the first-workflow case via codevium-server --config')
    parser.add_argument('--worker-artifact', type=Path,
                        help='test PostgreSQL worker custody and restart with the measured service as data only')
    parser.add_argument('--resilience', action='store_true',
                        help='bounded worker contention, local restore and HTTP load on a disposable lab')
    parser.add_argument('--http-window', choices=('preflight', 'sustained', 'leased-preflight', 'leased-sustained', 'governed-preflight', 'governed-sustained', 'governed-saturation', 'governed-recovery'),
                        help='content, leased agents, governed delivery or queue saturation and recovery')
    parser.add_argument('--load-machine', help='dedicated local codevium-b02-load[-number] VM for governed windows')
    args = parser.parse_args()
    governed = args.http_window in ('governed-preflight', 'governed-sustained', 'governed-saturation', 'governed-recovery')
    if args.load_machine is not None and (not governed or not re.fullmatch(r'codevium-b02-load(?:-[0-9]+)?', args.load_machine)):
        parser.error('expected a dedicated governed load machine')
    machine = args.load_machine or 'codevium-b02-load'
    sustained = args.http_window in ('sustained', 'leased-sustained', 'governed-sustained')
    leased = args.http_window in ('leased-preflight', 'leased-sustained', 'governed-preflight', 'governed-sustained', 'governed-saturation', 'governed-recovery')
    test_seconds = 1950 if sustained else (210 if leased else 120)
    data_cap = (5 << 30) if leased else (256 << 20)
    worker = args.worker_artifact is not None
    if governed:
        test_seconds, data_cap = (2100 if sustained else 360), 24 << 30
    recovery = args.http_window == 'governed-recovery'
    saturation = recovery or args.http_window == 'governed-saturation'
    if saturation:
        test_seconds = 620
    retained = args.first_workflow or worker
    try:
        test = contract_test(args.first_workflow, args.production_server, worker, args.resilience, args.http_window)
        if worker:
            artifact = worker_input(args.worker_artifact)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    if (args.first_workflow or governed) != (args.go_archive is not None):
        parser.error('--go-archive required exclusively for first-workflow and governed windows')
    if args.first_workflow or governed:
        # Read once so the bytes checked here are the bytes later sent to the guest.
        with args.go_archive.open('rb') as archive:
            archive_bytes = archive.read((128 << 20) + 1)
        if len(archive_bytes) > 128 << 20:
            parser.error('Linux Go archive exceeds the 128 MiB input limit')
        expected = json.loads((ROOT / 'tools/go-artifacts.json').read_text())['artifacts']['linux_arm64']['sha256']
        if hashlib.sha256(archive_bytes).hexdigest() != expected:
            parser.error('Linux Go archive does not match the candidate pin')
    directory = ROOT / '.tools/server-contracts' / uuid.uuid4().hex
    directory.mkdir(parents=True, mode=0o700)
    bootstrap = (TEMPLATE / 'bootstrap.py.txt').read_text().replace('io.codevium.b01.owner', 'io.codevium.b02.owner').replace('codevium-b01-', 'codevium-b02-')
    if leased:
        for old, new in [("'--cpus=2'", "'--cpus=4'"), ("'--memory=768m'", "'--memory=736m'")]:
            if bootstrap.count(old) != 1:
                raise ValueError('unexpected disposable lab resources')
            bootstrap = bootstrap.replace(old, new)
    if governed:
        bootstrap = bootstrap.replace('--memory=736m', '--memory=7680m').replace('shared_buffers=96MB', 'shared_buffers=512MB')
        if bootstrap.count("'machine','ssh','--'") != 1:
            raise ValueError('unexpected lab SSH boundary')
        bootstrap = bootstrap.replace("'machine','ssh','--'", f"'machine','ssh','{machine}','--'")
        bootstrap = first_workflow_bootstrap(bootstrap)
    if sustained:
        # Only the explicit 30-minute HTTP window needs a longer container
        # safety timer. Existing contract modes keep all original limits.
        if bootstrap.count("'--timeout=900'") != 1:
            raise ValueError('unexpected disposable lab timer')
        bootstrap = bootstrap.replace("'--timeout=900'", "'--timeout=2100'")
    if governed and sustained:
        bootstrap = bootstrap.replace('--timeout=2100', '--timeout=2300')
    if retained:
        bootstrap = first_workflow_bootstrap(bootstrap)
    (directory / 'bootstrap.py').write_text(bootstrap)
    shutil.copy2(TEMPLATE / 'image-pin.json', directory / 'image-pin.json')
    spec = importlib.util.spec_from_file_location('owned_server_lab', directory / 'bootstrap.py')
    lab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lab)
    env = runpy.run_path(str(ROOT / 'tools/product-check.py'))['environment']()
    env.update(GOOS='linux', GOARCH='arm64', CGO_ENABLED='0')
    # Compile before the measured lane. No new dependency version is selected.
    builds = [
            ('build-api', ['build', '-trimpath', '-o', str(directory / 'codevium-server'), './cmd/codevium-server']),
            ('build-tests', ['test', '-c', '-trimpath', '-o', str(directory / 'server-tests'), './internal/server'])]
    binaries = ['codevium-server', 'server-tests']
    if args.first_workflow:
        builds.append(('build-admin', ['build', '-trimpath', '-o', str(directory / 'codevium-admin'), './cmd/codevium-admin']))
        binaries.append('codevium-admin')
    for label, build_args in builds:
        result = subprocess.run([str(ROOT / '.tools/go/bin/go'), *build_args], cwd=ROOT, env=env, capture_output=True, timeout=120)
        (directory / (label + '.stdout')).write_bytes(result.stdout)
        (directory / (label + '.stderr')).write_bytes(result.stderr)
        if result.returncode:
            raise SystemExit(f'{label} failed; private evidence in {directory}')
    paths = [ROOT / 'go.mod', ROOT / 'go.sum', ROOT / '.go-version', ROOT / 'tools/product-check.py', ROOT / 'docs/research/admission/experiments/pins.json', TEMPLATE / 'bootstrap.py.txt', TEMPLATE / 'image-pin.json', Path(__file__).resolve()]
    for package in ['internal/source', 'internal/security', 'internal/server', 'cmd/codevium-server']:
        paths.extend(p for p in (ROOT / package).rglob('*') if p.is_file())
    # Retain the original driver, bootstrap and supplemental fixture inputs.
    paths.extend(read_api_source_paths(ROOT))
    if args.first_workflow or governed:
        paths.append(ROOT / 'tools/go-artifacts.json')
        paths.extend((ROOT / 'cmd/codevium-admin').rglob('*.go'))
        record(directory / 'guest-toolchain.json', {'linux_arm64_archive_sha256': expected})
    inputs = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(set(paths))}
    record(directory / 'inputs.json', inputs)
    for name in inputs:
        destination = directory / 'source' / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, destination)
    record(directory / 'candidate.json', {'base': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                                         'source_bound_by': 'inputs.json and exact source/ copies; compile before execution'})
    record(directory / 'toolchain.json', {'go': subprocess.check_output([str(ROOT / '.tools/go/bin/go'), 'version'], text=True).strip(), 'target': 'linux/arm64', 'cgo_enabled': False, 'server_build': subprocess.check_output([str(ROOT / '.tools/go/bin/go'), 'version', '-m', str(directory / 'codevium-server')], text=True).splitlines()})
    record(directory / 'binaries.json', {name: hashlib.sha256((directory / name).read_bytes()).hexdigest() for name in binaries})
    samples, breaches = [], []
    stop = threading.Event()
    observer = None
    measured = None
    result = {'passed': False, 'scope': ('staged first-workflow actual Linux ARM64 PostgreSQL/RLS/mTLS/COMMIT-loss/restart; public activation and BSD qualification remain held' if args.first_workflow else 'actual Linux ARM64 PostgreSQL TLS and publication/recovery API; not full BS-T01..10/CV-T17')}
    if args.http_window:
        result['scope'] = f'Linux ARM64 mTLS content and receipt {args.http_window} window only. No CV-T17 or execution claim.'
    if leased:
        result.update(scope=f'Linux ARM64 independent {args.http_window} agent HTTP workload. No worker service or full CV-T17 claim.',
                      owned_data_cap_bytes=data_cap)
    if governed:
        result.update(postgres_peak_limit_bytes=8 << 30, scope='Trusted Go builds and synthetic observed delivery with leased agents in the Linux test API. Partial CV-T17 only.')
    if saturation:
        result['scope'] = '400-job saturation and worker/API recovery, trusted Go and synthetic delivery. No independent restore or native custody.'
    if recovery:
        result['scope'] = '400-job backlog with a lost TLS reply, compiler interruption and PostgreSQL SIGKILL. Owned local volume, synthetic delivery only.'
    if args.resilience:
        result['scope'] = 'Linux ARM64 worker claims, client and API loss, same-host restore denial and HTTP subset. No execution, off-host DR or CV-T17.'
    if worker:
        result['scope'] = 'Linux ARM64 PostgreSQL worker custody and lost COMMIT recovery. Intercepted guests and oracle.'
        result['artifact_sha256'] = hashlib.sha256(artifact).hexdigest()
    if args.production_server:
        result['scope'] = 'Linux ARM64 first-work via codevium-server --config, PostgreSQL/RLS/mTLS, receipt and replacement recovery'
    try:
        # Setup has the inherited 600s/512MiB compressed download cap; it neither
        # restarts the existing VM nor changes any unrelated workload.
        with (directory / 'setup.stdout').open('w') as out, (directory / 'setup.stderr').open('w') as err:
            setup = subprocess.run(['python3', str(directory / 'bootstrap.py'), 'up'], cwd=ROOT, stdout=out, stderr=err, timeout=610)
        if setup.returncode:
            raise RuntimeError('owned PostgreSQL setup failed')
        owner = json.loads((directory / 'owner.json').read_text())
        assert lab.owned(owner['name'], owner['token'])
        if leased and owner['vm_free_before_bytes'] < data_cap + (4 << 30):
            raise RuntimeError('leased-agent lab needs the owned data cap plus 4 GiB free')
        bundle = io.BytesIO()
        with tarfile.open(fileobj=bundle, mode='w') as archive:
            for name in [*binaries, 'private.env', 'owner.json']:
                archive.add(directory / name, arcname=name)
            if worker:
                info = tarfile.TarInfo('artifact')
                info.size, info.mode = len(artifact), 0o600
                archive.addfile(info, io.BytesIO(artifact))
                for name in inputs:
                    if name.startswith('examples/first-go-service/'):
                        archive.add(directory / 'source' / name, arcname=name.removeprefix('examples/'))
            if args.production_server:
                for name in ('go.mod', 'main.go'):
                    archive.add(directory / 'source/examples/first-go-service' / name, arcname=name)
        ssh = ['podman', 'machine', 'ssh', *([machine] if governed else []), '--']
        transfer = subprocess.run([*ssh, shlex.join(['tar', '-xf', '-', '-C', owner['directory']])], input=bundle.getvalue(), capture_output=True, timeout=30)
        if transfer.returncode:
            raise RuntimeError('owned binary transfer failed')
        guest = owner['directory']
        lab.remote(['chmod', '700', *[guest + '/' + name for name in binaries]])
        test_environment = []
        if args.first_workflow or governed:
            subprocess.run([*ssh, shlex.join(['tar', '-xzf', '-', '-C', guest])],
                           input=archive_bytes, stdout=subprocess.DEVNULL, check=True, timeout=90)
            test_environment = ['CODEVIUM_TEST_GO_BINARY=' + guest + '/go/bin/go']
            if args.first_workflow:
                test_environment.append('CODEVIUM_TEST_ADMIN_BINARY=' + guest + '/codevium-admin')
        lab.remote(['mkdir', '-m', '700', owner['directory'] + '/tmp'])
        measured = time.monotonic()

        def observe():
            try:
                with disk_reader(lab, owner['name'], bool(args.http_window), test_seconds, ssh, recovery=recovery) as read:
                    while not stop.wait(2):
                        size, free = read(len(samples) + 1)
                        samples.append({'elapsed_seconds': time.monotonic() - measured, 'owned_data_bytes': size, 'vm_free_bytes': free})
                        if size > data_cap or free < 4 << 30:
                            breaches.append('data/free disk budget exceeded')
                            if retained:
                                stop_first_workflow(lab, owner)
                            else:
                                lab.remote(['podman', 'stop', '--time', '0', owner['name']], timeout=10)
                            return
            except Exception as error:
                samples.append({'observer_error': type(error).__name__})

        observer = threading.Thread(target=observe, daemon=True)
        observer.start()
        argv = ['env',
            'GOMAXPROCS=4', 'TMPDIR=' + owner['directory'] + '/tmp',
            'CODEVIUM_TEST_SERVER_LAB=owned-linux-arm64',
            'CODEVIUM_TEST_SERVER_BINARY=./codevium-server', *test_environment,
            'timeout', '--signal=TERM', '--kill-after=5s', f'{test_seconds}s', './server-tests', '-test.v', '-test.count=1', f'-test.run=^{test}$']
        if retained or saturation:
            ran, group = run_first_workflow(lab, owner, argv, saturation=saturation)
            result['retired_workflow_cgroup'] = group
        else:
            command = 'cd ' + shlex.quote(guest) + ' && exec ' + shlex.join(argv)
            ran = lab.remote(['sh', '-c', command], timeout=test_seconds + 20, check=False)
        (directory / 'contracts.stdout').write_text(ran.stdout)
        (directory / 'contracts.stderr').write_text(ran.stderr)
        final_data = int(lab.remote(['podman', 'exec', owner['name'], 'du', '-sb', '/var/lib/postgresql']).stdout.split()[0])
        memory_events = lab.remote(['podman', 'exec', owner['name'], 'cat', '/sys/fs/cgroup/memory.events']).stdout
        memory_peak = int(lab.remote(['podman', 'exec', owner['name'], 'cat', '/sys/fs/cgroup/memory.peak']).stdout)
        events = {line.split()[0]: int(line.split()[1]) for line in memory_events.splitlines()}
        if final_data > data_cap or events.get('oom_kill', 0) != 0 or memory_peak > ((8 << 30) if governed else (768 << 20)):
            breaches.append('final data or database memory budget exceeded')
        result.update(returncode=ran.returncode, measured_seconds=time.monotonic() - measured,
                      final_owned_data_bytes=final_data, database_cgroup_peak_bytes=memory_peak,
                      database_memory_events=events)
        if ran.returncode == 0:
            if saturation:
                result['queue_cgroup'] = saturation_resources(ran.stdout)
            if recovery:
                result['recovery'] = recovery_records(ran.stdout)
                result['database_cgroup_peak_bytes'] = max(memory_peak, result['recovery']['prior_peak_bytes'])
            require_test_pass(ran.stdout, test)
            result['native_process_resources'] = resource_evidence(ran.stdout, args.first_workflow)
        if ran.returncode or breaches or result['measured_seconds'] > test_seconds + 60:
            raise RuntimeError('actual server contract failed or exceeded its frozen budget')
        # Candidate edits during the run invalidate the evidence, even if tests pass.
        if any(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest for name, digest in inputs.items()):
            raise RuntimeError('server contract source changed during execution')
        result['passed'] = True
    except BaseException as error:
        result['error'] = str(error)
        raise
    finally:
        stop.set()
        finish_contract(directory, lab, retained, result, measured, observer, samples, breaches)
        print('Server contract evidence:', directory)
    if not result['passed']:
        raise RuntimeError('Selected contract has unresolved resource/cleanup evidence; see ' + str(directory))
    print('Selected actual PostgreSQL/TLS contract passed; full production, BSD qualification and public first-workflow activation remain open.')


if __name__ == '__main__':
    main()
