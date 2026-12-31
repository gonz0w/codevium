#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Bounded, owner-local macOS process and project-state qualification."""
import hashlib
from collections import Counter
import json
import os
from pathlib import Path
import stat
import subprocess
import shutil
import threading
import time


# Four queued chunks (including the in-flight write) plus the formatter.
# The native sink test checks this bound against the compiled observer.
TRACE_PENDING_BYTES = 5 * 65536


def unique_bytes(roots, seen=None):
    """Logical regular-file bytes, once per device/inode; no followed symlinks."""
    seen = set() if seen is None else seen
    total = 0
    pending = list(map(Path, roots))
    while pending:
        path = pending.pop()
        try:
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                pending.extend(path.iterdir())
            elif stat.S_ISREG(info.st_mode):
                key = (info.st_dev, info.st_ino)
                if key not in seen:
                    seen.add(key)
                    total += info.st_size
            else:
                raise ValueError('unexpected nonregular measured state')
        except FileNotFoundError:
            # Concurrent compiler/retirement and restore staging are expected.
            continue
    return total


def summarize_processes(path, control_pids, cpu_count):
    processes, ticks, trace = {}, [], []
    work_ns, wait_ns = [], []
    rss = [0, 0, 0]
    previous_tick = None
    process_gaps = []
    terminal_gaps = []
    for line in Path(path).read_text().splitlines():
        row = json.loads(line)
        if 'tick_ns' in row:
            work_ns.append(row.get('previous_work_ns', 0))
            wait_ns.append(row.get('previous_wait_ns', 0))
            if min(work_ns[-1], wait_ns[-1]) < 0:
                raise ValueError('negative native observer phase duration')
            if previous_tick is not None:
                trace.append([previous_tick, *rss])
            previous_tick = row['tick_ns']
            ticks.append(previous_tick)
            rss = [0, 0, 0]
            continue
        key = (row['pid'], row['birth'])
        item = processes.setdefault(key, dict(role=row['role'], user_ns=0, system_ns=0,
                                              last_ns=None, exit_ns=None, samples=0,
                                              image=row.get('image'), carry_user_ns=0, carry_system_ns=0, counter_segments=1, unreadable_samples=0, transition_gap_ns=0, kernel_exit_samples=0, last_kernel_exited=False))
        if item['role'] != row['role']:
            if (item['role'], row['role']) != (2, 1):
                raise ValueError('process ownership class changed')
            # The fixed child may be discovered between fork and setsid.
            item['role'] = 1
        if row.get('unreadable'):
            item['unreadable_samples'] += 1
            continue
        if item['last_ns'] is not None:
            gap = row['time_ns'] - item['last_ns']
            if row['live'] and not row.get('kernel_exited') and not item['last_kernel_exited']:
                process_gaps.append(gap)
            else:
                terminal_gaps.append(gap)
        if row['live']:
            if item['exit_ns'] is not None:
                raise ValueError('process birth identity revived')
            if any(row[k] < 0 for k in ('user_ns', 'system_ns', 'rss')):
                raise ValueError('negative native resource reading')
            if item['image'] != row.get('image') or any(row[k] < item[k] for k in ('user_ns', 'system_ns')):
                # exec can reset task counters while retaining PID/start time.
                # Sum image segments conservatively; never drop earlier CPU.
                item['carry_user_ns'] += item['user_ns']
                item['carry_system_ns'] += item['system_ns']
                if item['last_ns'] is not None:
                    item['transition_gap_ns'] += row['time_ns']-item['last_ns']
                item['counter_segments'] += 1
                item.update(image=row.get('image'), user_ns=0, system_ns=0)
            item.update(user_ns=row['user_ns'], system_ns=row['system_ns'], last_ns=row['time_ns'])
            item['last_kernel_exited'] = bool(row.get('kernel_exited'))
            item['samples'] += 1
            item['kernel_exit_samples'] += bool(row.get('kernel_exited'))
            rss[row['role']] += row['rss']
        else:
            item['exit_ns'] = row['time_ns']
    if previous_tick is not None:
        trace.append([previous_tick, *rss])
    if len(ticks) < 2 or any(b <= a for a, b in zip(ticks, ticks[1:])):
        raise ValueError('missing or nonmonotonic native samples')
    controls = {pid for (pid, _), row in processes.items() if row['role'] == 0 and row['samples']}
    if controls != set(control_pids) or not any(row['role'] == 1 and row['samples'] for row in processes.values()):
        raise ValueError('control or trusted executor was not sampled')
    if any(row['exit_ns'] is None for row in processes.values()):
        raise ValueError('sampled owned process remains live')
    user = sum(row['user_ns']+row['carry_user_ns'] for row in processes.values() if row['role'] == 0) / 1e9
    system = sum(row['system_ns']+row['carry_system_ns'] for row in processes.values() if row['role'] == 0) / 1e9
    # An exited process can consume CPU between its last reading and proven
    # disappearance. Charge that entire interval on every online CPU. This is
    # conservative; reported samples alone are a lower bound, never a passing gate.
    tail = sum(max(0, row['exit_ns'] - row['last_ns']) for row in processes.values()
               if row['role'] == 0 and row['last_ns'] is not None) * cpu_count / 1e9
    transitions = sum(row['transition_gap_ns'] for row in processes.values() if row['role'] == 0) * cpu_count / 1e9
    peaks = [max(row[i + 1] for row in trace) for i in range(3)]
    origin = ticks[0]
    trace = [[(row[0] - origin) // 1000, *row[1:]] for row in trace]
    return dict(configured_period_ms=5, max_sample_gap_ms=max([b-a for a, b in zip(ticks, ticks[1:])]+process_gaps)/1e6,
                observer_qos='QOS_CLASS_USER_INTERACTIVE',
                max_observer_work_ms=max(work_ns)/1e6, max_observer_wait_ms=max(wait_ns)/1e6,
                max_terminal_visibility_gap_ms=max(terminal_gaps, default=0)/1e6,
                sample_count=len(ticks), control_rss_bytes=peaks[0], trusted_executor_rss_bytes=peaks[1],
                auxiliary_rss_bytes=peaks[2], control_user_seconds_sampled=user, control_system_seconds_sampled=system,
                control_exit_tail_cpu_bound_seconds=tail, control_transition_cpu_bound_seconds=transitions,
                control_cpu_seconds_upper_bound=user+system+tail+transitions,
                control_incarnations=len(controls), registered_control_pids=list(control_pids), tracked_process_births=len(processes),
                control_cpu_counter_segments=sum(row['counter_segments'] for row in processes.values() if row['role'] == 0),
                control_cpu_readings=[dict(user_ns=row['user_ns']+row['carry_user_ns'],
                    system_ns=row['system_ns']+row['carry_system_ns'],
                    exit_tail_ns=row['exit_ns']-row['last_ns'], samples=row['samples'],
                    transition_gap_ns=row['transition_gap_ns'],
                    counter_segments=row['counter_segments']) for row in processes.values() if row['role'] == 0],
                exit_transition_unreadable_samples=sum(row['unreadable_samples'] for row in processes.values()),
                kernel_exit_resource_snapshots=sum(row['kernel_exit_samples'] for row in processes.values()),
                unsampled_short_processes=sum(not row['samples'] for row in processes.values()),
                owned_processes_after_cleanup=0, raw_sample_sha256=hashlib.sha256(Path(path).read_bytes()).hexdigest()), trace


def build_accounting(records, interrupted=None):
    records = list(records)
    if any(row['waited'] is not True or any(type(row[k]) is not int or row[k] < 0
           for k in ('user_us', 'system_us', 'max_rss_bytes')) or
           type(row['elapsed_ns']) is not int or row['elapsed_ns'] <= 0 for row in records):
        raise ValueError('invalid native compiler wait')
    if interrupted is None and (len(records) != 2 or any(row['exit_code'] for row in records)):
        raise ValueError('expected two complete native compiler waits')
    capacity_ns = 0
    if interrupted is not None:
        for key in ('started_ns', 'retired_ns', 'cpu_count', 'cpu_count_end'):
            if type(interrupted[key]) is not int or interrupted[key] <= 0:
                raise ValueError('invalid interrupted capacity interval')
        sessions = interrupted['retired_sessions']
        if (interrupted['retired_ns'] <= interrupted['started_ns'] or
                interrupted['cpu_count'] != interrupted['cpu_count_end'] or not sessions or
                len({row['id'] for row in sessions}) != len(sessions) or
                any(row['absent'] is not True or type(row['group']) is not int or row['group'] <= 0 for row in sessions)):
            raise ValueError('unproved interrupted session retirement or changed CPU capacity')
        capacity_ns = interrupted['cpu_count'] * (interrupted['retired_ns'] - interrupted['started_ns'])
    waited_ns = sum(row['user_us'] + row['system_us'] for row in records) * 1000
    result = dict(build_waits=records, interrupted_window=interrupted, wait_cpu_complete=interrupted is None,
                interrupted_capacity_cpu_ns=capacity_ns, waited_build_cpu_ns=waited_ns,
                trusted_build_cpu_ns_upper_bound=capacity_ns + waited_ns,
                trusted_build_cpu_seconds_upper_bound=(capacity_ns + waited_ns)/1e9,
                waited_build_user_seconds=sum(row['user_us'] for row in records)/1e6,
                waited_build_system_seconds=sum(row['system_us'] for row in records)/1e6,
                trusted_build_ms=sum(row['elapsed_ns'] for row in records)/1e6)
    if interrupted is None:
        result.update(trusted_build_user_seconds=result['waited_build_user_seconds'],
                      trusted_build_system_seconds=result['waited_build_system_seconds'])
    return result


class Measurement:
    def __init__(self, executable, directory):
        self.directory = Path(directory)
        self.raw = self.directory / 'process-samples.ndjson'
        self.observer = subprocess.Popen([executable, str(self.raw)], stdin=subprocess.PIPE,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        self.control_pids = []
        self.wait_usage = []
        self.disk_samples = []
        self.errors = []
        self.caches = set()
        self.stop_event = threading.Event()
        self.disk_thread = threading.Thread(target=self._disk, daemon=True)
        self.disk_thread.start()
        self.finished = False

    def register(self, process):
        self.control_pids.append(process.pid)
        try:
            self.observer.stdin.write('+ ' + str(process.pid) + '\n')
            self.observer.stdin.flush()
        except BrokenPipeError as error:
            self.observer.wait(timeout=5)
            raise ValueError('native observer exited: ' + str(self.observer.returncode) + ' ' + self.observer.stderr.read()[:1024]) from error

    def waited(self, process, before, after):
        self.wait_usage.append(dict(pid=process.pid, user_seconds=after.ru_utime-before.ru_utime,
                                    system_seconds=after.ru_stime-before.ru_stime,
                                    scope='RUSAGE_CHILDREN delta at owned control-root wait; includes waited descendants; not added to control self CPU',
                                    exited=process.returncode))

    def _verify_waits(self):
        if Counter(row['pid'] for row in self.wait_usage) != Counter(self.control_pids):
            raise ValueError('missing or foreign control-root wait accounting')

    def _disk(self):
        try:
            while not self.stop_event.is_set():
                self._disk_sample()
                self.stop_event.wait(.025)
        except BaseException as error:
            self.errors.append(str(error))

    def _disk_sample(self, *, drained=False):
        for root in ('authority', 'restored'):
            try:
                session = json.loads((self.directory / root / 'security/validation.run').read_text())
                cache = Path(session['cache'])
                if cache.name != 'codevium-validation-cache-' + session['id']:
                    raise ValueError('unexpected cache identity')
                if (cache / 'owner').read_text() != session['id']:
                    raise ValueError('unowned build cache')
                self.caches.add(cache)
            except (FileNotFoundError, json.JSONDecodeError):
                pass
        seen = set()
        managed = unique_bytes([self.directory], seen)
        if not drained:
            # A delayed write must never make the measured peak smaller.
            managed += TRACE_PENDING_BYTES
        cache = unique_bytes(self.caches, seen)
        self.disk_samples.append([time.monotonic_ns(), managed, cache])

    def finish(self, interrupted=None):
        if self.finished:
            raise ValueError('measurement already finished')
        self.finished = True
        self.stop_event.set()
        self.disk_thread.join(timeout=5)
        if self.disk_thread.is_alive():
            self.errors.append('state sampler did not stop')
        # The scenario has already waited its controllers and proved descendants
        # absent. Give the independent observer a final disappearance interval.
        time.sleep(.03)
        self.observer.stdin.close()
        self.observer.wait(timeout=5)
        self._disk_sample(drained=True)
        if self.observer.returncode:
            self.errors.append('native observer failed: ' + str(self.observer.returncode))
        summary, trace = summarize_processes(self.raw, self.control_pids, os.cpu_count())
        archive = self.directory.parent / 'native-resource-raw'
        archive.mkdir(mode=0o700, exist_ok=True)
        target = archive / (summary['raw_sample_sha256'] + '.ndjson')
        if not target.exists():
            shutil.copyfile(self.raw, target)
            target.chmod(0o600)
        if self.errors:
            raise ValueError('; '.join(self.errors))
        self._verify_waits()
        usage = {}
        for root in ('authority', 'restored'):
            path = self.directory / root / 'security/validation.usage'
            if path.exists():
                for record in json.loads(path.read_text()):
                    prior = usage.setdefault(record['id'], record)
                    if prior != record:
                        raise ValueError('restored build receipt changed')
        accounting = build_accounting(usage.values(), interrupted)
        if any(path.exists() for path in self.caches):
            raise ValueError('owned build cache remains after cleanup')
        summary.update(accounting)
        summary.update(controller_child_wait_usage=self.wait_usage,
                       managed_peak_bytes=max(row[1] for row in self.disk_samples),
                       managed_final_bytes=self.disk_samples[-1][1],
                       excluded_owned_build_cache_peak_bytes=max(row[2] for row in self.disk_samples),
                       disk_sample_count=len(self.disk_samples))
        summary['owned_build_caches_after_cleanup'] = 0
        origin = self.disk_samples[0][0]
        return summary, dict(process_rss_samples_us=trace,
                             state_samples_us=[[(row[0]-origin)//1000, *row[1:]] for row in self.disk_samples])

    def abort(self):
        if self.finished and self.observer.poll() is not None:
            return
        self.finished = True
        self.stop_event.set()
        self.disk_thread.join(timeout=5)
        if not self.observer.stdin.closed:
            try:
                self.observer.stdin.close()
            except BrokenPipeError:
                pass
        try:
            self.observer.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.observer.kill()
            self.observer.wait(timeout=5)
