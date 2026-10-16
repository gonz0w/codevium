#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Bounded native observer research. Never produces qualification evidence."""
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError('Observer diagnostic anchor changed; review instrumentation')
    return source.replace(old, new, 1)


def instrument(source):
    """Time existing calls without changing arguments, returns or errno."""
    source = replace_once(source, '#include <stdio.h>', '#include <stdio.h>\n#include <stdarg.h>')
    wrappers = r'''
static unsigned long long phases[4], previous_phases[4], previous_cpu;
static unsigned long long thread_cpu(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t)) exit(90);
    return (unsigned long long)t.tv_sec * 1000000000ULL + t.tv_nsec;
}
static int timed_bsd(int pid, int flavor, uint64_t arg, void *buffer, int size) {
    int saved = errno;
    unsigned long long begin = now_ns(); errno = saved;
    int result = proc_pidinfo(pid, flavor, arg, buffer, size); saved = errno;
    phases[0] += now_ns()-begin; errno = saved; return result;
}
static int timed_usage(int pid, int flavor, rusage_info_t *buffer) {
    int saved = errno;
    unsigned long long begin = now_ns(); errno = saved;
    int result = proc_pid_rusage(pid, flavor, buffer); saved = errno;
    phases[1] += now_ns()-begin; errno = saved; return result;
}
static int timed_children(int pid, void *buffer, int size) {
    int saved = errno;
    unsigned long long begin = now_ns(); errno = saved;
    int result = proc_listchildpids(pid, buffer, size); saved = errno;
    phases[2] += now_ns()-begin; errno = saved; return result;
}
static int timed_output(FILE *stream, const char *format, ...) {
    int saved = errno;
    unsigned long long begin = now_ns(); errno = saved;
    va_list ap; va_start(ap, format);
    int result = vfprintf(stream, format, ap); saved = errno; va_end(ap);
    phases[3] += now_ns()-begin; errno = saved; return result;
}
#define proc_pidinfo timed_bsd
#define proc_pid_rusage timed_usage
#define proc_listchildpids timed_children
#define fprintf timed_output
'''
    source = replace_once(source, 'static unsigned long long birth(', wrappers + '\nstatic unsigned long long birth(')
    source = replace_once(source, '    last_sample_start = tick;',
                          '    last_sample_start = tick;\n    unsigned long long cpu_start = thread_cpu();\n    memset(phases, 0, sizeof(phases));')
    source = replace_once(source, r'\"previous_wait_ns\":%llu}\n',
                          r'\"previous_wait_ns\":%llu,\"phase_bsd_ns\":%llu,\"phase_usage_ns\":%llu,\"phase_children_ns\":%llu,\"phase_output_ns\":%llu,\"phase_cpu_ns\":%llu}\n')
    source = replace_once(source, 'tick, last_sample_work, last_sample_end ? tick-last_sample_end : 0);',
                          'tick, last_sample_work, last_sample_end ? tick-last_sample_end : 0, previous_phases[0], previous_phases[1], previous_phases[2], previous_phases[3], previous_cpu);')
    return replace_once(source, '    last_sample_work = last_sample_end - tick;',
                        '    last_sample_work = last_sample_end - tick;\n    memcpy(previous_phases, phases, sizeof(phases));\n    previous_cpu = thread_cpu()-cpu_start;')


def summarize(path):
    fields = ('previous_work_ns', 'previous_wait_ns', 'phase_bsd_ns', 'phase_usage_ns',
              'phase_children_ns', 'phase_output_ns', 'phase_cpu_ns')
    maxima = {key: 0 for key in fields}
    rows, previous, first, count = [], None, None, 0
    largest = 0
    for line in path.read_text().splitlines():
        row = json.loads(line)
        if 'tick_ns' not in row:
            continue
        tick = row['tick_ns']
        first = tick if first is None else first
        if previous is not None:
            gap = tick-previous
            largest = max(largest, gap)
            if gap > 20000000 or row['previous_work_ns'] > 10000000:
                rows.append(dict(elapsed_ns=tick-first, gap_ns=gap,
                                 **{key: row[key] for key in fields}))
        for key in fields:
            maxima[key] = max(maxima[key], row[key])
        previous = tick
        count += 1
    return dict(raw_sample_sha256=digest(path.read_bytes()), tick_count=count,
                max_tick_gap_ns=largest, phase_maxima_ns=maxima, slow_ticks=rows)


def main():
    started = time.monotonic()
    directory = ROOT / ('.tools/observer-diagnostic-' + uuid.uuid4().hex)
    directory.mkdir(mode=0o700)
    report = dict(schema='codevium.observer-diagnostic/v1', qualified=False,
                  diagnostic_only=True, all_observations_passed=False,
                  timebox_seconds=280, attempts=[],
                  limits='Instrumented observer; exploratory results cannot clear qualification failures or qualify this candidate.')

    def checkpoint():
        report['elapsed_seconds'] = time.monotonic()-started
        (directory / 'result.json').write_text(json.dumps(report, indent=2) + '\n')

    def timeout(signum, frame):
        raise TimeoutError('Observer diagnostic timebox expired')

    previous_handler = signal.signal(signal.SIGALRM, timeout)
    signal.alarm(280)
    try:
        original = ROOT / 'tools/product-check.py'
        sampler = ROOT / 'tools/native-resource/sampler.c'
        source = instrument(sampler.read_text())
        probe = directory / 'sampler.c'
        probe.write_text(source)
        observer = directory / 'sampler'
        # Change only the observer path in a private in-memory harness copy.
        # Qualification sources, binaries, output files and failure latches stay intact.
        harness = replace_once(original.read_text(),
                               "measurement = measure['Measurement'](str(ROOT / '.tools/native-sampler'), directory)",
                               "measurement = measure['Measurement'](" + repr(str(observer)) + ", directory)")
        (directory / 'harness.py').write_text(harness)
        product = dict(__file__=str(original), __name__='observer_research')
        exec(compile(harness, str(original), 'exec'), product)
        env = product['environment']()
        report.update(candidate=product['run'](['git', 'rev-parse', 'HEAD'], env).strip(),
                      input_sha256=product['inputs'](),
                      tool_sha256=digest(Path(__file__).read_bytes()),
                      baseline_observer_sha256=digest(sampler.read_bytes()),
                      instrumented_observer_sha256=digest(source.encode()),
                      instrumented_harness_sha256=digest(harness.encode()),
                      workflow_run_id=os.environ.get('GITHUB_RUN_ID'))
        profile = json.loads(product['PINS'].read_text())['profile']
        compiler = subprocess.check_output([profile['cc'], '--version'], text=True).splitlines()[0]
        sdk = subprocess.check_output(['xcrun', '--show-sdk-version'], text=True).strip()
        if ((platform.system(), platform.machine(), platform.mac_ver()[0], platform.release(), compiler, sdk) !=
                ('Darwin', 'arm64', profile['os_version'], profile['kernel'], profile['compiler_first_line'], profile['sdk'])):
            raise ValueError('Observer research requires the admitted native compiler/SDK/OS profile')
        if not product['run'](['go', 'version'], env).startswith('go version go' + (ROOT / '.go-version').read_text().strip() + ' '):
            raise ValueError('Observer research requires the pinned Go toolchain')
        report['native_profile'] = profile
        binary = str(directory / 'codevium')
        product['run'](['go', 'build', '-trimpath', '-buildvcs=false', '-o', binary, './cmd/codevium'], env)
        product['run'](['/usr/bin/clang', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', str(probe), '-o', str(observer)], env)
        report['binary_sha256'] = digest(Path(binary).read_bytes())
        report['observer_binary_sha256'] = digest(observer.read_bytes())
        report['native_self_test'] = product['run']([str(observer), '--self-test'], env).strip()
        budgets = json.loads((ROOT / 'docs/milestones/M2-local-kernel/budgets.json').read_text())
        checkpoint()
        with product['qualification_power']() as power:
            report['host_power'] = power
            # Repeat the exact failed controller-interruption shape; no full
            # matrix, progress report or passing qualification is emitted.
            for attempt in range(2):
                raw = ROOT / '.tools/native-resource-raw'
                before = set(raw.glob('*.ndjson'))
                row = dict(attempt=attempt+1, schedule='controller', failures=[])
                report['attempts'].append(row)
                checkpoint()
                try:
                    result = product['exercise_validation'](binary, env, workload=True)
                    row['resources'] = result['resources']
                    row['failures'] = product['interrupted_failures'](result, budgets)
                    (directory / ('attempt-' + str(attempt+1) + '.json')).write_text(json.dumps(result, indent=2) + '\n')
                except (Exception, SystemExit) as error:
                    row['failures'] = [str(error)[:4096]]
                    if isinstance(error, TimeoutError):
                        raise
                finally:
                    row['raw_traces'] = [summarize(path) for path in sorted(set(raw.glob('*.ndjson'))-before)]
                    checkpoint()
                print(json.dumps(row), flush=True)
        if product['inputs']() != report['input_sha256']:
            raise ValueError('Product inputs changed during observer research')
        report['all_observations_passed'] = not any(row['failures'] for row in report['attempts'])
    except (Exception, SystemExit) as error:
        report['error'] = str(error)[:4096]
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous_handler)
        checkpoint()
        print('Unqualified observer diagnostics: ' + str(directory / 'result.json'), flush=True)
    return 0 if report['all_observations_passed'] and 'error' not in report else 1


if __name__ == '__main__':
    raise SystemExit(main())
