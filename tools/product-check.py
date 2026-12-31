#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Pinned native product checks; record exact clean inputs, or verify that record."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import re
import runpy
import contextlib
import shutil

ROOT = Path(__file__).resolve().parents[1]
PINS = ROOT / 'docs/research/admission/experiments/pins.json'
REPORT = ROOT / 'docs/implementation/work-results.json'
SECURITY = ROOT / 'docs/implementation/security-review.json'


@contextlib.contextmanager
def qualification_power():
    """Keep the admitted native host awake only while qualification owns it."""
    import time
    if platform.system() != 'Darwin':
        raise SystemExit('Native power assertions require the admitted macOS host.')
    guard = subprocess.Popen(['/usr/bin/caffeinate', '-is', '-w', str(os.getpid())],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 5
        required = {'PreventUserIdleSystemSleep', 'PreventSystemSleep'}
        while True:
            snapshot = subprocess.check_output(['/usr/bin/pmset', '-g', 'assertions'], text=True)
            owned = [line for line in snapshot.splitlines()
                     if re.match(r'\s*pid ' + str(guard.pid) + r'\(caffeinate\):', line)]
            observed = {kind for kind in required if any(kind in line for line in owned)}
            if observed == required and guard.poll() is None:
                break
            if guard.poll() is not None or time.monotonic() >= deadline:
                raise SystemExit('Qualification needs verified owned idle/system sleep assertions on AC power.')
            time.sleep(.02)
        yield dict(tool='/usr/bin/caffeinate', pid=guard.pid,
                   assertions=sorted(required), scope='qualification-process-lifetime; AC power; forced sleep still fails sampling')
        if guard.poll() is not None:
            raise SystemExit('Native qualification power assertion ended before its owner.')
    finally:
        if guard.poll() is None:
            guard.terminate()
        guard.wait(timeout=5)


@contextlib.contextmanager
def qualification_directory(prefix):
    """Keep failed native runs private and recoverable, including ownership debt."""
    directory = Path(tempfile.mkdtemp(prefix=prefix, dir=ROOT / '.tools'))
    before = inputs()
    try:
        yield str(directory)
    except BaseException as error:
        (directory / 'failed-run.json').write_text(json.dumps(dict(
            candidate=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
            input_sha256=before, inputs_changed=inputs() != before, error=str(error)[:4096])) + '\n')
        raise
    else:
        shutil.rmtree(directory)


def inputs():
    paths = [ROOT / 'go.mod', ROOT / 'go.sum', ROOT / '.go-version', ROOT / 'Makefile', Path(__file__).resolve(), ROOT / 'tools/scan-product.py', ROOT / 'tools/server-contracts.py', ROOT / 'tools/check-production-research.py', ROOT / 'tools/tests/test_server_contracts.py', ROOT / 'tools/tests/test_native_resource.py', ROOT / 'tools/governed-throughput.py', ROOT / 'tools/qualification-audit.py', ROOT / 'tools/tests/test_qualification.py', ROOT / 'docs/milestones/M2-local-kernel/qualification-matrix.json', ROOT / 'docs/milestones/M2-local-kernel/qualification-blockers.json', ROOT / 'docs/research/qualification/eight-builder-ci-failure.json', ROOT / 'docs/research/qualification/publication-sampling-failure.json',
             ROOT / 'docs/implementation/native-scenario-failures/failed-qualification-d9c4e6230bc9d3ab.json',
             ROOT / 'docs/implementation/native-scenario-failures/failed-qualification-3b0c006c19b5517a.json',
             ROOT / 'docs/implementation/native-scenario-failures/failed-qualification-da66f90f2e7411f6.json', PINS,
             ROOT / 'docs/implementation/native-scenario-failures/failed-qualification-bcdb24170449a017.json',
             ROOT / 'docs/implementation/native-scenario-failures/failed-qualification-d5fb08bdf321ecee.json',
             ROOT / 'docs/implementation/native-scenario-failures/failed-qualification-ff390460a48045d5.json',
             ROOT / 'docs/implementation/native-scenario-failures/failed-qualification-dff9fac6795860c4.json',
             ROOT / 'docs/implementation/native-scenario-failures/failed-interrupted-31bdfedf23a2dbf9.json',
             ROOT / 'docs/implementation/native-scenario-failures/failed-interrupted-c38f386775186629.json',
             ROOT / 'docs/research/qualification/composition-ci-52188631183.json',
             ROOT / 'docs/research/qualification/wide-integration-probe.json', ROOT / 'docs/milestones/M2-local-kernel/schema.sql', ROOT / 'docs/milestones/M2-local-kernel/budgets.json']
    for name in ('cmd', 'internal', 'tools/kernel-workload', 'tools/native-resource'):
        paths.extend(p for p in (ROOT / name).rglob('*') if p.is_file() and '__pycache__' not in p.parts)
    return {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(paths)}


def environment():
    pins = json.loads(PINS.read_text())
    env = dict(os.environ)
    for key in list(env):
        if key.startswith(('CGO_', 'CODEVIUM_TEST_')) or key in (
                'GOPRIVATE', 'GONOSUMDB', 'GONOPROXY', 'SDKROOT', 'CPATH', 'LIBRARY_PATH',
                'GOEXPERIMENT', 'GOOS', 'GOARCH'):
            env.pop(key, None)
    env.update({'PATH': str(ROOT / '.tools/go/bin') + os.pathsep + env.get('PATH', ''),
                # Private fixture outputs require a physical parent path on macOS.
                'TMPDIR': str(Path(tempfile.gettempdir()).resolve(strict=True)),
                'GOTOOLCHAIN': 'local', 'GOENV': 'off', 'GOWORK': 'off',
                'GOPROXY': 'off', 'GOSUMDB': 'off', 'GOMAXPROCS': '4',
                'GOMODCACHE': str(ROOT / '.tools/go-mod-cache'),
                'GOCACHE': str(ROOT / '.tools/go-build-cache'),
                'STATICCHECK_CACHE': str(ROOT / '.tools/staticcheck-cache'),
                'CGO_ENABLED': '1', 'CC': pins['profile']['cc'],
                'GOFLAGS': '-mod=readonly -tags=' + pins['profile']['tags']})
    return env


def run(args, env, timeout=180):
    result = subprocess.run(args, cwd=ROOT, env=env, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        raw = result.stdout + result.stderr
        (ROOT / '.tools/product-failure.log').write_text(raw)
        try:
            events = [json.loads(line) for line in result.stdout.splitlines()]
            lines = [e.get('Output', '') for e in events if e.get('OutputType') == 'error' or re.search(r'--- FAIL|DATA RACE|panic:|\.go:\d+:', e.get('Output', ''))]
            lines += [str(e.get('Package', '')) + ':' + str(e.get('Test', '')) + ' failed\n' for e in events if e.get('Action') == 'fail']
            raw = ''.join(lines) + result.stderr if lines else raw
        except (ValueError, TypeError):
            pass
        raise SystemExit("Command failed: " + " ".join(map(str, args)) + "\n" + raw)
    return result.stdout


def exercise_cli(binary, env):
    with tempfile.TemporaryDirectory(prefix='source-cli-', dir=ROOT / '.tools') as directory:
        base = Path(directory)
        project, source, restored = base / 'project', base / 'input', base / 'restored'
        source.mkdir(mode=0o700)
        content = b'\x00\xffsource bytes; never execute\n'
        (source / 'sample').write_bytes(content)
        (source / 'sample').chmod(0o755)
        def call(command, root=project, **flags):
            args = [binary, command, '--root', str(root)]
            for key, value in flags.items():
                args.extend(['--' + key, str(value)])
            return json.loads(run(args, env))
        call('init')
        published = call('snapshot', input=source, intent='compiled CLI source round trip')
        call('inspect', revision=published['revision_id'])
        history = call('history')
        if len(history) != 1 or history[0]['revision_id'] != published['revision_id']:
            raise SystemExit('Compiled CLI history lost source identity.')
        view = Path(call('materialize', revision=published['revision_id'])['scratch_path'])
        if (view / 'sample').read_bytes() != content or (view / 'sample').stat().st_mode & 0o777 != 0o755:
            raise SystemExit('Compiled CLI changed bytes or executable mode.')
        backup = call('backup')['backup_path']
        call('restore', root=restored, backup=backup)
        if call('history', root=restored) != history or not call('verify', root=restored)['valid']:
            raise SystemExit('Compiled CLI restore changed history or failed integrity.')
    return ['init', 'snapshot', 'inspect', 'history', 'materialize', 'backup', 'restore', 'history(restored)', 'verify(restored)']


def exercise_workload(binary, env):
    """Independent native workload; a proposal rate cannot qualify promotion."""
    with qualification_directory('kernel-workload-') as directory:
        executable = str(ROOT / '.tools/kernel-workload')
        run([str(ROOT / '.tools/go/bin/go'), 'build', '-trimpath', '-buildvcs=false',
             '-o', executable, './tools/kernel-workload'], env)
        output = Path(directory) / 'results.json'
        run([executable, '--binary', binary, '--root', str(Path(directory) / 'authority'),
             '--budgets', str(ROOT / 'docs/milestones/M2-local-kernel/budgets.json'),
             '--output', str(output)], env)
        result = json.loads(output.read_text())
        matrix = {(r['seed'], r['repetition'], r['placement']) for r in result['rounds']}
        expected = {(seed, repetition, placement) for seed in (17, 29, 43)
                    for repetition in range(3) for placement in ('independent', 'shared')}
        if (not result['component_gates_passed'] or result['failures']
                or len(result['command_ms']) != 1000 or result['durable_receipts_after_sigkill'] != 1000
                or result['receipts_replayed_before_sigkill'] != 16 or result['stale_incarnations_rejected'] != 8
                or len(result['rounds']) != 18 or matrix != expected
                or result['governing_acceptance_throughput_qualified']):
            raise SystemExit('Native workload results are incomplete or overstate qualification.')
        return result


def exercise_authority(binary, env):
    with tempfile.TemporaryDirectory(prefix='work-cli-', dir=ROOT / '.tools') as directory:
        root = Path(directory) / 'authority'
        initialization = json.loads(run([binary, 'init-authority', '--root', str(root)], env))
        objective = initialization['objective_id']
        credentials = initialization['credentials']
        server = None
        def start():
            process = subprocess.Popen([binary, 'serve', '--root', str(root), '--listen', '127.0.0.1:0'], cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            # Native listen/startup is bounded independently of stdout consumption.
            import select
            ready, _, _ = select.select([process.stdout], [], [], 10)
            if not ready:
                process.kill()
                process.wait(timeout=5)
                raise SystemExit('Compiled authority did not publish readiness.')
            line = process.stdout.readline()
            if not line:
                diagnostic = process.stderr.read()
                process.wait(timeout=5)
                raise SystemExit('Compiled authority failed startup: ' + diagnostic)
            return process, json.loads(line)
        def stop(process, kill=False):
            if kill:
                process.kill()
            else:
                process.terminate()
            try:
                process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate(timeout=5)
                raise SystemExit('Compiled authority failed owned-process cleanup.')
        try:
            server, readiness = start()
            endpoint = readiness['endpoint']
            def call(action, payload, label='controller', mutation=False):
                import time
                import uuid
                command = {'action': action, 'base_revision': None, 'expires_unix': int(time.time()) + 45,
                           'expected_version': 0, 'incarnation': None, 'objective_id': objective,
                           'payload': payload, 'request_id': uuid.uuid4().hex, 'schema': 'codevium.commands/v1',
                           'task_id': None, 'worker_epoch': 0}
                if mutation:
                    view = call('inspect', {'id': None, 'kind': 'objective', 'offset': 0})
                    command.update({'base_revision': view['data']['objective']['accepted_revision'],
                                    'expected_version': view['versions']['objective'], 'incarnation': view['incarnation']})
                request = Path(directory) / 'request.json'
                request.write_text(json.dumps(command))
                return json.loads(run([binary, 'command', '--endpoint', endpoint, '--credential', credentials[label], '--request', str(request)], env))
            call('create-objective', {'budget': 32, 'deadline': 120}, mutation=True)
            view = call('inspect', {'id': None, 'kind': 'objective', 'offset': 0})
            tasks = view['data']['tasks']
            before_incarnation = view['incarnation']
            results = []
            results.append(json.loads(run([binary, 'agent-fixture', '--endpoint', endpoint, '--credential', credentials['agent-a'], '--objective', objective, '--task', tasks[0]['id']], env)))
            stop(server, kill=True)
            server = None
            server, readiness = start()
            endpoint = readiness['endpoint']
            view = call('inspect', {'id': None, 'kind': 'objective', 'offset': 0})
            if view['incarnation'] == before_incarnation:
                raise SystemExit('Compiled authority restart reused its incarnation.')
            saved = next(t for t in view['data']['tasks'] if t['id'] == tasks[0]['id'])
            if saved['checkpoint']['candidate'] != results[0]['checkpoint']['candidate']:
                raise SystemExit('Killed compiled authority lost durable candidate context.')
            for i, label in ((1, 'agent-b'), (2, 'agent-c')):
                results.append(json.loads(run([binary, 'agent-fixture', '--endpoint', endpoint, '--credential', credentials[label], '--objective', objective, '--task', tasks[i]['id']], env)))
            baseline = view['data']['objective']['accepted_revision']
            members = [t['checkpoint']['candidate'] for t in results]
            if any(t['state'] != 'complete' or t['checkpoint']['candidate'] is None for t in results):
                raise SystemExit('Compiled deterministic agents did not durably publish candidates.')
            call('compose', {'base': baseline, 'members': members}, mutation=True)
            for _ in range(3):
                call('step', {'advance': 0}, mutation=True)
            final = call('inspect', {'id': None, 'kind': 'objective', 'offset': 0})['data']['objective']
            if final['state'] != 'blocked' or final['block_reason'] != 'independent-validation-unavailable' or final['accepted_revision'] != baseline:
                raise SystemExit('Source-only fixture invented governing acceptance or delivery.')
            stop(server)
            server = None
        finally:
            if server is not None:
                stop(server)
    return {'agents': 3, 'actual_tls': True, 'killed_and_restarted_server': True,
            'candidate_context_preserved': True, 'new_incarnation': True,
            'structural_composition_only': True, 'final_reason': 'independent-validation-unavailable',
            'source_executions': 0, 'provider_effects': 0, 'owned_processes_after_cleanup': 0}


def exercise_infrastructure(binary, env):
    import select
    import time
    import uuid
    with tempfile.TemporaryDirectory(prefix='infra-cli-', dir=ROOT / '.tools') as directory:
        root = Path(directory) / 'authority'
        initialized = json.loads(run([binary, 'init-authority', '--root', str(root),
                                      '--synthetic-adapters', 'east,west'], env))
        owner = initialized['objective_id']
        active = []
        def launch(args):
            process = subprocess.Popen([binary, *args], cwd=ROOT, env=env, text=True,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            active.append(process)
            return process
        def read(process):
            ready, _, _ = select.select([process.stdout], [], [], 5)
            if not ready:
                raise SystemExit('Compiled infrastructure process did not reply within five seconds.')
            line = process.stdout.readline()
            return json.loads(line) if line else None
        def stop(process):
            if process.poll() is None:
                process.terminate()
            process.communicate(timeout=5)
        def server():
            process = launch(['serve', '--root', str(root), '--listen', '127.0.0.1:0'])
            readiness = read(process)
            if readiness is None:
                diagnostic = process.communicate(timeout=5)[1]
                raise SystemExit('Compiled infrastructure authority failed startup: ' + diagnostic)
            return process, readiness
        def command(endpoint, action, payload):
            request = dict(action=action, base_revision=None, expires_unix=int(time.time()) + 45,
                           expected_version=0, incarnation=None, objective_id=owner, payload=payload,
                           request_id=uuid.uuid4().hex, schema='codevium.commands/v1', task_id=None, worker_epoch=0)
            path = Path(directory) / 'request.json'
            path.write_text(json.dumps(request))
            return json.loads(run([binary, 'command', '--endpoint', endpoint,
                                   '--credential', initialized['credentials']['controller'], '--request', str(path)], env))
        def provider():
            return launch(['synthetic-provider', '--state', str(root / 'providers/east'), '--adapter', 'east', '--owner', owner])
        def message(process, action, **fields):
            request = dict(action=action, effect=None, epoch=0, fault='', incarnation='', operation_id='',
                           resource=None, serial=0, task_id='')
            request.update(fields)
            process.stdin.write(json.dumps(request) + '\n')
            process.stdin.flush()
            return read(process)
        try:
            service, first = server()
            discovery = command(first['endpoint'], 'discover', {})
            adapters = discovery['data']['adapters']
            if [a['adapter_id'] for a in adapters] != ['east', 'west'] or first['authority']['mode'] != 'active':
                raise SystemExit('Configured synthetic adapter capabilities were not discovered.')
            children = subprocess.run(['ps', '-axo', 'pid=,ppid='], capture_output=True, text=True, check=True)
            child_ids = [int(pid) for pid, parent in (line.split() for line in children.stdout.splitlines()) if int(parent) == service.pid]
            if len(child_ids) != 2:
                raise SystemExit('Authority did not own two actual provider subprocesses.')
            service.kill()
            service.communicate(timeout=5)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                remaining = [pid for pid in child_ids if subprocess.run(['ps', '-p', str(pid), '-o', 'pid='], capture_output=True).returncode == 0]
                if not remaining:
                    break
                time.sleep(0.02)
            else:
                raise SystemExit('Provider children remained after their controller pipe closed.')
            service, second = server()
            if second['authority']['incarnation'] == first['authority']['incarnation'] or second['authority']['mode'] != 'active':
                raise SystemExit('Compiled synthetic authority restart failed fencing/recovery.')
            command(second['endpoint'], 'inspect', {'id': None, 'kind': 'infrastructure', 'offset': 0})
            stop(service)
            process = provider()
            snap = message(process, 'inventory')['snapshot']
            incarnation = uuid.uuid4().hex + uuid.uuid4().hex
            message(process, 'fence', incarnation=incarnation, serial=snap['serial'] + 1)
            message(process, 'epoch', incarnation=incarnation, task_id=owner, epoch=1)
            effect = dict(action='create', adapter_id='east', before_id='', depends_on=[],
                          generation=snap['view']['generation'], logical_id='api', owner=owner,
                          parameters=dict(artifact='b' * 64, secret_reference='', size=1, upstream='', zone='zone-a'),
                          phase='bind', scope='fixture')
            token = uuid.uuid4().hex
            message(process, 'inject', fault='exit-after-effect')
            lost = message(process, 'apply', effect=effect, epoch=1, incarnation=incarnation,
                           operation_id=token, task_id=owner)
            process.communicate(timeout=5)
            if lost is not None or process.returncode == 0:
                raise SystemExit('Provider did not exit after its durable mutation and before the reply.')
            process = provider()
            observation = message(process, 'observe', operation_id=token)
            receipt = observation['receipt']
            if receipt is None or len(observation['snapshot']['view']['resources']) != 1:
                raise SystemExit('Killed provider lost its resource or receipt.')
            fresh = uuid.uuid4().hex + uuid.uuid4().hex
            message(process, 'fence', incarnation=fresh, serial=observation['snapshot']['serial'] + 1)
            if message(process, 'apply', effect=effect, epoch=1, incarnation=incarnation,
                       operation_id=token, task_id=owner)['status'] != 'stale-worker':
                raise SystemExit('Old incarnation accepted by compiled provider.')
            message(process, 'epoch', incarnation=fresh, task_id=owner, epoch=1)
            replay = message(process, 'apply', effect=effect, epoch=1, incarnation=fresh,
                             operation_id=token, task_id=owner)
            if replay['receipt']['resource']['id'] != receipt['resource']['id']:
                raise SystemExit('Compiled same-token retry duplicated a resource.')
            stop(process)
            service, orphan = server()
            state = command(orphan['endpoint'], 'inspect', {'id': None, 'kind': 'objective', 'offset': 0})
            if orphan['authority']['mode'] != 'recovering' or state['data']['objective']['block_reason'] != 'provider-reconciliation-required':
                raise SystemExit('Unrecorded provider effect did not block control activation.')
            stop(service)
            process = provider()
            snap = message(process, 'inventory')['snapshot']
            if len(snap['view']['resources']) != 1:
                raise SystemExit('Orphan recovery discarded owned state.')
            fresh = uuid.uuid4().hex + uuid.uuid4().hex
            message(process, 'fence', incarnation=fresh, serial=snap['serial'] + 1)
            message(process, 'epoch', incarnation=fresh, task_id=owner, epoch=1)
            deletion = dict(effect, action='delete', before_id=receipt['resource']['id'],
                            generation=snap['view']['generation'], phase='unbind')
            result = message(process, 'apply', effect=deletion, epoch=1, incarnation=fresh,
                             operation_id=uuid.uuid4().hex, task_id=owner)
            if result['status'] != 'ok' or message(process, 'inventory')['snapshot']['view']['resources']:
                raise SystemExit('Fixture-owned resource cleanup failed.')
            stop(process)
        finally:
            for process in active:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=5)
    return {'adapter_names': ['east', 'west'], 'actual_provider_subprocesses': 2,
            'killed_control_children_reaped': True, 'provider_exit_after_mutation': True,
            'durable_same_token_retry': True, 'stale_incarnation_rejected': True,
            'orphan_blocks_activation': True, 'owned_resources_after_cleanup': 0,
            'owned_processes_after_cleanup': 0, 'public_source_acceptances': 0,
            'evidence_class': 'synthetic-provider-component; no accepted release'}


def exercise_validation(binary, env, delivery=False, failure="controller", qualification=None, workload=False):
    """Actual authenticated proposal -> build/oracle -> repair -> promotion/intent."""
    import select
    import time
    import uuid
    import resource
    import signal
    with qualification_directory('validation-cli-') as directory:
        scenario_started_ns = time.monotonic_ns()
        cpu_count = os.cpu_count()
        interrupted_window = None
        compiler_pid, compiler_observed_ns = None, None
        root = Path(directory) / 'authority'
        initialization = [binary, 'init-authority', '--root', str(root),
                          '--synthetic-adapters', 'alpha,beta', '--fixture-go', str(ROOT / '.tools/go/bin/go')]
        if workload:
            initialization += ['--fixture-profile', 'eight-builders/v1']
        setup = json.loads(run(initialization, env))
        providers = root / 'providers'
        budgets = json.loads((ROOT / 'docs/milestones/M2-local-kernel/budgets.json').read_text())
        delivery_results = {}
        if delivery:
            # Rotate before obtaining any proof. The launcher must use the
            # journal's exact current fingerprint, never its bootstrap bundle.
            issuer = json.loads(Path(setup['credentials']['verifier']).read_text())['principal_id']
            run([binary, 'rotate', '--root', str(root), '--principal', issuer], env)
        measure = runpy.run_path(str(ROOT / 'tools/native-resource/measure.py'))
        measurement = measure['Measurement'](str(ROOT / '.tools/native-sampler'), directory)
        if qualification is not None:
            failure = 'none'
        def finish_measurement():
            resources, trace = measurement.finish(interrupted_window)
            resources['scenario_ms'] = (time.monotonic_ns() - scenario_started_ns) / 1e6
            resources['scenario_ms_excluding_build'] = resources['scenario_ms'] - resources['trusted_build_ms']
            return resources, trace
        def spawn_server(args):
            try:
                process = subprocess.Popen([binary, *args], cwd=ROOT, env=env,
                                           text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            except BaseException:
                measurement.abort()
                raise
            if measurement:
                try:
                    measurement.register(process)
                except BaseException:
                    process.terminate()
                    try:
                        process.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.communicate(timeout=5)
                    measurement.abort()
                    raise
            return process
        def wait_controller(process, timeout):
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            process.communicate(timeout=timeout)
            if measurement:
                measurement.waited(process, before, resource.getrusage(resource.RUSAGE_CHILDREN))
        server = spawn_server(['serve', '--root', str(root)])
        child_pids = set()
        agent_processes, agent_receipts = [], []
        builder_barrier = None
        frozen_supervisor = None
        def owned_children():
            records = run(['ps', '-axo', 'pid=,ppid='], env)
            pairs = [tuple(map(int, line.split())) for line in records.splitlines() if line.strip()]
            owned = {server.pid}
            while True:
                added = {pid for pid, parent in pairs if parent in owned} - owned
                if not added:
                    break
                owned.update(added)
            child_pids.update(owned - {server.pid})
            return owned - {server.pid}
        def stop_server(kill=False):
            nonlocal server
            owned_children()
            if kill:
                server.kill()
            else:
                server.terminate()
            wait_controller(server, 5)
            if not kill and server.returncode:
                raise SystemExit('Delivery authority failed shutdown.')
            server = None
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                remaining = {int(line.split()[0]) for line in run(['ps', '-axo', 'pid=,ppid='], env).splitlines() if line.strip()}
                if not remaining & child_pids:
                    return
                time.sleep(0.02)
            raise SystemExit('Delivery descendants remained after authority shutdown.')
        def start_server():
            nonlocal server, readiness
            started = time.monotonic()
            server = spawn_server(['serve', '--root', str(root), '--provider-state', str(providers)])
            if not select.select([server.stdout], [], [], 5)[0]:
                raise SystemExit('Delivery restart timeout.')
            line = server.stdout.readline()
            if not line:
                raise SystemExit('Delivery restart failed: ' + server.stderr.read())
            readiness = json.loads(line)
            state = inspect()
            elapsed = (time.monotonic() - started) * 1000
            if state['authority']['mode'] != 'active' or elapsed > budgets['restart_inspection_ms']:
                raise SystemExit('Delivery restart/inspection gate failed: ' + str(elapsed))
            delivery_results.setdefault('restart_inspection_ms', []).append(elapsed)
        def provider_message(adapter, action, **fields):
            message = dict(action=action, effect=None, epoch=0, fault='', incarnation='', operation_id='',
                           resource=None, serial=0, task_id='')
            message.update(fields)
            completed = subprocess.run([binary, 'synthetic-provider', '--state', str(providers / adapter),
                                        '--adapter', adapter, '--owner', setup['objective_id']],
                                       cwd=ROOT, env=env, input=json.dumps(message) + '\n', capture_output=True, text=True, timeout=5)
            if completed.returncode:
                raise SystemExit('Delivery owner fixture failed.')
            result = json.loads(completed.stdout)
            if result['status'] != 'ok':
                raise SystemExit('Delivery owner fixture rejected: ' + result['status'])
            return result
        try:
            if not select.select([server.stdout], [], [], 10)[0]:
                raise SystemExit('Validation authority startup timeout.')
            line = server.stdout.readline()
            if not line:
                raise SystemExit('Validation authority startup failed: ' + server.stderr.read())
            readiness = json.loads(line)
            def call(action, payload, mutation=False):
                command = dict(schema='codevium.commands/v1', request_id=uuid.uuid4().hex,
                               objective_id=setup['objective_id'], task_id=None, action=action,
                               incarnation=None, expected_version=0, worker_epoch=0, base_revision=None,
                               expires_unix=int(time.time()) + 60, payload=payload)
                if mutation:
                    state = inspect()
                    command.update(incarnation=state['authority']['incarnation'],
                                   expected_version=state['objective']['version'],
                                   base_revision=state['objective']['accepted_revision'])
                path = Path(directory) / 'request.json'
                path.write_text(json.dumps(command))
                try:
                    return json.loads(run([binary, 'command', '--endpoint', readiness['endpoint'],
                                           '--credential', setup['credentials']['controller'], '--request', str(path)], env))['data']
                except SystemExit as error:
                    raise SystemExit('Validation action ' + action + ' payload ' + str(payload) + ': ' + str(error)) from error
            def inspect():
                return call('inspect', dict(id=None, kind='objective', offset=0))
            def launch_agent(task, paused=False):
                role = task['checkpoint']['role']
                label = {'expiration': 'agent-a', 'cache': 'agent-b', 'status': 'agent-c', 'repair': 'agent-a'}.get(role)
                if label is None:
                    label = ['agent-a', 'agent-b', 'agent-c'][int(role.removeprefix('feature-')) % 3]
                process = spawn_server(['agent-fixture', '--endpoint', readiness['endpoint'],
                                        '--credential', setup['credentials'][label], '--objective', setup['objective_id'],
                                        '--task', task['id']])
                record = dict(pid=process.pid, task_id=task['id'], role=role, started_ns=time.monotonic_ns())
                agent_processes.append(process)
                agent_receipts.append(record)
                if paused:
                    os.kill(process.pid, signal.SIGSTOP)
                return process, record
            def finish_agent(owned):
                process, record = owned
                before = resource.getrusage(resource.RUSAGE_CHILDREN)
                output, diagnostic = process.communicate(timeout=60)
                measurement.waited(process, before, resource.getrusage(resource.RUSAGE_CHILDREN))
                record.update(completed_ns=time.monotonic_ns(), exit_code=process.returncode)
                if process.returncode:
                    raise SystemExit('Owned proposal client failed: ' + diagnostic[:4096])
                result = json.loads(output)
                if result['id'] != record['task_id'] or result['state'] != 'complete':
                    raise SystemExit('Owned proposal client did not complete its exact task.')
                return result
            def agent(task):
                return finish_agent(launch_agent(task))
            initial = inspect()['objective']['accepted_revision']
            if delivery:
                old_issuer_request = dict(schema='codevium.commands/v1', request_id=uuid.uuid4().hex,
                                          objective_id=setup['objective_id'], task_id=None, action='inspect', incarnation=None,
                                          expected_version=0, worker_epoch=0, base_revision=None, expires_unix=int(time.time()) + 60,
                                          payload=dict(id=None, kind='objective', offset=0))
                path = Path(directory) / 'old-issuer.json'
                path.write_text(json.dumps(old_issuer_request))
                old_issuer = subprocess.run([binary, 'command', '--endpoint', readiness['endpoint'],
                                             '--credential', setup['credentials']['verifier'], '--request', str(path)],
                                            cwd=ROOT, env=env, capture_output=True, text=True, timeout=5)
                if old_issuer.returncode == 0 or 'identity-rejected' not in old_issuer.stdout + old_issuer.stderr:
                    raise SystemExit('Rotated verifier bootstrap credential remained usable.')
            call('create-objective', dict(budget=32, deadline=120), True)
            initial_tasks = sorted(inspect()['tasks'], key=lambda task: task['checkpoint']['role'])
            if qualification:
                initial_tasks = [initial_tasks[index] for index in qualification['agent_order']]
            promotion_started_ns = time.monotonic_ns()
            if workload:
                if len(initial_tasks) != 8:
                    raise SystemExit('Governed workload requires eight distinct builder tasks.')
                owned = [launch_agent(task, paused=True) for task in initial_tasks]
                rows = run(['ps', '-p', ','.join(str(p.pid) for p, _ in owned), '-o', 'pid=,state='], env)
                states = {int(row.split()[0]): row.split()[1] for row in rows.splitlines() if row.strip()}
                if set(states) != {p.pid for p, _ in owned} or any('T' not in state for state in states.values()):
                    raise SystemExit('Eight owned clients did not reach the paused launch barrier.')
                ready = inspect()['tasks']
                if {task['id'] for task in ready if task['state'] == 'ready'} != {task['id'] for task in initial_tasks}:
                    raise SystemExit('Builder work started before the launch barrier.')
                builder_barrier = dict(observed_ns=time.monotonic_ns(), pids=sorted(states), states={str(k): v for k, v in states.items()})
                for process, record in owned:
                    record['released_ns'] = time.monotonic_ns()
                    os.kill(process.pid, signal.SIGCONT)
                builder_barrier['released_ns'] = time.monotonic_ns()
                for item in owned:
                    finish_agent(item)
            else:
                for task in initial_tasks:
                    agent(task)
            candidates = []
            for task in inspect()['tasks']:
                if task['id'] not in {item['id'] for item in initial_tasks}:
                    continue
                revision_id = task['checkpoint']['candidate']
                candidate = call('inspect', dict(id=revision_id, kind='revision', offset=0))
                if candidate['revision']['parent_id'] != initial:
                    raise SystemExit('Builder candidate lost the shared immutable baseline.')
                candidates.append(dict(task_id=task['id'], role=task['checkpoint']['role'], revision_id=revision_id,
                                       revision=candidate['revision']))
            call('step', dict(advance=0), True)
            call('step', dict(advance=0), True)
            failed_job = call('inspect', dict(id=None, kind='validation', offset=0))
            failed_composition = failed_job['composition_id']
            if sorted(item['revision_id'] for item in candidates) != failed_job['composition']['members']:
                raise SystemExit('Negative governing composition lost a builder candidate.')
            if workload:
                expected_paths = {'expiration': 'expiration.go', 'cache': 'cache.go', 'status': 'status.go'}
                expected_paths.update({f'feature-{i}': f'feature-{i}.go' for i in range(3, 8)})
                if (failed_job['manifest'].get('profile') != 'eight-builders/v1' or
                        any(item['revision']['dependencies']['writes'] != [expected_paths[item['role']]] for item in candidates)):
                    raise SystemExit('Governed profile or independently specified builder writes differ.')
            interruption_cleanup_ms = 0
            session_retirement_ms = []
            if qualification is None:
                # Kill the authority while its separate verifier owns an actual Go
                # compiler. EOF must cancel/reap the build before the same job resumes.
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    owned = owned_children()
                    commands = run(['ps', '-axo', 'pid=,command='], env)
                    compilers = [int(line.split()[0]) for line in commands.splitlines() if line.strip() and int(line.split()[0]) in owned and ' build -trimpath ' in line]
                    if compilers:
                        compiler_pid = compilers[0]
                        compiler_observed_ns = time.monotonic_ns()
                        break
                    time.sleep(0.02)
                else:
                    raise SystemExit('Did not observe an owned fixture compiler before crash injection.')
                interrupted_pids = set(child_pids)
                old_incarnation = readiness['authority']['incarnation']
                session_path = root / 'security/validation.run'
                interrupted_session = json.loads(session_path.read_text())
                sessions = [interrupted_session]
                def session_absent(session):
                    rows = run(['ps', '-axo', 'pid=,pgid='], env)
                    group_live = any(int(line.split()[1]) == session['group'] for line in rows.splitlines() if line.strip())
                    return not group_live and not Path(session['cache']).exists() and not (root / 'scratch' / ('validation-worker-' + session['id'])).exists()
                def current_session():
                    try:
                        return json.loads(session_path.read_text())
                    except FileNotFoundError:
                        return None
                def retired_interval():
                    retired = []
                    for session in sessions:
                        absent = session_absent(session)
                        if not absent:
                            raise SystemExit('Interrupted CPU accounting needs proved session retirement.')
                        retired.append(dict(id=session['id'], group=session['group'], absent=absent))
                    return dict(started_ns=scenario_started_ns, retired_ns=time.monotonic_ns(),
                                cpu_count=cpu_count, cpu_count_end=os.cpu_count(), retired_sessions=retired)
                def signer_pid():
                    deadline = time.monotonic() + 2
                    while time.monotonic() < deadline:
                        owned = owned_children()
                        rows = run(['ps', '-axo', 'pid=,command='], env)
                        matches = [int(line.split()[0]) for line in rows.splitlines() if line.strip() and int(line.split()[0]) in owned and ' verifier-fixture ' in line]
                        if len(matches) == 1:
                            return matches[0]
                        if len(matches) > 1:
                            break
                        time.sleep(0.02)
                    raise SystemExit('Did not identify exactly one signer for fault injection.')
                session_retirement_ms = []
                interrupted_started = time.monotonic()
                if failure in ('verifier', 'budget'):
                    for index in range(1 if failure == 'verifier' else budgets['verifier_replacements'] + 1):
                        killed = current_session()
                        if killed is None:
                            raise SystemExit('Verifier session missing before fault.')
                        if killed not in sessions:
                            sessions.append(killed)
                        retirement_started = time.monotonic()
                        os.kill(signer_pid(), signal.SIGKILL)
                        deadline = time.monotonic() + budgets['cleanup_ms'] / 1000
                        while time.monotonic() < deadline:
                            owned_children()
                            next_session = current_session()
                            if session_absent(killed) and (next_session is not None and next_session['group'] > 0 and next_session['id'] != killed['id'] or failure == 'budget' and (root / 'security/validation.unavailable').exists() and not (root / 'security/validation.replacing').exists() and next_session is None and int((root / 'security/validation.starts').read_text()) == budgets['verifier_replacements'] + 1):
                                break
                            time.sleep(0.02)
                        else:
                            raise SystemExit('Verifier loss did not prove/retire its process group, cache and scratch before replacement.')
                        session_retirement_ms.append((time.monotonic() - retirement_started) * 1000)
                    if failure == 'budget':
                        call('step', dict(advance=0), True)
                        facility = inspect()['verifier']
                        if facility != dict(cleanup_pending=False, max_sessions=4, sessions_started=4, unavailable=True):
                            raise SystemExit('Public facility quota/debt status differs from actual exhaustion.')
                        if inspect()['objective']['state'] != 'blocked' or current_session() is not None:
                            raise SystemExit('Verifier exhaustion did not block without a fifth session.')
                        stop_server()
                        start_server()
                        if current_session() is not None or int((root / 'security/validation.starts').read_text()) != budgets['verifier_replacements'] + 1:
                            raise SystemExit('Authority restart reset the verifier replacement budget.')
                elif failure == 'cancel':
                    call('cancel', {}, True)
                    if inspect()['objective']['state'] != 'cancelling':
                        raise SystemExit('Cancellation skipped owned process/cache debt.')
                else:
                    if failure == 'rotation':
                        # Freeze the actual Go invocation and its trusted lifetime/
                        # signing processes. Offline rotation then overlaps a paused
                        # native build; the old signer cannot publish in this window.
                        os.kill(compiler_pid, signal.SIGSTOP)
                        os.kill(interrupted_session['group'], signal.SIGSTOP)
                        frozen_supervisor = interrupted_session
                        os.kill(signer_pid(), signal.SIGSTOP)
                    server.kill()
                    wait_controller(server, 5)
                    server = None
                    if failure == 'rotation':
                        issuer = json.loads(Path(setup['credentials']['verifier']).read_text())['principal_id']
                        run([binary, 'rotate', '--root', str(root), '--principal', issuer], env)
                        rows = run(['ps', '-ww', '-axo', 'pid=,pgid=,state=,command='], env)
                        if not any(int(line.split()[1]) == interrupted_session['group'] and 'Z' not in line.split()[2] and ' build -trimpath ' in line for line in rows.splitlines() if line.strip()):
                            (Path(directory) / 'rotation-owned-processes.txt').write_text('group=' + str(interrupted_session['group']) + ' compiler=' + str(compiler_pid) + '\n' + '\n'.join(line for line in rows.splitlines() if line.strip() and (int(line.split()[0]) in interrupted_pids or int(line.split()[1]) == interrupted_session['group'])))
                            raise SystemExit('Issuer rotation did not overlap an actual live compiler.')
                        os.kill(interrupted_session['group'], signal.SIGCONT)
                        frozen_supervisor = None
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        remaining = {int(line.split()[0]) for line in run(['ps', '-axo', 'pid=,ppid='], env).splitlines() if line.strip()}
                        if not remaining & interrupted_pids:
                            break
                        time.sleep(0.02)
                    else:
                        raise SystemExit('Interrupted validation descendants remained after controller EOF.')
                    if delivery:
                        provider_message('alpha', 'inject', fault='drop-next')
                    start_server()
                    if readiness['authority']['incarnation'] == old_incarnation:
                        raise SystemExit('Validation restart reused its incarnation.')
                    if not session_absent(interrupted_session):
                        raise SystemExit('Authority recovery did not retire the interrupted cache/scratch.')
                interruption_cleanup_ms = (time.monotonic() - interrupted_started) * 1000
                if failure not in ('cancel', 'budget'):
                    interrupted_window = retired_interval()
                if failure in ('controller', 'verifier', 'rotation') and interruption_cleanup_ms > budgets['cleanup_ms']:
                    raise SystemExit('Interrupted verifier cleanup/replacement exceeded budget.')
                if failure in ('cancel', 'budget'):
                    if failure == 'budget':
                        call('cancel', {}, True)
                    deadline = time.monotonic() + budgets['cleanup_ms'] / 1000
                    while time.monotonic() < deadline:
                        owned_children()
                        current = current_session()
                        if current is not None and current not in sessions:
                            sessions.append(current)
                        state = inspect()
                        if state['objective']['state'] == 'cancelled':
                            break
                        call('step', dict(advance=0), True)
                        time.sleep(0.02)
                    else:
                        raise SystemExit('Compilation cancellation did not finish within cleanup budget.')
                    if inspect()['objective']['accepted_revision'] != initial or call('inspect', dict(id=None, kind='evidence', offset=0)) or any(not session_absent(session) for session in sessions) or current_session() is not None:
                        raise SystemExit('Cancelled compilation leaked proof/source/process/cache/scratch.')
                    cleanup_ms = (time.monotonic() - (interrupted_started if failure == 'cancel' else deadline - budgets['cleanup_ms'] / 1000)) * 1000
                    if cleanup_ms > budgets['cleanup_ms']:
                        raise SystemExit('Compilation cancellation exceeded cleanup budget.')
                    final_facility = inspect()['verifier']
                    interrupted_window = retired_interval()
                    final_work = inspect()
                    infrastructure = call('inspect', dict(id=None, kind='infrastructure', offset=0))
                    accounting = dict(spent=final_work['objective']['budget_spent'], reserved=final_work['objective']['budget_reserved'],
                                      limit=final_work['objective']['budget_limit'], logical_time=final_work['authority']['logical_time'])
                    stop_server()
                    resources, trace = finish_measurement()
                    return dict(resources=resources, resource_trace=trace, failure=failure, failed_composition=failed_composition,
                                fixture_profile='eight-builders/v1' if workload else 'legacy/v1',
                                builder_barrier=builder_barrier, agent_clients=agent_receipts, builder_candidates=candidates,
                                fixture_manifest=failed_job['manifest'], failed_composition_details=failed_job['composition'],
                                compiler_pid=compiler_pid, compiler_observed_ns=compiler_observed_ns,
                                actual_compiler_observed=True, cleanup_ms=cleanup_ms, final_state='cancelled',
                                starts=final_facility['sessions_started'], session_retirement_ms=session_retirement_ms,
                                final_accounting=accounting, operation_attempts=[dict(id=op['id'], attempts=op['attempts'], state=op['state'], reserved=op['reserved']) for op in infrastructure['operations']],
                                owned_resources_after_cleanup=0, owned_processes_after_cleanup=0, owned_caches_after_cleanup=0,
                                accepted_revision_unchanged=True, evidence_count=0, replacement_budget_survives_restart=failure == 'budget',
                                human_approval_events=0, qualification='native trusted fixture interruption with conservative CPU capacity bound; exact aborted CPU and complete M2 qualification separate')
            def wait_state(wanted):
                deadline = time.monotonic() + 90
                while time.monotonic() < deadline:
                    owned_children()
                    state = inspect()
                    if state['objective']['state'] == wanted:
                        return state
                    if state['objective']['state'] == 'blocked':
                        if state['objective']['block_reason'] == 'verifier-unavailable-or-cleanup-debt' and not any((root / ('security/' + name)).exists() for name in ('validation.failure', 'validation.unavailable')):
                            call('step', dict(advance=0), True)
                            continue
                        if (root / 'security/validation.unavailable').exists() and not (root / 'security/validation.failure').exists():
                            time.sleep(0.02)
                            continue
                        raise SystemExit('Validation worker blocked: ' + str(state['objective']))
                    if (root / 'security/validation.failure').exists():
                        time.sleep(0.02)
                        continue
                    time.sleep(0.1)
                raise SystemExit('Independent fixture validation timeout.')
            failed = wait_state('running')
            negative_observed_ns = time.monotonic_ns()
            repairs = [task for task in failed['tasks'] if task['checkpoint']['role'] == 'repair']
            if len(repairs) != 1 or repairs[0]['checkpoint']['context']['composition_id'] != failed_composition:
                raise SystemExit('Failed composition did not create bound repair.')
            if failed['objective']['accepted_revision'] != initial or failed['pending_operations'] != 0:
                raise SystemExit('Failed proof promoted source or effects.')
            if not repairs[0]['fixture_digest']:
                raise SystemExit('Repair has no authoritative fixture binding.')
            agent(repairs[0])
            repaired_task = next(task for task in inspect()['tasks'] if task['id'] == repairs[0]['id'])
            if repaired_task['fixture_digest'] != repairs[0]['fixture_digest']:
                raise SystemExit('Agent checkpoint changed authoritative repair binding.')
            binding_chunk = call('inspect', dict(id=repaired_task['fixture_digest'], kind='blob', offset=0))
            import base64
            binding = json.loads(base64.b64decode(binding_chunk['bytes_b64']))
            if binding['composition_id'] != failed_composition or binding['schema'] != 'codevium.repair-binding/v1':
                raise SystemExit('Authoritative repair binding lost failed composition.')
            call('step', dict(advance=0), True)
            repair_job = call('inspect', dict(id=None, kind='validation', offset=0))
            repair_ready_ns = time.monotonic_ns()
            accepted = wait_state('deploying')
            promotion_observed_ns = time.monotonic_ns()
            if accepted['objective']['accepted_revision'] == initial or accepted['pending_operations'] != 1 or accepted['objective']['budget_reserved'] != 1:
                raise SystemExit('Independent proof did not atomically promote/reserve/create intent.')
            infrastructure = call('inspect', dict(id=None, kind='infrastructure', offset=0))
            # Inspection is cached state; only actual inventory is used in planning.
            if infrastructure['bindings']:
                raise SystemExit('Evidence acceptance dispatched an external effect.')
            if qualification:
                # Fault injection is offline owner administration. Providers
                # retain their flock while serving; never bypass that boundary.
                stop_server()
                provider_message('alpha', 'inject', fault=qualification['lost_reply_fault'])
                start_server()
            call('step', dict(advance=0), True)
            if delivery:
                infrastructure = call('inspect', dict(id=None, kind='infrastructure', offset=0))
                unknown = [op for op in infrastructure['operations'] if op['state'] == 'unknown']
                if len(unknown) != 1 or any(op['reserved'] for op in infrastructure['operations'] if op['state'] != 'unknown'):
                    raise SystemExit('Lost provider reply did not retain exactly one unknown effect/reservation.')
                lost = unknown[0]
                operation_ids_before_recovery = {op['id'] for op in infrastructure['operations']}
                stale = dict(schema='codevium.commands/v1', request_id=uuid.uuid4().hex,
                             objective_id=setup['objective_id'], task_id=None, action='step',
                             incarnation=readiness['authority']['incarnation'], expected_version=inspect()['objective']['version'],
                             worker_epoch=0, base_revision=accepted['objective']['accepted_revision'],
                             expires_unix=int(time.time()) + 60, payload=dict(advance=0))
                stop_server(kill=True)
                reconciliation_started = time.monotonic()
                start_server()
                recovered = call('inspect', dict(id=None, kind='infrastructure', offset=0))
                recovery_ms = (time.monotonic() - reconciliation_started) * 1000
                reconciled = [op for op in recovered['operations'] if op['id'] == lost['id']]
                if recovery_ms > budgets['unknown_reconciliation_ms'] or len(recovered['bindings']) != 1 or {op['id'] for op in recovered['operations']} != operation_ids_before_recovery or len(reconciled) != 1 or reconciled[0]['attempts'] != 1 or reconciled[0]['state'] != 'reconciled':
                    raise SystemExit('Lost-effect recovery failed identity/accounting/time gate.')
                path = Path(directory) / 'stale.json'
                path.write_text(json.dumps(stale))
                rejected = subprocess.run([binary, 'command', '--endpoint', readiness['endpoint'],
                                           '--credential', setup['credentials']['controller'], '--request', str(path)],
                                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=5)
                if rejected.returncode == 0 or 'authority-changed' not in rejected.stdout + rejected.stderr:
                    raise SystemExit('Old-incarnation step survived control replacement.')
                delivery_results.update(unknown_reconciliation_ms=recovery_ms, lost_operation_id=lost['id'],
                                        recovered_resource_id=recovered['bindings'][0]['resource']['id'],
                                        accepted_stale_effects=0)
            call('step', dict(advance=0), True)
            infrastructure = call('inspect', dict(id=None, kind='infrastructure', offset=0))
            if len(infrastructure['bindings']) != 2:
                raise SystemExit('Accepted intent did not advance the two-provider frontier.')
            artifacts = {binding['resource']['parameters']['artifact'] for binding in infrastructure['bindings']}
            if len(artifacts) != 1:
                raise SystemExit('Deployment subjects disagree.')
            artifact = artifacts.pop()
            import base64
            evidence = call('inspect', dict(id=None, kind='evidence', offset=0))
            predicates = [json.loads(base64.b64decode(record['envelope']['payload'])) for record in evidence]
            passes = [predicate for predicate in predicates if predicate['passed']]
            failures = [predicate for predicate in predicates if not predicate['passed']]
            if len(passes) != 1 or len(failures) != 1 or passes[0]['composition_id'] != repair_job['composition_id'] or failures[0]['composition_id'] != failed_composition:
                raise SystemExit('Stored evidence does not bind the failed/repaired compositions.')
            predicate = passes[0]
            accepted_source = call('inspect', dict(id=accepted['objective']['accepted_revision'], kind='revision', offset=0))
            if (accepted_source['revision']['parent_id'] != initial or
                    accepted_source['revision']['tree_id'] != repair_job['composition']['tree_id'] or
                    accepted_source['revision']['dependencies']['revisions'] != repair_job['composition']['members']):
                raise SystemExit('Observed promotion lost its exact accepted parent/tree/causal members.')
            if 'blobs' in repair_job or 'blobs' in failed_job:
                raise SystemExit('Validation inspection still embeds source bytes.')
            source_bytes, source_chunks = {}, 0
            for entry in repair_job['tree']:
                if entry['blob'] in source_bytes:
                    continue
                blob_id = entry['blob']
                data, total = bytearray(), None
                while total is None or len(data) < total:
                    chunk = call('inspect', dict(id=blob_id, kind='blob', offset=len(data)))
                    part = base64.b64decode(chunk['bytes_b64'], validate=True)
                    if (chunk['blob_id'] != blob_id or chunk['offset'] != len(data) or
                            not 0 <= chunk['total_bytes'] <= 65536 or
                            total is not None and total != chunk['total_bytes'] or
                            len(part) != min(32768, chunk['total_bytes'] - len(data))):
                        raise SystemExit('Source transfer changed identity, offset, size or total.')
                    total = chunk['total_bytes']
                    data.extend(part)
                    source_chunks += 1
                if hashlib.sha256(b'codevium/blob/v1\x00' + data).hexdigest() != blob_id:
                    raise SystemExit('Source transfer changed immutable bytes.')
                source_bytes[blob_id] = data
            promotion = runpy.run_path(str(ROOT / 'tools/governed-throughput.py'))['promotion_measurement'](
                dict(started_ns=promotion_started_ns, negative_observed_ns=negative_observed_ns,
                     repair_ready_ns=repair_ready_ns, promoted_observed_ns=promotion_observed_ns),
                initial, accepted['objective']['accepted_revision'], repair_job['composition_id'], predicates,
                dict(builders=len(initial_tasks), source_files=len(repair_job['tree']),
                     max_source_file_bytes=max(map(len, source_bytes.values()))),
                budgets['accepted_changes_per_second_min'])
            if workload and (len(source_bytes) != 50 or any(len(data) != 65536 for data in source_bytes.values()) or
                             len(repair_job['tree']) != 50 or len(repair_job['manifest']['required']) != 8):
                raise SystemExit('Governed profile did not transfer fifty complete maximum-size files and eight requirements.')
            if failure == 'rotation' and (predicate['issuer_epoch'] != 2 or predicate['trust_epoch'] <= failed_job['trust_epoch']):
                raise SystemExit('In-flight rotation reused the old issuer/trust inputs.')
            if delivery and (predicate['issuer_epoch'] != 2 or failures[0]['issuer_epoch'] != 2):
                raise SystemExit('Native verifier did not sign under the rotated issuer epoch.')
            if predicate['artifact_sha256'] != artifact or predicate['artifact_sha256'] == failures[0]['artifact_sha256']:
                raise SystemExit('Deployment is not the fresh accepted artifact.')
            output = bytearray()
            while True:
                chunk = call('inspect', dict(id=predicate['artifact_blob'], kind='blob', offset=len(output)))
                output.extend(base64.b64decode(chunk['bytes_b64']))
                if len(output) == chunk['total_bytes']:
                    break
            if hashlib.sha256(output).hexdigest() != artifact or hashlib.sha256(b'codevium/blob/v1\x00' + output).hexdigest() != predicate['artifact_blob']:
                raise SystemExit('Actual artifact bytes differ from accepted evidence.')
            if delivery:
                call('step', dict(advance=0), True)
                if inspect()['objective']['state'] != 'observing':
                    raise SystemExit('Converged delivery did not enter observation.')
                observed = call('inspect', dict(id=None, kind='release', offset=0))
                if len(observed) != 1 or observed[0]['subject']['artifact'] != artifact:
                    raise SystemExit('Release observation lost exact accepted subject.')
                stop_server()
                backup_started = time.monotonic()
                backup = json.loads(run([binary, 'backup-authority', '--root', str(root)], env))['backup_path']
                prior_root = root
                root = Path(directory) / 'restored'
                run([binary, 'restore-authority', '--root', str(root), '--backup', backup,
                     '--current-security', str(prior_root / 'security')], env)
                restore_ms = (time.monotonic() - backup_started) * 1000
                if restore_ms > budgets['restore_ms']:
                    raise SystemExit('Accepted release backup/restore exceeded budget: ' + str(restore_ms))
                start_server()
                restored = call('inspect', dict(id=None, kind='release', offset=0))
                if restored != observed or inspect()['objective']['accepted_revision'] != accepted['objective']['accepted_revision']:
                    raise SystemExit('Restore changed release/source identity.')
                stop_server()
                drift_adapter = qualification['drift_adapter'] if qualification else 'alpha'
                live = provider_message(drift_adapter, 'inventory')['snapshot']['view']['resources']
                if len(live) != 1:
                    raise SystemExit('Ambiguous create did not leave exactly one resource.')
                drifted = dict(live[0], parameters=dict(live[0]['parameters'], artifact='0' * 64, size=qualification['drift_size'] if qualification else 2))
                provider_message(drift_adapter, 'fixture-observation', resource=drifted)
                start_server()
                call('step', dict(advance=0), True)
                if len(call('inspect', dict(id=None, kind='release', offset=0))) != 1:
                    raise SystemExit('Drift repair claimed health before a fresh observation.')
                call('step', dict(advance=0), True)
                healthy = call('inspect', dict(id=None, kind='release', offset=0))
                if len(healthy) != 2 or healthy[1]['phase'] != 'release-healthy':
                    raise SystemExit('Repaired delivery was not independently observed healthy.')
                repaired = healthy[1]['plan']['observations'][0 if drift_adapter == 'alpha' else 1]['resources']
                if len(repaired) != 1 or repaired[0]['id'] != live[0]['id'] or repaired[0]['parameters'] != live[0]['parameters']:
                    raise SystemExit('Drift repair lost identity or exact accepted artifact/configuration.')
                cleanup_started = time.monotonic()
            else:
                call('cancel', {}, True)
            for _ in range(6):
                state = inspect()
                if state['objective']['state'] == ('complete' if delivery else 'cancelled'):
                    break
                call('step', dict(advance=0), True)
            infrastructure = call('inspect', dict(id=None, kind='infrastructure', offset=0))
            if inspect()['objective']['state'] != ('complete' if delivery else 'cancelled') or infrastructure['bindings']:
                raise SystemExit('Fixture owned resource cleanup incomplete.')
            if delivery:
                release = call('inspect', dict(id=None, kind='release', offset=0))
                if len(release) != 3 or release[2]['phase'] != 'release-complete' or any(record['subject'] != release[0]['subject'] for record in release):
                    raise SystemExit('Completed release lost observation lineage.')
            owned_children()
            if measurement:
                final_work = inspect()
                delivery_results['final_accounting'] = dict(
                    spent=final_work['objective']['budget_spent'], reserved=final_work['objective']['budget_reserved'],
                    limit=final_work['objective']['budget_limit'], logical_time=final_work['authority']['logical_time'])
                delivery_results['operation_attempts'] = [dict(id=op['id'], attempts=op['attempts'], state=op['state'], reserved=op['reserved'])
                                                         for op in infrastructure['operations']]
            server.terminate()
            wait_controller(server, 10)
            if server.returncode:
                raise SystemExit('Validation authority shutdown failed.')
            server = None
            remaining = {int(line.split()[0]) for line in run(['ps', '-axo', 'pid=,ppid='], env).splitlines() if line.strip()}
            if remaining & child_pids:
                raise SystemExit('Validation worker/provider descendants remain after shutdown.')
            if delivery:
                inventories = [provider_message(adapter, 'inventory')['snapshot']['view'] for adapter in ('alpha', 'beta')]
                cleanup_ms = (time.monotonic() - cleanup_started) * 1000
                if cleanup_ms > budgets['cleanup_ms'] or any(view['resources'] for view in inventories):
                    raise SystemExit('Release cleanup failed owned absence/time gate.')
                run([binary, 'verify', '--root', str(root)], env)
                delivery_results.update(backup_restore_ms=restore_ms, cleanup_ms=cleanup_ms,
                                        issuer_rotated_before_validation=True, old_issuer_rejected=True,
                                        release_observations=release, final_provider_inventory=inventories,
                                        schedule=['verifier rotation and old credential rejection', 'three agent proposals', 'complete compiler wait accounting' if qualification else 'controller SIGKILL during Go compilation',
                                                  'independent conflict and bound repair', 'atomic artifact/source acceptance',
                                                  'durable provider mutation with dropped reply', 'controller SIGKILL before reconciliation',
                                                  'fresh fence, same-operation recovery, old-incarnation rejection',
                                                  'dependent provider delivery', 'fresh release observation', 'accepted-state backup/restore',
                                                  'artifact/configuration drift injection', 'fresh plan repair and health observation',
                                                  'reverse retirement, fresh owned absence, terminal completion'])
            resources, trace = finish_measurement()
            return dict(resources=resources, resource_trace=trace, promotion=promotion, qualification_schedule=qualification,
                        fixture_profile='eight-builders/v1' if workload else 'legacy/v1',
                        builder_barrier=builder_barrier, agent_clients=agent_receipts, builder_candidates=candidates,
                        source_transfer=dict(metadata_only=True, unique_blobs=len(source_bytes), chunks=source_chunks,
                                             total_bytes=sum(map(len, source_bytes.values())), full_digests_verified=True),
                        compiler_pid=compiler_pid, compiler_observed_ns=compiler_observed_ns,
                        actual_tls=True, actual_go_http_build=True, independent_composition_failure=True,
                        killed_during_actual_compiler=qualification is None, interruption=failure, interruption_cleanup_ms=interruption_cleanup_ms,
                        interrupted_descendants_after_cleanup=0, interrupted_caches_after_cleanup=0,
                        issuer_rotated_while_compiler_alive=failure == 'rotation',
                        compiler_paused_during_offline_rotation=failure == 'rotation', session_retirement_ms=session_retirement_ms,
                        failed_composition=failed_composition, repair_composition=repair_job['composition_id'],
                        accepted_revision=accepted['objective']['accepted_revision'], artifact_sha256=artifact, artifact_blob=predicate['artifact_blob'], artifact_bytes=len(output),
                        accepted_composition=repair_job['composition'], failed_composition_details=failed_job['composition'],
                        fixture_manifest=repair_job['manifest'], exported_evidence=evidence,
                        oracle_id=predicate['oracle_id'], manifest_id=predicate['manifest_id'],
                        tool_id=predicate['tool_id'], evidence_ids=[record['id'] for record in evidence],
                        atomic_source_evidence_reservation_intent=True, provider_frontiers=2,
                        final_state='complete' if delivery else 'cancelled', owned_resources_after_cleanup=0, owned_processes_after_cleanup=0,
                        delivery=delivery_results, human_approval_events=0,
                        qualification='single native lifecycle capability result; complete M2 qualification reported separately')
        finally:
            for process in agent_processes:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=5)
            if frozen_supervisor is not None:
                # Release only the exact stopped fixture we created. The leader
                # handles EOF; never kill a persisted/reused group from recovery.
                process = subprocess.run(['ps', '-p', str(frozen_supervisor['group']), '-o', 'command='],
                                         capture_output=True, text=True)
                if ' verifier-supervisor ' in process.stdout and frozen_supervisor['id'] in process.stdout:
                    os.kill(frozen_supervisor['group'], signal.SIGCONT)
            if server is not None:
                server.terminate()
                try:
                    wait_controller(server, 10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    wait_controller(server, 5)
            if measurement:
                measurement.abort()


def qualification_schedule(seed, repetition, builders=8):
    import random
    rng = random.Random(seed * 1000 + repetition)
    return dict(seed=seed, repetition=repetition, agent_order=rng.sample(range(builders), builders),
                lost_reply_fault=rng.choice(['drop-next', 'exit-after-effect']),
                drift_adapter=rng.choice(['alpha', 'beta']), drift_size=rng.choice([2, 3, 4]))


def metric_failures(metrics, budgets):
    import math
    gates = [('sampling', metrics['max_sample_gap_ms'], 50),
             ('terminal visibility/retirement', metrics['max_terminal_visibility_gap_ms'], budgets['cleanup_ms']),
             ('control RSS', metrics['control_rss_bytes'], budgets['control_rss_bytes']),
             ('trusted executor RSS', metrics['trusted_executor_rss_bytes'], budgets['trusted_build_rss_bytes']),
             ('control CPU upper bound', metrics['control_cpu_seconds_upper_bound'], budgets['control_cpu_seconds_max']),
             ('trusted build CPU upper bound', metrics['trusted_build_cpu_seconds_upper_bound'], budgets['trusted_build_cpu_seconds_max']),
             ('managed state', metrics['managed_peak_bytes'], budgets['managed_state_bytes']),
             ('scenario excluding actual compiler spans', metrics['scenario_ms_excluding_build'], budgets['scenario_ms_excluding_build'])]
    gates.extend(('compiler wait', row['elapsed_ns'] / 1e6, budgets['trusted_build_ms']) for row in metrics['build_waits'])
    gates.extend(('compiler wait maximum RSS', row['max_rss_bytes'], budgets['trusted_build_rss_bytes']) for row in metrics['build_waits'])
    failures = [name + ' outside budget: ' + str(value) + ' (max ' + str(limit) + ')' for name, value, limit in gates if not math.isfinite(value) or value < 0 or value > limit]
    if any(metrics[key] <= 0 for key in ('control_rss_bytes', 'trusted_executor_rss_bytes', 'managed_peak_bytes')):
        failures.append('missing native resource measurements')
    return failures


def resource_failures(result, budgets):
    metrics = result['resources']
    failures = metric_failures(metrics, budgets)
    if {row['composition'] for row in metrics['build_waits']} != {result['failed_composition'], result['repair_composition']}:
        failures.append('compiler wait receipts do not bind both exact compositions')
    if len(metrics['build_waits']) > budgets['build_usage_records']:
        failures.append('compiler accounting receipt limit exceeded')
    if result['final_state'] != 'complete' or result['human_approval_events'] or result['owned_resources_after_cleanup'] or metrics['owned_processes_after_cleanup'] or metrics['owned_build_caches_after_cleanup']:
        failures.append('terminal outcome or owned cleanup contract failed')
    accounting = result['delivery']['final_accounting']
    operations = result['delivery']['operation_attempts']
    if accounting['reserved'] or accounting['spent'] > budgets['mutating_operations'] or len(operations) > budgets['mutating_operations'] or any(op['attempts'] > budgets['attempts_per_operation'] or op['reserved'] for op in operations):
        failures.append('persistent attempts/reservation/budget contract failed')
    return failures


def interrupted_failures(result, budgets):
    metrics = result['resources']
    failures = metric_failures(metrics, budgets)
    window = metrics['interrupted_window']
    if not window or (window['retired_ns']-window['started_ns'])/1e6 > budgets['trusted_build_ms']:
        failures.append('interrupted build interval missing or exceeds compiler bound')
    if (not window or type(result['compiler_pid']) is not int or result['compiler_pid'] <= 0 or
            type(result['compiler_observed_ns']) is not int or
            not window['started_ns'] <= result['compiler_observed_ns'] <= window['retired_ns']):
        failures.append('actual compiler observation is outside interrupted capacity interval')
    known = {result['failed_composition']}
    if 'repair_composition' in result:
        known.add(result['repair_composition'])
        if len([row for row in metrics['build_waits'] if row['exit_code'] == 0]) != 2 or {row['composition'] for row in metrics['build_waits'] if row['exit_code'] == 0} != known:
            failures.append('resumed compiler waits do not bind negative and repaired compositions')
    elif not result['accepted_revision_unchanged'] or result['evidence_count']:
        failures.append('cancelled/exhausted build advanced source or proof')
    if any(row['composition'] not in known for row in metrics['build_waits']) or len(metrics['build_waits']) > budgets['build_usage_records']:
        failures.append('foreign or over-capacity compiler accounting')
    if (result['final_state'] not in ('complete', 'cancelled') or result['human_approval_events'] or
            result['owned_resources_after_cleanup'] or result['owned_processes_after_cleanup'] or
            metrics['owned_processes_after_cleanup'] or metrics['owned_build_caches_after_cleanup']):
        failures.append('interrupted terminal cleanup contract failed')
    accounting = result.get('final_accounting', result.get('delivery', {}).get('final_accounting'))
    operations = result.get('operation_attempts', result.get('delivery', {}).get('operation_attempts'))
    if not accounting or operations is None or accounting['reserved'] or accounting['spent'] > budgets['mutating_operations'] or len(operations) > budgets['mutating_operations'] or any(op['attempts'] > budgets['attempts_per_operation'] or op['reserved'] for op in operations):
        failures.append('interrupted persistent accounting contract failed')
    return failures


def write_qualification(path, report):
    metadata = {key: value for key, value in report.items() if key != 'runs'}
    body = json.dumps(metadata, indent=2)[:-2] + ',\n  "runs": [\n'
    body += ',\n'.join('    ' + json.dumps(row, separators=(',', ':')) for row in report['runs'])
    fd, temporary = tempfile.mkstemp(prefix='native-report-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as output:
            output.write(body + '\n  ]\n}\n')
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


def prepare_native_observer(env):
    sampler = str(ROOT / '.tools/native-sampler')
    profile = json.loads(PINS.read_text())['profile']
    run([profile['cc'], '-std=c11', '-D_DARWIN_C_SOURCE', '-Wall', '-Wextra', '-Werror',
         str(ROOT / 'tools/native-resource/sampler.c'), '-o', sampler], env)
    return run([sampler, '--self-test'], env).strip()


def exercise_interrupted_qualification(binary, env, before, record, host_power, native_probe):
    import uuid
    import math
    budgets = json.loads((ROOT / 'docs/milestones/M2-local-kernel/budgets.json').read_text())
    report = dict(schema='codevium.interrupted-scenarios/v1', candidate=run(['git', 'rev-parse', 'HEAD'], env).strip(),
                  input_sha256=before, platform=platform.platform(), native_probe=native_probe,
                  measurement_decision='docs/adr/0009-interrupted-build-resource-accounting.md', host_power=host_power,
                  runs=[], all_runs_passed=False,
                  limits='Fixed trusted Go/synthetic interruption schedules. CPU is a conservative full-host capacity bound plus wait receipts, not exact aborted CPU. RSS is sampled aggregate. Governed throughput remains open; failure coverage is independently audited.')
    report['unresolved_prior_same_input_failure'] = any(
        prior['input_sha256'] == before and (prior.get('unresolved_prior_same_input_failure', False) or any(row['failures'] for row in prior['runs']))
        for prior in (json.loads(p.read_text()) for p in (ROOT / '.tools').glob('interrupted-progress-*.json')))
    progress = ROOT / ('.tools/interrupted-progress-' + uuid.uuid4().hex + '.json')
    write_qualification(progress, report)
    cases = [('controller', {}), ('delivery-controller', dict(delivery=True))]
    cases += [(name, dict(failure=name)) for name in ('verifier', 'cancel', 'rotation', 'budget')]
    for name, options in cases:
        report['active_schedule'] = name
        write_qualification(progress, report)
        row = dict(schedule=name, result=None, failures=[])
        try:
            row['result'] = exercise_validation(binary, env, workload=True, **options)
            row['failures'] = interrupted_failures(row['result'], budgets)
        except (Exception, SystemExit) as error:
            row['failures'] = [str(error)[:4096]]
        report['runs'].append(row)
        del report['active_schedule']
        write_qualification(progress, report)
        print('Interrupted qualification ' + name + ': ' + ('PASS' if not row['failures'] else 'FAIL ' + '; '.join(row['failures'])), flush=True)
    report['all_runs_passed'] = all(not row['failures'] for row in report['runs']) and inputs() == before
    path = ROOT / ('docs/implementation/interrupted-scenarios.json' if record else '.tools/interrupted-scenarios.json')
    if path.exists():
        prior = json.loads(path.read_text())
        if not prior['all_runs_passed']:
            directory = ROOT / ('docs/implementation/native-scenario-failures' if record else '.tools')
            directory.mkdir(parents=True, exist_ok=True)
            archive = directory / ('failed-interrupted-' + hashlib.sha256(path.read_bytes()).hexdigest()[:16] + '.json')
            if not archive.exists():
                archive.write_bytes(path.read_bytes())
        if prior['input_sha256'] == before and (not prior['all_runs_passed'] or prior.get('unresolved_prior_same_input_failure', False)):
            report['unresolved_prior_same_input_failure'] = True
    write_qualification(path, report)
    write_qualification(progress, report)
    if report['unresolved_prior_same_input_failure']:
        print('Qualification history remains unresolved; current attempt is reported independently: ' + str(path), flush=True)
    if not report['all_runs_passed']:
        raise SystemExit('Interrupted qualification failed; all six results retained at ' + str(path))
    def distribution(key):
        values = sorted(row['result']['resources'][key] for row in report['runs'])
        return dict(count=len(values), p50=values[math.ceil(len(values)*.5)-1],
                    p95=values[math.ceil(len(values)*.95)-1], max=values[-1])
    summary = dict(runs=len(cases), all_runs_passed=True, unresolved_prior_same_input_failure=report['unresolved_prior_same_input_failure'], report_path=str(path.relative_to(ROOT)),
                   report_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), exact_aborted_cpu_qualified=False,
                   metrics={key: distribution(key) for key in
                            ('trusted_build_cpu_seconds_upper_bound', 'control_cpu_seconds_upper_bound', 'control_rss_bytes',
                             'trusted_executor_rss_bytes', 'managed_peak_bytes', 'scenario_ms_excluding_build', 'max_sample_gap_ms')})
    results = {}
    for row in report['runs']:
        result = dict(row['result'])
        del result['resource_trace']
        results[row['schedule']] = result
    return results, summary


def exercise_qualification(binary, env, before, record=False, host_power=None, native_probe=None):
    import math
    budgets = json.loads((ROOT / 'docs/milestones/M2-local-kernel/budgets.json').read_text())
    native_probe = native_probe or prepare_native_observer(env)
    report = dict(schema='codevium.native-scenarios/v1', candidate=run(['git', 'rev-parse', 'HEAD'], env).strip(),
                  input_sha256=before, platform=platform.platform(), native_probe=native_probe,
                  measurement_decision='docs/adr/0008-native-sampling-and-terminal-accounting.md',
                  host_power=host_power,
                  online_cpus=os.cpu_count(), runs=[], all_runs_passed=False,
                  limits='Fixed trusted Go/synthetic lifecycle and resource qualification; governed acceptance throughput remains unqualified. RSS is native sampled aggregate, not a hard peak guarantee. Control CPU uses conservative image/counter segments plus full-online-CPU bounds for counter transitions and exit tails. Compiler waits include reaped descendants. Abort-time compiler CPU from interruption-only component cases is not qualified by these normal-wait scenarios.')
    import uuid
    progress = ROOT / ('.tools/native-progress-' + uuid.uuid4().hex + '.json')
    report['unresolved_prior_same_input_failure'] = any(
        prior['input_sha256'] == before and (prior.get('unresolved_prior_same_input_failure', False) or any(row['failures'] for row in prior['runs']))
        for prior in (json.loads(p.read_text()) for p in (ROOT / '.tools').glob('native-progress-*.json')))
    write_qualification(progress, report)
    for seed in budgets['seeds']:
        for repetition in range(budgets['repetitions_per_seed']):
            schedule = qualification_schedule(seed, repetition)
            report['active_schedule'] = schedule
            write_qualification(progress, report)
            row = dict(schedule=schedule, result=None, failures=[])
            try:
                row['result'] = exercise_validation(binary, env, delivery=True, qualification=schedule, workload=True)
                row['failures'] = resource_failures(row['result'], budgets)
            except (Exception, SystemExit) as error:
                row['failures'] = [str(error)[:4096]]
            report['runs'].append(row)
            del report['active_schedule']
            write_qualification(progress, report)
            print('Native qualification seed=' + str(seed) + ' repetition=' + str(repetition) +
                  ': ' + ('PASS' if not row['failures'] else 'FAIL ' + '; '.join(row['failures'])), flush=True)
    report['all_runs_passed'] = len(report['runs']) == 30 and all(not row['failures'] for row in report['runs'])
    if inputs() != before:
        report['all_runs_passed'] = False
        report['input_change_failure'] = True
    path = ROOT / ('docs/implementation/native-scenarios.json' if record else '.tools/native-scenarios.json')
    if path.exists():
        prior = json.loads(path.read_text())
        if not prior['all_runs_passed']:
            archive_dir = ROOT / ('docs/implementation/native-scenario-failures' if record else '.tools')
            archive_dir.mkdir(parents=True, exist_ok=True)
            archive = archive_dir / ('failed-qualification-' + hashlib.sha256(path.read_bytes()).hexdigest()[:16] + '.json')
            if not archive.exists():
                archive.write_bytes(path.read_bytes())
        if prior['input_sha256'] == before and (not prior['all_runs_passed'] or prior.get('unresolved_prior_same_input_failure', False)):
            report['unresolved_prior_same_input_failure'] = True
    write_qualification(path, report)
    write_qualification(progress, report)
    if report['unresolved_prior_same_input_failure']:
        print('Qualification history remains unresolved; current attempt is reported independently: ' + str(path), flush=True)
    if not report['all_runs_passed']:
        raise SystemExit('Native qualification failed; all 30 results retained at ' + str(path))
    def distribution(key):
        values = sorted(row['result']['resources'][key] for row in report['runs'])
        return dict(count=len(values), p50=values[math.ceil(len(values)*.5)-1],
                    p95=values[math.ceil(len(values)*.95)-1], max=values[-1])
    return dict(runs=30, seeds=budgets['seeds'], repetitions_per_seed=budgets['repetitions_per_seed'],
                all_runs_passed=True, unresolved_prior_same_input_failure=report['unresolved_prior_same_input_failure'], report_path=str(path.relative_to(ROOT)),
                report_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                metrics={key: distribution(key) for key in ('control_rss_bytes', 'trusted_executor_rss_bytes',
                    'control_cpu_seconds_upper_bound', 'trusted_build_user_seconds', 'trusted_build_system_seconds',
                    'managed_peak_bytes', 'trusted_build_ms', 'scenario_ms_excluding_build', 'max_sample_gap_ms', 'max_terminal_visibility_gap_ms')},
                governing_acceptance_throughput_qualified=False)


def main(host_power):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--explore', action='store_true')
    args = parser.parse_args()
    if args.record and args.explore:
        parser.error('choose record or explore')
    before = inputs()
    if args.record:
        changed = run(['git', 'status', '--porcelain', '--', *before], os.environ)
        if changed:
            raise SystemExit('Commit executable inputs before recording product evidence.\n' + changed)
    if not args.explore:
        review = json.loads(SECURITY.read_text())
        if review['input_sha256'] != before:
            raise SystemExit('Security review inputs differ; scan implemented runtime first.')
    if not args.record and not args.explore:
        admitted = json.loads(REPORT.read_text())
        if admitted['input_sha256'] != before:
            raise SystemExit('Product evidence differs; record the exact clean candidate.')
        admitted_matrices = []
        for name in ('compiled_qualification', 'compiled_interrupted_qualification'):
            native_path = ROOT / admitted[name]['report_path']
            native = json.loads(native_path.read_text())
            if not native['all_runs_passed'] or native['input_sha256'] != before or hashlib.sha256(native_path.read_bytes()).hexdigest() != admitted[name]['report_sha256']:
                raise SystemExit('Native scenario evidence is missing, failed or differs from its bound report.')
            admitted_matrices.append(native)
        recorded_audit = runpy.run_path(str(ROOT / 'tools/qualification-audit.py'))['audit'](admitted, *admitted_matrices)
        if recorded_audit != admitted.get('m2_qualification'):
            raise SystemExit('Recorded M2 audit differs from its executable catalog/evidence.')
    env = environment()
    go = str(ROOT / '.tools/go/bin/go')
    pins = json.loads(PINS.read_text())
    profile = pins['profile']
    actual_go = run([go, 'version'], env).strip()
    if (platform.system(), platform.machine()) != ('Darwin', 'arm64') or not actual_go.startswith('go version go' + (ROOT / '.go-version').read_text().strip() + ' '):
        raise SystemExit('Native product lane requires admitted macOS ARM64 host and pinned Go compiler.')
    if (ROOT / 'internal/store/schema.sql').read_bytes() != (ROOT / 'docs/milestones/M2-local-kernel/schema.sql').read_bytes():
        raise SystemExit('Embedded DDL differs from the admitted schema.')
    if run([profile['cc'], '--version'], env).splitlines()[0] != profile['compiler_first_line'] or run(['xcrun', '--show-sdk-version'], env).strip() != profile['sdk']:
        raise SystemExit('Native compiler/SDK differs from admitted profile.')
    files = [str(p) for name in ('cmd', 'internal', 'tools/kernel-workload') for p in (ROOT / name).rglob('*.go')]
    if run([str(ROOT / '.tools/go/bin/gofmt'), '-l', *files], env).strip():
        raise SystemExit('Product Go formatting differs.')
    run([go, 'mod', 'verify'], env)
    run([go, 'vet', './...'], env)
    staticcheck = str(ROOT / '.tools/admission-bin/staticcheck')
    if run([staticcheck, '-version'], env).strip() != 'staticcheck 2026.2.2 (0.8.2)':
        raise SystemExit('Unexpected Staticcheck version.')
    analysis = pins['staticcheck']
    expected = '\tmod\t' + analysis['module'] + '\t' + analysis['version'] + '\t' + analysis['sum']
    if expected not in run([go, 'version', '-m', staticcheck], env).splitlines():
        raise SystemExit('Staticcheck module integrity differs.')
    run([staticcheck, './...'], env)
    raw = run([go, 'test', '-count=1', '-race', '-json', './...'], env)
    records = [json.loads(line) for line in raw.splitlines()]
    passed = [r['Package'] + ':' + r['Test'] for r in records if r.get('Action') == 'pass' and 'Test' in r]
    packages = [r['Package'] for r in records if r.get('Action') == 'pass' and 'Test' not in r]
    binary = str(ROOT / '.tools/codevium')
    run([go, 'build', '-trimpath', '-buildvcs=false', '-o', binary, './cmd/codevium'], env)
    cli_commands = exercise_cli(binary, env)
    authority = exercise_authority(binary, env)
    workload = exercise_workload(binary, env)
    infrastructure = exercise_infrastructure(binary, env)
    native_probe = prepare_native_observer(env)
    legacy_validation = exercise_validation(binary, env)
    interrupted_results, interrupted_qualification = exercise_interrupted_qualification(binary, env, before, args.record, host_power, native_probe)
    validation, delivery = interrupted_results['controller'], interrupted_results['delivery-controller']
    interruptions = [interrupted_results[name] for name in ('verifier', 'cancel', 'rotation', 'budget')]
    qualification = exercise_qualification(binary, env, before, args.record, host_power, native_probe)
    for package, target in (('./internal/source', 'FuzzCanonicalTree'), ('./internal/source', 'FuzzSymlinkBoundary'), ('./internal/wire', 'FuzzCommandEnvelope')):
        run([go, 'test', package, '-run=^$', '-fuzz=^' + target + '$', '-fuzztime=5s', '-parallel=2'], env)
    if inputs() != before:
        raise SystemExit('Product inputs changed while executing; repeat checks.')
    report = {'candidate': run(['git', 'rev-parse', 'HEAD'], env).strip(),
              'host_power': host_power,
              'input_sha256': before, 'go': actual_go,
              'os': platform.platform(), 'kernel': platform.release(), 'umask': run(['/bin/sh', '-c', 'umask'], env).strip(), 'compiler': run([profile['cc'], '--version'], env).splitlines()[0],
              'sdk': run(['xcrun', '--show-sdk-version'], env).strip(),
              'driver': 'github.com/mattn/go-sqlite3 v1.14.52; bundled SQLite 3.53.4',
              'tags': profile['tags'], 'compiled_cli_commands': cli_commands, 'compiled_authority': authority, 'compiled_workload': workload, 'compiled_infrastructure': infrastructure, 'compiled_validation': validation, 'compiled_legacy_validation': legacy_validation, 'compiled_delivery': delivery, 'compiled_interruptions': interruptions, 'compiled_interrupted_qualification': interrupted_qualification, 'compiled_qualification': qualification,
              'binary_sha256': hashlib.sha256(Path(binary).read_bytes()).hexdigest(), 'race_packages': packages, 'passed_tests_including_subtests_and_fuzz_seeds': passed,
              'commands': ['gofmt -l', 'go mod verify', 'go vet ./...', 'staticcheck ./...',
                           'go test -count=1 -race -json ./...', 'go build -trimpath -buildvcs=false ./cmd/codevium',
                           'go test -fuzz=FuzzCanonicalTree -fuzztime=5s -parallel=2',
                           'go test -fuzz=FuzzSymlinkBoundary -fuzztime=5s -parallel=2',
                           'go test -fuzz=FuzzCommandEnvelope -fuzztime=5s -parallel=2',
                           'compiled CLI: private authority, real mutual TLS, three agents, killed server/restart, structural composition, blocked acceptance, cleanup',
                           'compiled workload: 1000 durable checkpoints on eight concurrent tasks/three profiles, receipt replay/collision, SIGKILL recovery, 18 seeded 50-file/64-KiB proposal rounds with independent byte oracle and explicit shared-file repairs',
                           'compiled synthetic CLI: two provider processes, killed controller/pipe cleanup, durable provider exit/restart/token replay/fencing, orphan activation block and owned cleanup',
                           'compiled governed validation CLI: explicit eight-builder/fifty-file profile, native launch barrier and client accounting, actual Go HTTP artifacts, independent failure/repair, signed evidence, atomic source/reservation/intent, plus authenticated legacy profile compatibility',
                           'compiled trusted supervisor interruptions: actual compiler-time signer loss, cancellation, paused owner issuer rotation, persistent session exhaustion and exact process/cache/scratch cleanup',
                           'compiled delivery CLI: actual accepted artifact, dropped effect reply, controller replacement, stale incarnation rejection, observed release, accepted-state restore, drift repair, reverse retirement and completion'],
              'limits': 'Native source/work/identity, governed trusted Go build/oracle/evidence/promotion and synthetic delivery capability evidence. Five-second fuzz smoke runs are not exhaustive. Delivery checks four elapsed-time budgets for one fixed capability scenario. Trusted supervisor interruptions cover signer loss, compilation cancellation, retained-cache cleanup, in-flight issuer rotation under offline owner administration and persistent replacement exhaustion. The native workload records 1000 durable TLS checkpoints and 18 seeded 50-file/64-KiB proposal rounds with exact byte checks. Proposal throughput does not qualify governed acceptance. The 30 normal-wait full lifecycle schedules record CPU/RSS/state/timing and recovery gates. Six interrupted schedules additionally enforce native resource gates and a conservative full-host CPU capacity bound plus available compiler waits through proved retirement. Exact aborted CPU remains unattributed; the reviewed audit reports executed workload/failure coverage separately from the unmet numeric governing-throughput gate. Synthetic observations establish fixture readiness and artifact/configuration identity, not actual deployed HTTP health or FWS support. Fixed allowlisted source only; no arbitrary source execution, real provider support, performance SLO or completed M2 qualification.'}
    normal = json.loads((ROOT / qualification['report_path']).read_text())
    interrupted = json.loads((ROOT / interrupted_qualification['report_path']).read_text())
    report['m2_qualification'] = runpy.run_path(str(ROOT / 'tools/qualification-audit.py'))['audit'](report, normal, interrupted)
    target = REPORT if args.record else ROOT / '.tools/product-results.json'
    target.write_text(json.dumps(report, indent=2) + '\n')
    if not report['m2_qualification']['failure_matrix_covered']:
        raise SystemExit('Reviewed M2 failure coverage is incomplete; full results and missing cases retained at ' + str(target))
    audited = report['m2_qualification']
    rates = audited['governed_throughput']['rate']
    history = audited['qualification_history']
    print('Qualification history: ' + str(len(history['blockers'])) +
          ' unresolved blocker(s); complete M2 qualification eligible=' + str(history['eligible']), flush=True)
    print(f"M2 audit: {audited['covered_cases']}/{audited['reviewed_cases']} reviewed cases covered; observed fixed-fixture promotion rate {rates['min']:.5f}–{rates['max']:.5f}/s; governing throughput and complete M2 remain unqualified; executed workload dimensions are reported separately.")
    print(f'Product: {len(packages)} race-tested packages, {len(passed)} passing cases; build, vet, Staticcheck and three bounded fuzz targets passed; compiled TLS agent/restart, synthetic provider/crash, governed validation/repair and delivery/restore/drift/retirement plus supervised interruptions and the native command/proposal workload passed; six interrupted resource/capacity scenarios and 30 seeded normal-wait resource/lifecycle scenarios passed; governed throughput and complete M2 qualification remain open.')


if __name__ == '__main__':
    with qualification_power() as host_power:
        main(host_power)
