#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Check archived B01 evidence; JSON scanner exit zero does not mean no findings."""
import argparse
from datetime import datetime
import hashlib
import io
import json
import math
import re
import runpy
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / 'docs/research/production-server'
# Reviewed Go 1.27.3 captures and their lossless actionable-event projections.
CURRENT_ADMISSION_EVIDENCE = '2026-10-30-go1273'
CURRENT_ADMISSION_ADVISORY_HASHES = {
    'source': {'captured': '3e8cd80a82e41b278730b38ae7cfc19ccd2fc375703944328e38f438980038cc',
               'projected': '14a2399c98445cca840b9f890d89c4cf05611ed31671c3726c38f8074467eccc'},
    'binary': {'captured': 'd5c9255dd986c6acac9b02306c15e1b991c1f0f5168b89f193787285f49d1d4c',
               'projected': 'f8d547d8307c7591a6160143c4df954b24c428e2dbed121d48ce92c40e53e9ce'},
}


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f'duplicate JSON key: {key}')
        value[key] = item
    return value


def scan_summary(raw, returncode):
    """Keep the scanner's actionable events, excluding unrelated advisory bodies."""
    remaining = raw.decode('utf-8')
    decoder = json.JSONDecoder(object_pairs_hook=unique_object)
    configs, sboms, findings, errors = [], [], [], []
    while remaining.strip():
        event, consumed = decoder.raw_decode(remaining.lstrip())
        remaining = remaining.lstrip()[consumed:]
        if not isinstance(event, dict):
            raise ValueError('scanner event must be an object')
        if 'config' in event:
            configs.append(event['config'])
        if 'SBOM' in event:
            sboms.append(event['SBOM'])
        if 'finding' in event:
            findings.append(event['finding'])
        if 'error' in event:
            errors.append(event['error'])
    complete = len(configs) == len(sboms) == 1
    return {'schema': 'codevium.vulnerability-review/v1',
            'raw_sha256': hashlib.sha256(raw).hexdigest(),
            'returncode': returncode, 'complete': complete,
            'config': configs[0] if len(configs) == 1 else None,
            'SBOM': sboms[0] if len(sboms) == 1 else None,
            'findings': findings, 'errors': errors,
            'passed': complete and returncode == 0 and not findings and not errors}


def verify_manifest(root):
    manifest = json.loads((root / 'manifest.json').read_text(), object_pairs_hook=unique_object)
    expected = manifest['sha256']
    actual_files = {str(p.relative_to(root)) for p in root.rglob('*')
                    if p.is_file() and p.name != 'manifest.json'}
    if actual_files != set(expected):
        raise ValueError('research manifest file inventory differs')
    for name, digest in expected.items():
        path = root / name
        if path.is_symlink() or path.resolve().is_relative_to(root.resolve()) is False:
            raise ValueError('unsafe research manifest path')
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f'research evidence differs: {name}')
    return manifest


def check():
    verify_manifest(EVIDENCE)
    results = json.loads((EVIDENCE / 'results.json').read_text())
    primary = EVIDENCE / results['primary_attempt']
    inputs = json.loads((primary / 'inputs.json').read_text())
    for name, digest in inputs.items():
        if name.startswith('module/'):
            source = EVIDENCE / 'experiments' / (name.removeprefix('module/') + '.txt')
            if hashlib.sha256(source.read_bytes()).hexdigest() != digest:
                raise ValueError(f'current experiment source differs from executed input: {name}')
    for name in ('source', 'binary'):
        report = json.loads((EVIDENCE / f'evidence/security-final-{name}.json').read_text())
        if not report['passed'] or not report['complete'] or report['findings'] or report['errors']:
            raise ValueError('final vulnerability report is incomplete or has findings')
    if not json.loads((primary / 'result.json').read_text())['passed']:
        raise ValueError('primary experiment did not pass')
    if results['passing_metadata_load']['governing_acceptances'] != 0 or results['passing_metadata_load']['observed_deliveries'] != 0:
        raise ValueError('metadata lab must not claim governing or delivery qualification')
    check_server_admission()
    check_read_api()
    print('B01 source-bound evidence and structured security review passed; production qualification remains separate')


def check_server_admission():
    root = ROOT / 'docs/research/server-admission'
    verify_manifest(root)
    result = json.loads((root / 'results.json').read_text(), object_pairs_hook=unique_object)
    if result['production_api_qualified'] or result['off_host_recovery_qualified']:
        raise ValueError('admission probe cannot qualify production APIs or off-host recovery')
    total = result['prior_experiment_measured_seconds']
    for item in result['attempts']:
        attempt = root / 'evidence' / item['attempt']
        measured = json.loads((attempt / 'result.json').read_text())
        if measured != {k: v for k, v in item.items() if k != 'attempt'}:
            raise ValueError('admission attempt summary differs')
        total += measured['measured_seconds']
        inputs = json.loads((attempt / 'inputs.json').read_text())
        for name, expected in inputs.items():
            source = attempt / name
            if not source.exists():
                source = source.with_name(source.name + '.txt')
            if hashlib.sha256(source.read_bytes()).hexdigest() != expected:
                raise ValueError(f'executed admission input differs: {name}')
    if abs(total - result['total_experiment_measured_seconds']) > 1e-8 or total > result['experiment_measured_limit_seconds']:
        raise ValueError('admission research exceeded or misreported its cumulative budget')
    primary = root / result['primary_attempt']
    if not json.loads((primary / 'result.json').read_text())['passed']:
        raise ValueError('final admission probe did not pass')
    contracts = []
    for phase in ['01-contracts', '04-revoke-and-witness', '07-restore-current-security']:
        for line in (primary / (phase + '.stdout')).read_text().splitlines():
            event = json.loads(line)
            if not event['passed']:
                raise ValueError('admission assertion did not pass')
            if 'contract' in event:
                contracts.append(event['contract'])
    if len(set(contracts)) != 15 or len(contracts) != 15:
        raise ValueError('final admission assertion inventory differs')
    for lane in ['source', 'binary']:
        scan = json.loads((root / 'evidence' / (lane + '-security.json')).read_text())
        if not scan['passed'] or not scan['complete'] or scan['findings'] or scan['errors']:
            raise ValueError('admission dependency security scan is incomplete or has findings')
    cleanup = json.loads((root / 'evidence/cleanup-all.json').read_text())
    if {row['attempt'] for row in cleanup} != {row['attempt'] for row in result['attempts']} or any(
            not row[key] for row in cleanup for key in ['container_absent', 'volume_absent', 'private_directory_absent']):
        raise ValueError('admission cleanup inventory is incomplete')
    admission = json.loads((ROOT / 'docs/milestones/B-production-server/admission.json').read_text())
    if admission['status'] != 'admitted-for-implementation' or admission['new_paid_infrastructure_authorized']:
        raise ValueError('admission status or authority differs')
    for name, expected in (admission['packet_sha256'] | admission['evidence_manifest_sha256']).items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f'admitted contract input differs: {name}')
    check_admitted_ddl(primary)
    if (ROOT / 'internal/server/schema.sql').read_bytes() != (ROOT / 'docs/milestones/B-production-server/schema.sql').read_bytes():
        raise ValueError('embedded server schema differs from admitted executed DDL')
    budget = json.loads((ROOT / 'docs/milestones/B-production-server/budgets.json').read_text())
    mix = budget['steady']['request_mix_per_second']
    if sum(mix.values()) != budget['steady']['agent_http_requests_per_second'] or mix['heartbeat'] * budget['steady']['agent_heartbeat_interval_seconds'] != budget['steady']['leased_agents']:
        raise ValueError('frozen workload omits required lease traffic')


def check_admitted_ddl(primary):
    current = hashlib.sha256((ROOT / 'docs/milestones/B-production-server/schema.sql').read_bytes()).hexdigest()
    if current != json.loads((primary / 'inputs.json').read_text())['schema.sql']:
        check_current_admission(current)


def check_current_admission(current_ddl):
    """Accept only the dated format-2 mechanism proof; native read stays separate."""
    root = ROOT / 'docs/research/server-admission-current-format2/evidence' / CURRENT_ADMISSION_EVIDENCE
    verify_manifest(root)

    def read(name):
        return json.loads((root / name).read_text(), object_pairs_hook=unique_object)

    def require(value, message):
        if not value:
            raise ValueError('current admission ' + message)

    result, raw, post, bundle = map(read, ('result.json', 'execution-result.json', 'postflight.stdout', 'bundle.json'))
    require(result['schema'] == 'codevium.server-admission-component/v1' and
            result['date'] == '2026-10-30' and result['passed'] is True and raw['passed'] is True and
            result['independent_result_review'] == 'CLEAR' and result['executed_go_version'] == 'go1.27.3' and
            result['current_probe_source_binary_advisory_renewal'] == 'PASS', 'mechanism result/review incomplete')
    require(current_ddl == result['executed_ddl_sha256'] == post['ddl_sha256'], 'executed DDL differs')
    contracts, peaks = [], {}
    for mode, phase in (('init', '01-contracts'), ('revoke', '04-revoke-and-witness'), ('restore', '07-restore-current-security')):
        summaries = []
        for line in (root / (phase + '.stdout')).read_text().splitlines():
            event = json.loads(line, object_pairs_hook=unique_object)
            require(event['passed'] is True, 'assertion did not pass')
            if 'contract' in event:
                contracts.append(event['contract'])
            else:
                summaries.append(event)
        require(len(summaries) == 1 and summaries[0]['mode'] == mode, 'mode result differs')
        peak = summaries[0]['max_rss_bytes']
        require(type(peak) is int and 0 < peak <= 512 << 20, 'RSS observation exceeds bound')
        peaks[mode] = peak
    expected_contracts = [
        'complete-ddl-and-nonowner-logins', 'own-membership-discovery-and-no-unscoped-content',
        'global-security-body-and-admin-debt-are-not-runtime-readable', 'actor-specific-receipts-and-foreign-write-denial',
        'composite-foreign-key-and-tree-rollback', 'receipt-commit-completeness-and-immutability',
        'authorization-grants-lock-order-and-separate-usage', 'both-pooled-connections-reset-actor-and-scope',
        'immutable-content-and-quota-constraint', 'orphan-intent-and-receipt-rollback',
        'acceptance-source-and-exact-intent-count-at-commit', 'security-epoch-digest-pair-and-admin-receipt-immutability',
        'signed-monotonic-witness-replay-conflict-failure-and-revocation', 'old-active-application-backup-denied-by-fresh-anchor',
        'current-security-restore-keeps-revocation-content-receipt-and-recovery-debt']
    require(contracts == expected_contracts == result['contracts'] == raw['contracts'], 'fifteen assertion inventory differs')
    require(peaks == result['probe_high_water_bytes'] == raw['probe_high_water_bytes'], 'RSS summary differs')
    toc = (root / '03-backup-manifest.stdout').read_text()
    require('codevium_anchor' not in toc and 'SCHEMA - codevium ' in toc, 'portable backup contains anchor or omits application')
    for key in ('prior_measured_seconds', 'measured_seconds', 'cumulative_measured_seconds', 'total_attempt_seconds'):
        require(type(result[key]) in (int, float) and math.isfinite(result[key]) and
                result[key] >= 0 and result[key] == raw[key], 'timing summary differs')
    require(result['prior_measured_seconds'] == 139.83704479231125 and result['measured_seconds'] <= 120 and
            abs(result['prior_measured_seconds'] + result['measured_seconds'] - result['cumulative_measured_seconds']) < 1e-8 and
            result['cumulative_measured_seconds'] <= 300 and result['total_attempt_seconds'] <= 300, 'timing bound exceeded')
    require(0 < result['max_cluster_and_extra_allocated_bytes'] == post['max_cluster_and_extra_allocated_bytes'] <= 256 << 20 and
            post['min_filesystem_free_bytes'] >= 4 << 30 and
            0 < result['dump_bytes'] == post['retained_dump_bytes'] <= 256 << 20 and
            result['dump_sha256'] == post['dump_sha256'], 'storage/backup bound differs')
    require(result['fixture_login_count'] == 2 and result['login_expiry_verified_within_one_hour'] is True and
            raw['login_expiry_verified_by_probe_init'] is True and
            raw['fixture_logins'] == ['codevium_lab (private bootstrap superuser)', 'codevium_api'] and
            result['capability_roles_nologin'] == raw['capability_roles_nologin'] == ['codevium_worker', 'codevium_admin'],
            'fixture role or expiry proof differs')
    require(result['private_root_mode'] == '0700' and result['retained_sensitive_file_modes'] == '0600' and
            post['private_root_mode'] == '0o700' and post['retained_sensitive_file_modes'] ==
            {name: '0o600' for name in ('password', 'private.env', 'pgpass', 'witness-key', 'application.dump')} and
            result['test_signer_intrinsic_expiry'] is False and raw['test_witness_key'] ==
            {'mode': '0600', 'intrinsic_expiry': False, 'secure_erasure_claim': False, 'production_registration': False},
            'private retention or test-key scope differs')
    retirement = result['retirement']
    require(retirement['owned_groups_absent'] is True and retirement['loopback_listener_absent'] is True and
            retirement['private_bytes_retained'] is True and retirement['disposal'] == 'not performed' and
            retirement['owned_groups_checked'] == post['recorded_groups_checked'] > 0 and
            post['present_recorded_groups'] == [] and post['loopback27680_listener_absent'] is True and
            raw['listener_absent'] is True and raw['retirement'] ==
            {'owned_groups_absent': True, 'all_bytes_retained': True, 'disposal': 'not performed'}, 'owned retirement incomplete')
    for key in ('current_source_native_read_resource_qualification', 'global_native_containment_qualified',
                'production_api_qualified', 'off_host_recovery_qualified', 'worker_qualified',
                'capacity_qualified', 'activation_qualified', 'required_repository_gate_passed'):
        require(result[key] is False, 'component proof overclaims qualification')
    require(result.get('native_resource_qualified', False) is False and
            result.get('resource_qualified', False) is False, 'component proof overclaims qualification')
    for key in ('native_resource_qualified', 'capacity_qualified', 'activation_qualified', 'production_api_qualified',
                'off_host_recovery_qualified', 'api_admin_worker_execution', 'linux_driver_reused', 'required_checker_native_read_gates_cleared'):
        require(raw[key] is False, 'execution overclaims qualification')
    require(result['earlier_failed_unknown_evidence_preserved'] is True and post['source1028_unchanged_before_evidence_integration'] is True,
            'historical/source preservation unconfirmed')
    bindings = {'bundle.json': 'f9695d40521745e2a1adb95dfbd5014e99712a7790f1252dc5b1523bd98a995b',
                'combined-bundle.json': '273e40ca1c6383c7ed0a860205319a006149f519e8eac80f605fbfd011b46562',
                'run-admission.py.txt': '638fd56ebaef84707b013146f2ff261162ca8c6b9f9b76bec15a6d80115a17a9',
                'execution-result.json': '1303a262f5eb986fe82195c30e6361aee7922902bf3984e08032da64e38b1505',
                'restore-postflight.json': '1addf49d68cf5180aeae63d2d3d5d2c4cc22edd833e225a11925c32d14669bf1',
                'postflight.stdout': 'f1727d426b4042a8dad06da3e002189f59af9ecfb167dd49cc64f749482bba5f'}
    for name, expected in bindings.items():
        require(hashlib.sha256((root / name).read_bytes()).hexdigest() == expected, 'reviewed execution binding differs: ' + name)
    require(result['execution_bundle_sha256'] == raw['bundle_sha256'] == bindings['bundle.json'] and
            result['private_result_sha256'] == post['result_sha256'] == bindings['execution-result.json'] and
            result['executed_source_manifest_sha256'] == bundle['source_manifest_sha256'] ==
            'b71d4c4bfcf0214b60a6f831dd5f5afa05438874b73899a9c12eb5b775cc005d' and
            bundle['source_files'] == 1028 and
            bundle['caller_sha256'] == bindings['run-admission.py.txt'] and
            result['probe_sha256'] == post['probe_sha256'] == bundle['probe_sha256'] ==
            'b42ded94dad380d104a0f21bfa1815ebe87e9e85907895b256d31ecd57e51e78', 'source/probe execution summary differs')
    audit = read('executed-source-audit.json')
    records = audit.get('files')
    require(set(audit) == {'schema', 'files'} and audit['schema'] == 'codevium.executed-source-audit/v1' and
            type(records) is list and len(records) == 1028 and
            all(type(row) is dict and set(row) == {'path', 'sha256'} and isinstance(row['path'], str) and
                not Path(row['path']).is_absolute() and '..' not in Path(row['path']).parts and
                isinstance(row['sha256'], str) and re.fullmatch('[0-9a-f]{64}', row['sha256']) for row in records) and
            len({row['path'] for row in records}) == 1028, 'executed source audit inventory differs')
    source_manifest = (json.dumps({row['path']: row['sha256'] for row in records}, sort_keys=True, indent=2) + '\n').encode()
    require(hashlib.sha256(source_manifest).hexdigest() == bundle['source_manifest_sha256'],
            'reconstructed executed source binding differs')
    independent = read('restore-postflight.json')
    require(independent['restore_result_sha256'] == bindings['execution-result.json'] and
            independent['recorded_process_groups_absent'] == retirement['owned_groups_checked'] == 121 and
            independent['both_ports_absent'] is True and independent['private_permissions'] is True and
            independent['postmaster_pid_absent'] is True, 'independent retirement proof differs')
    observations = read('storage-observations.json')
    require(bool(observations) and max(row['cluster_and_extra_allocated_bytes'] for row in observations) ==
            post['max_cluster_and_extra_allocated_bytes'] and
            min(row['filesystem_free_bytes'] for row in observations) == post['min_filesystem_free_bytes'],
            'storage observations differ')
    for name, expected in bundle['probe_sources'].items():
        require(hashlib.sha256((root.parents[1] / name).read_bytes()).hexdigest() == expected,
                'reviewed probe source differs: ' + name)
    check_current_admission_plan(root, bundle)
    check_current_admission_security(root, bundle)


def check_current_admission_plan(root, bundle):
    """The public record list must reconstruct every byte of the reviewed plan."""
    audit = json.loads((root / 'pgmac-plan-audit.json').read_text(), object_pairs_hook=unique_object)
    fields = {'schema', 'root', 'directory', 'profile', 'host', 'postgres_version', 'postgres_build',
              'installation_layout', 'postgres_prefix', 'runtime_files', 'binaries', 'source_inputs', 'scope'}
    records = audit.get('runtime_files')
    if (set(audit) != fields or audit['schema'] != 'codevium.pgmac-plan-audit/v1' or
            type(records) is not list or len(records) != 109 or
            any(type(row) is not dict or set(row) != {'path', 'sha256'} or
                not isinstance(row['path'], str) or not isinstance(row['sha256'], str) or
                not re.fullmatch('[0-9a-f]{64}', row['sha256']) for row in records) or
            len({row['path'] for row in records}) != 109):
        raise ValueError('current admission plan audit inventory differs')
    original = dict(audit, schema='codevium.pgmac-plan/v1',
                    runtime_files={row['path']: row['sha256'] for row in records})
    reconstructed = (json.dumps(original, sort_keys=True, indent=2) + '\n').encode()
    if hashlib.sha256(reconstructed).hexdigest() != bundle['plan_sha256']:
        raise ValueError('current admission reconstructed plan binding differs')


def check_current_admission_security(root, bundle):
    """Require separately renewed current-input scans, never historical reports."""
    try:
        inputs = json.loads((root / 'security-inputs.json').read_text(), object_pairs_hook=unique_object)
        if (inputs['schema'] != 'codevium.current-admission-security/v1' or
                inputs['probe_sources'] != bundle['probe_sources'] or inputs['probe_sha256'] != bundle['probe_sha256']):
            raise ValueError('current admission advisory input binding differs')
        module = (root.parents[1] / 'go.mod.txt').read_text()
        dependencies = dict(re.findall(r'^\s*(?:require )?(\S+) (v\S+)', module, re.M))
        main = re.search(r'^module (\S+)$', module, re.M).group(1)
        for mode in ('source', 'binary'):
            raw = (root / (mode + '-security.stdout')).read_bytes()
            report_body = (root / (mode + '-security.json')).read_bytes()
            report = json.loads(report_body, object_pairs_hook=unique_object)
            binding = inputs[mode]
            reviewed = CURRENT_ADMISSION_ADVISORY_HASHES[mode]
            if (binding.get('captured_raw_sha256') != reviewed['captured'] or
                    binding['raw_sha256'] != reviewed['projected'] or
                    hashlib.sha256(raw).hexdigest() != reviewed['projected'] or
                    binding.get('projection') != ['config', 'SBOM', 'finding', 'error']):
                raise ValueError('current admission advisory capture/projection provenance differs')
            remaining = raw.decode('utf-8')
            decoder = json.JSONDecoder(object_pairs_hook=unique_object)
            while remaining.strip():
                event, consumed = decoder.raw_decode(remaining.lstrip())
                remaining = remaining.lstrip()[consumed:]
                if (not isinstance(event, dict) or len(event) != 1 or
                        not set(event).issubset(binding['projection'])):
                    raise ValueError('current admission advisory projection contains unexpected event')
            if (binding['returncode'] != 0 or hashlib.sha256(raw).hexdigest() != binding['raw_sha256'] or
                    hashlib.sha256(report_body).hexdigest() != binding['report_sha256'] or
                    report != scan_summary(raw, binding['returncode']) or
                    report['complete'] is not True or report['errors']):
                raise ValueError('current admission advisory stream/summary incomplete or differs')
            config = report['config']
            expected_config = {'scanner_name': 'govulncheck', 'scanner_version': 'v1.9.0',
                               'scan_mode': mode, 'scan_level': 'symbol', 'db': 'https://vuln.go.dev'}
            if mode == 'source':
                expected_config['go_version'] = 'go1.27.3'
            if any(config.get(key) != value for key, value in expected_config.items()):
                raise ValueError('current admission advisory scanner/mode/database differs')
            timestamp = config.get('db_last_modified')
            if not isinstance(timestamp, str) or not timestamp.endswith('Z') or not datetime.fromisoformat(timestamp.removesuffix('Z') + '+00:00').tzinfo:
                raise ValueError('current admission advisory database timestamp missing')
            sbom = report['SBOM']
            expected = dict(dependencies, **{main: None if mode == 'source' else '(devel)',
                                           'stdlib': 'v1.27.3' if mode == 'source' else 'go1.27.3'})
            modules = sbom['modules']
            if (sbom.get('go_version') != 'go1.27.3' or sbom.get('roots') != [main] or
                    len(modules) != len(expected) or {row['path']: row.get('version') for row in modules} != expected):
                raise ValueError('current admission advisory SBOM graph differs')
            if report['findings']:
                identifiers = sorted({finding['osv'] for finding in report['findings']
                                      if isinstance(finding.get('osv'), str) and
                                      re.fullmatch(r'GO-[0-9]{4}-[0-9]+', finding['osv'])})
                raise ValueError('current admission ' + mode + ' advisory findings: ' +
                                 (', '.join(identifiers) or 'unidentified advisory'))
            if report['passed'] is not True:
                raise ValueError('current admission advisory report did not pass')
    except FileNotFoundError as error:
        raise ValueError('current admission advisory reports pending') from error


def apply_source_edits(original, edits):
    lines = original.decode().splitlines(keepends=True)
    cursor, result = 0, []
    for edit in edits:
        at = edit['line']
        old = edit['old'].splitlines(keepends=True)
        if type(at) is not int or not cursor <= at <= len(lines) or lines[at:at + len(old)] != old:
            raise ValueError('source edit does not match its exact original bytes')
        result.extend(lines[cursor:at])
        result.append(edit['new'])
        cursor = at + len(old)
    result.extend(lines[cursor:])
    return ''.join(result).encode()


def read_source_blobs(requests, root):
    """Read one run's uncached base files. Never infer absence from a Git error."""
    absent = {}
    present = []
    for (base, name), missing in requests.items():
        if not name or any(c in name for c in '\0\n\r'):
            raise ValueError('unsafe archive path')
        if missing:
            absent.setdefault(base, []).append(name)
        else:
            present.append((base, name))

    blobs = {}
    for base, names in absent.items():
        if subprocess.check_output(['git', '--literal-pathspecs', 'ls-tree', '--name-only',
                                    base, '--', *names], cwd=root):
            raise ValueError('claimed new source exists at archive base')
        blobs.update(((base, name), b'') for name in names)
    if not present:
        return blobs

    queries = ''.join(f'{base}:{name}\n' for base, name in present).encode()
    stream = io.BytesIO(subprocess.check_output(['git', 'cat-file', '--batch'],
                                                input=queries, cwd=root))
    for key in present:
        header = re.fullmatch(rb'[0-9a-f]{40} blob ([0-9]+)\n', stream.readline())
        if not header:
            raise ValueError('missing or invalid archive blob')
        size = int(header[1])
        data = stream.read(size)
        if len(data) != size or stream.read(1) != b'\n':
            raise ValueError('malformed archive blob')
        blobs[key] = data
    if stream.read(1):
        raise ValueError('unexpected archive output')
    return blobs


def check_read_api():
    root = ROOT / 'docs/implementation/server-read-api'
    verify_manifest(root)
    record = json.loads((root / 'results.json').read_text(), object_pairs_hook=unique_object)
    if record['complete_BS_tests_passed'] or record['CV_T17_passed'] or record['actual_provider_qualified'] or record['off_host_recovery_qualified']:
        raise ValueError('read capability cannot qualify the complete server/provider/recovery gates')
    contracts = runpy.run_path(str(ROOT / 'tools/server-contracts.py'))
    resources = contracts['resource_evidence']
    blobs = {}
    claims = {}
    for run in record['runs']:
        directory = root / 'evidence' / run['run']
        if json.loads((directory / 'result.json').read_text()) != run['result']:
            raise ValueError('native read result summary differs')
        inputs = json.loads((directory / 'inputs.json').read_text())
        sources = json.loads((directory / 'sources.json').read_text())
        if set(inputs) != set(sources):
            raise ValueError('native read source inventory differs')
        pending = {}
        for name, digest in inputs.items():
            source = sources[name]
            if source['path'] != name or source['sha256'] != digest or not re.fullmatch('[0-9a-f]{40}', source['base_commit']) or Path(name).is_absolute() or '..' in Path(name).parts:
                raise ValueError('unsafe native source reference')
            key = (source['base_commit'], name)
            missing = source.get('base_absent', False)
            if type(missing) is not bool or claims.setdefault(key, missing) != missing:
                raise ValueError('inconsistent archive absence claim')
            if key not in blobs:
                pending[key] = missing
        blobs.update(read_source_blobs(pending, ROOT))
        for name, digest in inputs.items():
            source = sources[name]
            key = (source['base_commit'], name)
            if hashlib.sha256(apply_source_edits(blobs[key], source['edits'])).hexdigest() != digest:
                raise ValueError('archived native source differs from executed input: ' + name)
        if run['resource_evidence_accepted']:
            if resources((directory / 'contracts.stdout').read_text()) != run['resources']:
                raise ValueError('native read resource summary differs')
        if run['run'] == record['primary_run']:
            result = run['result']
            if not result['passed'] or not run['resource_evidence_accepted'] or result['measured_seconds'] > 180 or result['final_owned_data_bytes'] > 256 << 20 or result['database_cgroup_peak_bytes'] > 768 << 20 or result['database_memory_events']['oom_kill']:
                raise ValueError('primary native read capability/resource check failed')
            current = {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                       for p in contracts['read_api_source_paths'](ROOT)}
            executed = {name: digest for name, digest in inputs.items() if contracts['is_read_api_source'](name)}
            if current != executed or any(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != inputs[name] for name in ['go.mod', 'go.sum']):
                raise ValueError('current read API source/module graph differs from native execution')
    if record['primary_run'] not in {run['run'] for run in record['runs']}:
        raise ValueError('primary native read run missing')
    cleanup = json.loads((root / 'cleanup-all.json').read_text())
    if {row['run'] for row in cleanup} != {row['run'] for row in record['runs']} or any(not row[k] for row in cleanup for k in ['container_absent', 'volume_absent', 'private_directory_absent']):
        raise ValueError('native read cleanup inventory incomplete')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--raw', type=Path)
    parser.add_argument('--returncode', type=int, default=0)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.check:
        check()
        return
    if args.raw is None or args.report is None:
        parser.error('provide --raw and --report, or --check')
    report = scan_summary(args.raw.read_bytes(), args.returncode)
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    if not report['passed']:
        raise SystemExit('Structured vulnerability output has findings, errors or incomplete data')


if __name__ == '__main__':
    main()
