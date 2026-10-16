#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Audit bound native M2 evidence; --require-complete refuses incomplete M2."""
import argparse
import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / 'docs/milestones/M2-local-kernel/qualification-matrix.json'
BUDGETS = ROOT / 'docs/milestones/M2-local-kernel/budgets.json'


def typed_id(kind, value):
    data = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    return hashlib.sha256(('codevium/' + kind + '/v1\0').encode() + data).hexdigest()


def workload_evidence(result, budgets):
    """Declared dimensions cannot replace native clients, source and causal proof."""
    try:
        roles = {'expiration': 'expiration.go', 'cache': 'cache.go', 'status': 'status.go'}
        roles.update({f'feature-{i}': f'feature-{i}.go' for i in range(3, 8)})
        m = result['fixture_manifest']
        if (result['fixture_profile'] != 'eight-builders/v1' or m['profile'] != 'eight-builders/v1' or
                m['schema'] != 'codevium.validation-fixture/v2' or len(m['trees']) != 11 or len(m['target_trees']) != 2 or
                m['required'] != ['SESSION-BOUNDARY', 'SESSION-EXPIRED-CACHE-HIT', 'STATUS-ESCAPED-FACTUAL'] +
                    [f'WORKLOAD-FEATURE-{i}' for i in range(3, 8)]):
            return False
        clients = [c for c in result['agent_clients'] if c['role'] != 'repair']
        barrier = result['builder_barrier']
        registered = result['resources']['registered_control_pids']
        waits = result['resources']['controller_child_wait_usage']
        if (len(clients) != 8 or {c['role'] for c in clients} != set(roles) or
                len({c['task_id'] for c in clients}) != 8 or len({c['pid'] for c in clients}) != 8 or
                set(barrier['pids']) != {c['pid'] for c in clients} or
                set(barrier['states']) != {str(c['pid']) for c in clients} or
                any('T' not in state for state in barrier['states'].values()) or
                Counter(registered) != Counter(row['pid'] for row in waits) or
                result['resources']['control_incarnations'] != len(set(registered)) or
                any(c['pid'] not in registered or c['exit_code'] != 0 for c in result['agent_clients'])):
            return False
        p = result['promotion']
        for c in clients:
            if (type(c['pid']) is not int or c['pid'] <= 0 or
                    not p['window']['started_ns'] <= c['started_ns'] <= barrier['observed_ns'] <
                        c['released_ns'] <= barrier['released_ns'] < c['completed_ns'] <= p['window']['negative_observed_ns']):
                return False
        candidates = result['builder_candidates']
        negative, positive = result['failed_composition_details'], result['accepted_composition']
        if (len(candidates) != 8 or {c['role'] for c in candidates} != set(roles) or
                {c['task_id'] for c in candidates} != {c['task_id'] for c in clients} or
                len(set(negative['members'])) != 8 or
                sorted(c['revision_id'] for c in candidates) != negative['members'] or
                negative['base_revision'] != positive['base_revision'] or
                typed_id('composition', negative) != result['failed_composition'] or
                typed_id('composition', positive) != result['repair_composition']):
            return False
        for c in candidates:
            revision = c['revision']
            if (typed_id('revision', revision) != c['revision_id'] or revision['parent_id'] != negative['base_revision'] or
                    revision['dependencies']['writes'] != [roles[c['role']]]):
                return False
        transfer = result['source_transfer']
        if (transfer['metadata_only'] is not True or transfer['full_digests_verified'] is not True or
                transfer['unique_blobs'] != budgets['source_files'] or transfer['chunks'] != budgets['source_files'] * 2 or
                transfer['total_bytes'] != budgets['source_files'] * budgets['composition_file_bytes'] or
                p['dimensions'] != dict(builders=8, source_files=50, max_source_file_bytes=65536)):
            return False
        predicates = [json.loads(base64.b64decode(row['envelope']['payload'], validate=True)) for row in result['exported_evidence']]
        if len(predicates) != 2 or sum(row['passed'] is True for row in predicates) != 1:
            return False
        for predicate in predicates:
            composition = positive if predicate['passed'] else negative
            if (predicate['required'] != m['required'] or predicate['oracle_id'] != m['oracle'] or
                    predicate['manifest_id'] != typed_id('policy', m) or predicate['members'] != composition['members'] or
                    predicate['tree_id'] != composition['tree_id'] or predicate['composition_id'] != typed_id('composition', composition) or
                    composition['tree_id'] not in m['target_trees'] or predicate['purpose'] != 'governing-acceptance'):
                return False
        build_waits = {row['composition']: row for row in result['resources']['build_waits'] if row['exit_code'] == 0 and row['waited']}
        if (set(build_waits) != {result['failed_composition'], result['repair_composition']} or
                p['negative_validation_observed_ns'] < build_waits[result['failed_composition']]['elapsed_ns'] or
                p['positive_validation_observed_ns'] < build_waits[result['repair_composition']]['elapsed_ns']):
            return False
        return True
    except (KeyError, ValueError, TypeError, AttributeError):
        return False


def promotion_summary(normal, budgets):
    values = []
    revisions = set()
    total_ns = 0
    for row in normal['runs']:
        result = row['result']
        if result is None or 'promotion' not in result:
            raise ValueError('missing governing promotion measurement')
        p = result['promotion']
        window = p['window']
        points = [window[key] for key in ('started_ns', 'negative_observed_ns', 'repair_ready_ns', 'promoted_observed_ns')]
        elapsed = points[-1]-points[0]
        if (any(type(n) is not int or n <= 0 for n in points) or
                any(a >= b for a, b in zip(points, points[1:])) or
                elapsed != p['elapsed_ns'] or p['governing_promotions'] != 1 or
                p['accepted_revisions'] != [result['accepted_revision']] or
                result['accepted_revision'] in revisions or p['promotions_per_second'] != 1e9/elapsed):
            raise ValueError('invalid/repeated observed governing promotion')
        revisions.add(result['accepted_revision'])
        values.append(p['promotions_per_second'])
        total_ns += elapsed
    if not values:
        raise ValueError('empty governing promotion measurement')
    values.sort()
    import math
    dimensions = [row['result']['promotion']['dimensions'] for row in normal['runs']]
    executed = all(workload_evidence(row['result'], budgets) for row in normal['runs'])
    numeric = all(v >= budgets['accepted_changes_per_second_min'] for v in values)
    qualified = executed and numeric
    reasons = []
    if not executed:
        reasons.append('The reported dimensions lack complete eight-client profile/barrier/source/causal-proof and compiler-time evidence.')
    if not numeric:
        reasons.append('Observed full-interval governing promotions miss the admitted 10 distinct accepted revisions/second target.')
    return dict(status='qualified' if qualified else 'unqualified', target_promotions_per_second=budgets['accepted_changes_per_second_min'],
                measured_governing_promotions=len(revisions), total_charged_ns=total_ns,
                serial_observed_promotions_per_second=len(revisions)*1e9/total_ns,
                rate=dict(count=len(values), min=values[0], p50=values[math.ceil(len(values)*.5)-1],
                          p95=values[math.ceil(len(values)*.95)-1], max=values[-1]),
                all_numeric_targets_met=numeric, executed_governed_workload=executed,
                executed_dimensions=dimensions,
                admitted_dimensions=dict(builders=budgets['composition_agents'], source_files=budgets['source_files'],
                                         max_source_file_bytes=budgets['composition_file_bytes']),
                reasons=reasons, qualified=qualified)


def qualification_history(report, normal, interrupted):
    """Portable unresolved evidence blocks qualification, never a current pass."""
    path = ROOT / 'docs/milestones/M2-local-kernel/qualification-blockers.json'
    inventory = report['input_sha256']
    if inventory.get(str(path.relative_to(ROOT))) != hashlib.sha256(path.read_bytes()).hexdigest():
        raise ValueError('qualification blocker inventory is not input-bound')
    body = json.loads(path.read_text())
    if (set(body) != {'schema', 'blockers'} or
            body['schema'] != 'codevium.m2.qualification-blockers/v1' or
            not isinstance(body['blockers'], list)):
        raise ValueError('invalid qualification blocker inventory')
    blockers, ids = [], set()
    for row in body['blockers']:
        if (set(row) != {'id', 'evidence_path', 'evidence_sha256', 'reason'} or
                not all(isinstance(value, str) and value for value in row.values()) or row['id'] in ids):
            raise ValueError('invalid/duplicate qualification blocker')
        evidence = Path(row['evidence_path'])
        if (evidence.is_absolute() or '..' in evidence.parts or
                evidence.as_posix() != row['evidence_path'] or evidence.parts[:1] != ('docs',)):
            raise ValueError('qualification blocker evidence must be a repository document')
        content = (ROOT / evidence).read_bytes()
        if (hashlib.sha256(content).hexdigest() != row['evidence_sha256'] or
                inventory.get(str(evidence)) != row['evidence_sha256']):
            raise ValueError('qualification blocker evidence digest differs')
        failed = json.loads(content)
        observations = failed.get('runs', failed.get('interrupted_runs', []))
        if failed.get('all_runs_passed') is not False or not any(item.get('failures') for item in observations):
            raise ValueError('qualification blocker must bind actual failed evidence')
        ids.add(row['id'])
        blockers.append(dict(row))
    for name, matrix in (('normal', normal), ('interrupted', interrupted)):
        if matrix.get('unresolved_prior_same_input_failure', False):
            blockers.append(dict(id=name + '-private-same-input-failure',
                                 reason='This matrix retains an unresolved earlier failure at identical inputs.'))
    return dict(eligible=not blockers, blockers=blockers,
                inventory_sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def audit(report, normal, interrupted, catalog=None, budgets=None):
    catalog = catalog if catalog is not None else json.loads(CATALOG.read_text())
    budgets = budgets if budgets is not None else json.loads(BUDGETS.read_text())
    cases = catalog['cases']
    ids = [row['id'] for row in cases]
    test_ids = {test for row in cases for test in row['test_ids']}
    expected = {f'CV-T{i:02}' for i in range(1, 17)} - {'CV-T13'}
    if (catalog['schema'] != 'codevium.m2.qualification-matrix/v1' or not cases or
            len(ids) != len(set(ids)) or test_ids != expected or
            catalog['deferred'] != [dict(test_id='CV-T13', reason='Console/browser behavior is explicitly outside M2.')]):
        raise ValueError('incomplete/duplicate/out-of-scope M2 coverage catalog')
    for body in (normal, interrupted):
        if body['candidate'] != report['candidate'] or body['input_sha256'] != report['input_sha256']:
            raise ValueError('mixed-candidate or mixed-input native evidence')
    passed = {name.removeprefix('github.com/gonz0w/codevium/') for name in report['passed_tests_including_subtests_and_fuzz_seeds']}
    product = runpy.run_path(str(ROOT / 'tools/product-check.py'))
    accounting = runpy.run_path(str(ROOT / 'tools/native-resource/measure.py'))['build_accounting']
    def resource_ok(row, interrupted_case=False):
        result = row['result']
        if row['failures'] or result is None:
            return False
        try:
            metrics = result['resources']
            measured = accounting(metrics['build_waits'], metrics['interrupted_window'] if interrupted_case else None)
            if any(metrics[key] != measured[key] for key in ('trusted_build_cpu_ns_upper_bound', 'waited_build_cpu_ns', 'interrupted_capacity_cpu_ns', 'wait_cpu_complete')):
                return False
            return not product['interrupted_failures' if interrupted_case else 'resource_failures'](result, budgets)
        except (ValueError, KeyError, TypeError):
            return False
    native_rows = normal['runs']
    schedule_counts = Counter((r['schedule']['seed'], r['schedule']['repetition']) for r in native_rows)
    schedules = {(seed, repetition) for seed in budgets['seeds'] for repetition in range(budgets['repetitions_per_seed'])}
    normal_ok = (normal['all_runs_passed'] is True and set(schedule_counts) == schedules and
                 all(n == 1 for n in schedule_counts.values()) and
                 all(row['schedule'] == product['qualification_schedule'](row['schedule']['seed'], row['schedule']['repetition']) for row in native_rows) and
                 all(not row['failures'] and row['result'] is not None and
                     row['result']['actual_go_http_build'] is True and row['result']['independent_composition_failure'] is True and
                     resource_ok(row) for row in native_rows))
    interrupted_ok = (interrupted['all_runs_passed'] is True and len(interrupted['runs']) == 6 and
                      {row['schedule'] for row in interrupted['runs']} == {'controller', 'delivery-controller', 'verifier', 'cancel', 'rotation', 'budget'} and
                      all(not row['failures'] and row['result'] is not None and
                          resource_ok(row, True) for row in interrupted['runs']))
    workload = report['compiled_workload']
    commands_ok = (workload['component_gates_passed'] is True and not workload['failures'] and
                   workload['durable_receipts_after_sigkill'] == budgets['command_samples'] and
                   len(workload['command_ms']) == budgets['command_samples'] and
                   workload['receipts_replayed_before_sigkill'] == 16 and workload['stale_incarnations_rejected'] == 8 and
                   workload['command_p95_ms'] <= budgets['command_receipt_p95_ms'])
    proposal_schedules = {(seed, repetition, placement) for seed in budgets['seeds'] for repetition in range(3) for placement in ('independent', 'shared')}
    proposals_ok = (workload['component_gates_passed'] is True and len(workload['rounds']) == 18 and
                    {(r['seed'], r['repetition'], r['placement']) for r in workload['rounds']} == proposal_schedules and
                    workload['governing_acceptance_throughput_qualified'] is False and
                    workload['managed_bytes_after_shutdown'] <= budgets['managed_state_bytes'] and
                    all(len(row['queue_ms']) == budgets['composition_agents'] and
                        max(row['queue_ms']) <= budgets['composition_p95_ms'] and
                        max(row['repairs_per_proposal']) <= budgets['disjoint_repairs_per_stale_proposal_max'] for row in workload['rounds']))
    legacy = report.get('compiled_legacy_validation', {})
    legacy_ok = (legacy.get('fixture_profile') == 'legacy/v1' and legacy.get('actual_tls') is True and
                 legacy.get('actual_go_http_build') is True and legacy.get('independent_composition_failure') is True and
                 legacy.get('fixture_manifest', {}).get('schema') == 'codevium.validation-fixture/v1' and
                 legacy.get('human_approval_events') == 0 and legacy.get('owned_processes_after_cleanup') == 0 and
                 legacy.get('owned_resources_after_cleanup') == 0 and legacy.get('final_state') == 'cancelled')
    wide_ok = (normal_ok and legacy_ok and all(workload_evidence(row['result'], budgets) for row in native_rows) and
               interrupted_ok and all(row['result'].get('fixture_profile') == 'eight-builders/v1' and
                   row['result'].get('fixture_manifest', {}).get('profile') == 'eight-builders/v1' and
                   len(row['result'].get('builder_candidates', [])) == 8 and
                   len(row['result'].get('builder_barrier', {}).get('pids', [])) == 8 and
                   {c['pid'] for c in row['result']['agent_clients']}.issubset(row['result']['resources']['registered_control_pids']) and
                   Counter(row['result']['resources']['registered_control_pids']) == Counter(c['pid'] for c in row['result']['resources']['controller_child_wait_usage']) and
                   ('repair_composition' not in row['result'] or workload_evidence(row['result'], budgets))
                   for row in interrupted['runs']))
    observations = {'native-component': True, 'native-go-http': normal_ok, 'wide': wide_ok,
                    'commands': commands_ok, 'proposals': proposals_ok, 'normal': normal_ok, 'interrupted': interrupted_ok}
    results = []
    for row in cases:
        if row['evidence'] not in observations or (not row['tests'] and row['evidence'] in ('native-component', 'native-go-http', 'wide')):
            raise ValueError('missing/unknown evidence class in coverage catalog')
        missing = sorted(set(row['tests']) - passed)
        covered = not missing and observations[row['evidence']]
        results.append(dict(id=row['id'], test_ids=row['test_ids'], evidence=row['evidence'],
                            covered=covered, missing_tests=missing, observation_passed=observations[row['evidence']]))
    throughput = promotion_summary(normal, budgets)
    covered = all(row['covered'] for row in results)
    history = qualification_history(report, normal, interrupted)
    return dict(schema='codevium.m2.qualification-audit/v1', candidate=report['candidate'],
                catalog_sha256=hashlib.sha256(CATALOG.read_bytes()).hexdigest(),
                reviewed_cases=len(results), covered_cases=sum(row['covered'] for row in results), cases=results,
                failure_matrix_covered=covered, governed_throughput=throughput,
                qualification_history=history,
                m2_qualified=covered and throughput['qualified'] and history['eligible'], deferred=catalog['deferred'],
                limits='Coverage is the reviewed catalog of executed native M2 mechanisms and compiled synthetic lifecycles at one exact input inventory. Private transaction artifacts establish atomicity only. Throughput remains unqualified; no full M2, console, arbitrary execution, hostile isolation, BSD, real provider, power-loss, cloud-hosting or production-scale claim follows.')


def load_bound_report(path):
    report = json.loads(path.read_text())
    if report['input_sha256'] != runpy.run_path(str(ROOT / 'tools/product-check.py'))['inputs']():
        raise ValueError('recorded executable inventory differs from checkout')
    matrices = []
    for key in ('compiled_qualification', 'compiled_interrupted_qualification'):
        bound = report[key]
        matrix_path = ROOT / bound['report_path']
        if hashlib.sha256(matrix_path.read_bytes()).hexdigest() != bound['report_sha256']:
            raise ValueError('native report digest differs from work-results binding')
        matrices.append(json.loads(matrix_path.read_text()))
    return report, *matrices


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, default=ROOT / 'docs/implementation/work-results.json')
    parser.add_argument('--require-complete', action='store_true')
    args = parser.parse_args()
    try:
        report, normal, interrupted = load_bound_report(args.report)
        result = audit(report, normal, interrupted)
        if report.get('m2_qualification') != result:
            raise ValueError('embedded M2 audit differs from recomputed evidence')
    except (ValueError, KeyError, TypeError, OSError) as error:
        raise SystemExit('M2 audit rejected evidence: ' + str(error)) from error
    print(json.dumps(result, indent=2))
    if not result['failure_matrix_covered'] or args.require_complete and not result['m2_qualified']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
