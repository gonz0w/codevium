#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Audit bound native M2 evidence; --require-complete refuses incomplete M2."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / 'docs/milestones/M2-local-kernel/qualification-matrix.json'
BUDGETS = ROOT / 'docs/milestones/M2-local-kernel/budgets.json'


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
    return dict(status='unqualified', target_promotions_per_second=budgets['accepted_changes_per_second_min'],
                measured_governing_promotions=len(revisions), total_charged_ns=total_ns,
                serial_observed_promotions_per_second=len(revisions)*1e9/total_ns,
                rate=dict(count=len(values), min=values[0], p50=values[math.ceil(len(values)*.5)-1],
                          p95=values[math.ceil(len(values)*.95)-1], max=values[-1]),
                all_numeric_targets_met=all(v >= budgets['accepted_changes_per_second_min'] for v in values),
                executed_dimensions=dimensions,
                admitted_dimensions=dict(builders=budgets['composition_agents'], source_files=budgets['source_files'],
                                         max_source_file_bytes=budgets['composition_file_bytes']),
                reasons=['The native lifecycle lane executes a three-agent/five-file fixed Go fixture; it does not implement the admitted eight-builder 50-file/64-KiB governed workload.',
                         'Proposal composition, request replay, repair assignments and artifact reuse are not additional governing promotions. No cross-composition proof reuse or revised throughput gate is admitted.'],
                qualified=False)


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
    observations = {'native-component': True, 'native-go-http': normal_ok,
                    'commands': commands_ok, 'proposals': proposals_ok, 'normal': normal_ok, 'interrupted': interrupted_ok}
    results = []
    for row in cases:
        if row['evidence'] not in observations or (not row['tests'] and row['evidence'] in ('native-component', 'native-go-http')):
            raise ValueError('missing/unknown evidence class in coverage catalog')
        missing = sorted(set(row['tests']) - passed)
        covered = not missing and observations[row['evidence']]
        results.append(dict(id=row['id'], test_ids=row['test_ids'], evidence=row['evidence'],
                            covered=covered, missing_tests=missing, observation_passed=observations[row['evidence']]))
    throughput = promotion_summary(normal, budgets)
    covered = all(row['covered'] for row in results)
    return dict(schema='codevium.m2.qualification-audit/v1', candidate=report['candidate'],
                catalog_sha256=hashlib.sha256(CATALOG.read_bytes()).hexdigest(),
                reviewed_cases=len(results), covered_cases=sum(row['covered'] for row in results), cases=results,
                failure_matrix_covered=covered, governed_throughput=throughput,
                m2_qualified=covered and throughput['qualified'], deferred=catalog['deferred'],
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
