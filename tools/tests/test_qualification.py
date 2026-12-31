# SPDX-License-Identifier: BSD-3-Clause
import copy
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
PROMOTION = runpy.run_path(str(ROOT / 'tools/governed-throughput.py'))
ISSUER_RECORDING_FAILURE = 'docs/implementation/native-scenario-failures/failed-qualification-bcdb24170449a017.json'
ISSUER_EXPIRY_FAILURE = 'docs/implementation/native-scenario-failures/failed-qualification-d5fb08bdf321ecee.json'
LIVE_REVOCATION_FAILURE = 'docs/implementation/native-scenario-failures/failed-qualification-ff390460a48045d5.json'
REPLAY_FAILURE = 'docs/implementation/native-scenario-failures/failed-qualification-dff9fac6795860c4.json'
LOCAL_ROTATION_FAILURE = 'docs/implementation/native-scenario-failures/failed-interrupted-31bdfedf23a2dbf9.json'
ROTATION_FAILURE = 'docs/implementation/native-scenario-failures/failed-interrupted-c38f386775186629.json'
COMPOSITION_FAILURE = 'docs/research/qualification/composition-ci-52188631183.json'
RESTART_FAILURE = 'docs/implementation/native-scenario-failures/failed-qualification-da66f90f2e7411f6.json'
RECORD_FAILURE = 'docs/implementation/native-scenario-failures/failed-qualification-3b0c006c19b5517a.json'
CLAIM_FAILURE = 'docs/implementation/native-scenario-failures/failed-qualification-d9c4e6230bc9d3ab.json'
AUDIT = runpy.run_path(str(ROOT / 'tools/qualification-audit.py'))


class QualificationTests(unittest.TestCase):
    def wide_specimen(self):
        # Actual exploratory specimen for audit regression only. Its native run
        # is not substituted for the required candidate-bound thirty-run matrix.
        return json.loads((ROOT / 'docs/research/qualification/wide-integration-probe.json').read_text())['attempts'][1]['result']

    def test_wide_execution_requires_barrier_source_causality_and_owned_accounting(self):
        budgets = json.loads(AUDIT['BUDGETS'].read_text())
        specimen = self.wide_specimen()
        self.assertTrue(AUDIT['workload_evidence'](specimen, budgets))
        for mode in ('profile', 'barrier', 'state', 'root', 'wait', 'member', 'write', 'bytes', 'requirements', 'compiler'):
            with self.subTest(mode=mode):
                result = copy.deepcopy(specimen)
                if mode == 'profile':
                    result['fixture_profile'] = 'legacy/v1'
                elif mode == 'barrier':
                    result['builder_barrier']['pids'][0] = result['builder_barrier']['pids'][1]
                elif mode == 'state':
                    result['builder_barrier']['states'][str(result['builder_barrier']['pids'][0])] = 'R'
                elif mode == 'root':
                    result['resources']['registered_control_pids'].remove(result['agent_clients'][0]['pid'])
                elif mode == 'wait':
                    result['resources']['controller_child_wait_usage'][0]['pid'] = 1
                elif mode == 'member':
                    result['builder_candidates'][0]['revision_id'] = 'a' * 64
                elif mode == 'write':
                    result['builder_candidates'][0]['revision']['dependencies']['writes'].append('extra.go')
                elif mode == 'bytes':
                    result['source_transfer']['total_bytes'] -= 1
                elif mode == 'requirements':
                    result['fixture_manifest']['required'].pop()
                elif mode == 'compiler':
                    result['promotion']['positive_validation_observed_ns'] = 1
                self.assertFalse(AUDIT['workload_evidence'](result, budgets))

    def test_executed_wide_dimensions_do_not_waive_numeric_target(self):
        specimen = self.wide_specimen()
        summary = AUDIT['promotion_summary'](dict(runs=[dict(result=specimen)]), json.loads(AUDIT['BUDGETS'].read_text()))
        self.assertTrue(summary['executed_governed_workload'])
        self.assertFalse(summary['all_numeric_targets_met'])
        self.assertFalse(summary['qualified'])

    def measurement(self, **changes):
        args = dict(window=dict(started_ns=100, negative_observed_ns=6000000100,
                               repair_ready_ns=7000000100, promoted_observed_ns=10000000100),
                    initial='1'*64, accepted='2'*64, composition='3'*64,
                    predicates=[dict(passed=False, purpose='governing-acceptance', composition_id='4'*64, base_revision='1'*64),
                                dict(passed=True, purpose='governing-acceptance', composition_id='3'*64, base_revision='1'*64)],
                    dimensions=dict(builders=3, source_files=5, max_source_file_bytes=2048), target=10)
        args.update(changes)
        return PROMOTION['promotion_measurement'](**args)

    def fixture(self):
        # Mutate sanitized recorded specimens, never fabricate live qualification.
        report = json.loads((ROOT / 'docs/implementation/work-results.json').read_text())
        normal = json.loads((ROOT / report['compiled_qualification']['report_path']).read_text())
        interrupted = json.loads((ROOT / report['compiled_interrupted_qualification']['report_path']).read_text())
        for name in ('docs/milestones/M2-local-kernel/qualification-blockers.json',
                     'docs/research/qualification/eight-builder-ci-failure.json',
                     'docs/research/qualification/publication-sampling-failure.json', CLAIM_FAILURE, RECORD_FAILURE, RESTART_FAILURE,
                     COMPOSITION_FAILURE, ROTATION_FAILURE, REPLAY_FAILURE, LIVE_REVOCATION_FAILURE):
            report['input_sha256'][name] = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
        normal['input_sha256'] = dict(report['input_sha256'])
        interrupted['input_sha256'] = dict(report['input_sha256'])
        for row in normal['runs']:
            result = row['result']
            if 'promotion' not in result:
                result['promotion'] = self.measurement(accepted=result['accepted_revision'])
        return report, normal, interrupted

    def test_unresolved_history_blocks_completion_even_with_sufficient_throughput(self):
        report, normal, interrupted = self.fixture()
        with mock.patch.dict(AUDIT['audit'].__globals__, promotion_summary=lambda *_: dict(qualified=True)):
            result = AUDIT['audit'](report, normal, interrupted)
        self.assertTrue(result['failure_matrix_covered'])
        self.assertTrue(result['governed_throughput']['qualified'])
        self.assertFalse(result['qualification_history']['eligible'])
        self.assertIn('ci-38832086321-native-sampling', [row['id'] for row in result['qualification_history']['blockers']])
        self.assertIn('local-dec1db4-native-sampling', [row['id'] for row in result['qualification_history']['blockers']])
        self.assertFalse(result['m2_qualified'])

    def test_blocker_evidence_must_be_present_and_input_bound(self):
        report, normal, interrupted = self.fixture()
        for key in ('docs/research/qualification/eight-builder-ci-failure.json',
                    'docs/research/qualification/publication-sampling-failure.json', CLAIM_FAILURE, RECORD_FAILURE, RESTART_FAILURE,
                     COMPOSITION_FAILURE, ROTATION_FAILURE, REPLAY_FAILURE, LIVE_REVOCATION_FAILURE):
            original = report['input_sha256'][key]
            report['input_sha256'][key] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'blocker evidence digest'):
                AUDIT['qualification_history'](report, normal, interrupted)
            report['input_sha256'][key] = original
        report['input_sha256'].pop('docs/milestones/M2-local-kernel/qualification-blockers.json')
        with self.assertRaisesRegex(ValueError, 'blocker inventory'):
            AUDIT['qualification_history'](report, normal, interrupted)

    def test_rotation_sampling_failures_survive_changed_inputs(self):
        inputs = runpy.run_path(str(ROOT / 'tools/product-check.py'))['inputs']()
        history = AUDIT['qualification_history']({'input_sha256': inputs}, {}, {})
        self.assertFalse(history['eligible'])
        for path, candidate, gap, work, blocker in (
                (ROTATION_FAILURE, '750ee9c56bd97beca04603f21c9f9622de7f2201', 202.185, 202.180,
                 'ci-52305042349-rotation-sampling'),
                (LOCAL_ROTATION_FAILURE, '88680e4099e1ff698a3435960c1c913c6746acdc', 56.973, 56.971,
                 'local-88680e4-rotation-sampling')):
            with self.subTest(path=path):
                matrix = json.loads((ROOT / path).read_bytes())
                self.assertEqual(matrix['candidate'], candidate)
                self.assertFalse(matrix['all_runs_passed'])
                self.assertEqual(len(matrix['runs']), 6)
                failed, = [row for row in matrix['runs'] if row['failures']]
                self.assertEqual(failed['schedule'], 'rotation')
                resources = failed['result']['resources']
                self.assertEqual(resources['max_sample_gap_ms'], gap)
                self.assertEqual(resources['max_observer_work_ms'], work)
                self.assertEqual(failed['failures'], [f'sampling outside budget: {gap} (max 50)'])
                self.assertNotEqual(matrix['input_sha256'], inputs)
                self.assertIn((blocker, path), [(row['id'], row['evidence_path']) for row in history['blockers']])

    def test_ci_composition_hold_binds_original_workload(self):
        witness = json.loads((ROOT / COMPOSITION_FAILURE).read_bytes())
        workload, = witness['runs']
        raw = (json.dumps(workload, indent=2) + '\n').encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), witness['source_report_sha256'])
        self.assertFalse(workload['component_gates_passed'])
        self.assertEqual(workload['failures'], ['composition p95 exceeded seed=43 repetition=0 placement=independent'])
        self.assertEqual(len(workload['rounds']), 18)
        budget = 'docs/milestones/M2-local-kernel/budgets.json'
        data = (ROOT / budget).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), witness['input_sha256'][budget])
        limit = json.loads(data)['composition_p95_ms']
        # Nearest-rank p95 for eight builders is the maximum.
        failed = []
        for row in workload['rounds']:
            self.assertEqual(len(row['queue_ms']), 8)
            peak = max(row['queue_ms'])
            if peak > limit:
                failed.append((row['seed'], row['repetition'], row['placement'], peak))
        self.assertEqual(failed, [(43, 0, 'independent', 3104.6615)])
        inputs = runpy.run_path(str(ROOT / 'tools/product-check.py'))['inputs']()
        history = AUDIT['qualification_history']({'input_sha256': inputs}, {}, {})
        self.assertFalse(history['eligible'])
        self.assertIn('ci-52188631183-composition', [row['id'] for row in history['blockers']])

    def test_ci_sampling_failure_keeps_original_schedule(self):
        matrix = json.loads((ROOT / REPLAY_FAILURE).read_bytes())
        self.assertFalse(matrix['all_runs_passed'])
        failed, = [row for row in matrix['runs'] if row['failures']]
        self.assertEqual((failed['schedule']['seed'], failed['schedule']['repetition']), (43, 1))
        self.assertEqual(failed['failures'], ['sampling outside budget: 122.689 (max 50)'])
        self.assertEqual(failed['result']['resources']['max_observer_work_ms'], 122.686)

    def test_issuer_recording_preserves_both_sampling_gaps(self):
        matrix = json.loads((ROOT / ISSUER_RECORDING_FAILURE).read_bytes())
        failed, = [row for row in matrix['runs'] if row['failures']]
        self.assertEqual((failed['schedule']['seed'], failed['schedule']['repetition']), (43, 7))
        samples = failed['result']['resource_trace']['process_rss_samples_us']
        gaps = [b[0] - a[0] for a, b in zip(samples, samples[1:])]
        self.assertEqual([gap for gap in gaps if gap > 50000], [107517, 67050])
        self.assertEqual(failed['failures'], ['sampling outside budget: 107.517 (max 50)'])

    def test_sampling_holds_survive_changed_inputs_without_private_history(self):
        inputs = runpy.run_path(str(ROOT / 'tools/product-check.py'))['inputs']()
        for path, candidate, gap in (
                (ISSUER_RECORDING_FAILURE, '8b3fba2001b443a20560bf27addae910cc5bbd72', 107.517),
                (ISSUER_EXPIRY_FAILURE, 'ac3a76705cf80a1d9c928831a0e745c01a0354d1', 54.406),
                (LIVE_REVOCATION_FAILURE, 'ab1ce8307f6987565938f15f8e15581e69956aa3', 54.307),
                (REPLAY_FAILURE, '24e3ac184f1914cef148627b28f1c666688f17c1', 122.689),
                (RESTART_FAILURE, 'c27844661bbaeb87612d53d2572c9fadbf653644', 102.408),
                (CLAIM_FAILURE, '1264b14c2a9d6d0496bd5e75dd695d94bcc51b5c', 90.685),
                (RECORD_FAILURE, '8c7517e9cac09b8554133c3f7aba1716c49c8043', 60.325)):
            matrix = json.loads((ROOT / path).read_bytes())
            self.assertNotEqual(matrix['input_sha256'], inputs)
            self.assertEqual(matrix['candidate'], candidate)
            self.assertEqual(len(matrix['runs']), 30)
            failures = [row for row in matrix['runs'] if row['failures']]
            self.assertEqual(len(failures), 1)
            self.assertEqual(failures[0]['result']['resources']['max_sample_gap_ms'], gap)
        history = AUDIT['qualification_history']({'input_sha256': inputs}, {}, {})
        self.assertFalse(history['eligible'])
        ids = {row['id'] for row in history['blockers']}
        self.assertTrue({'local-1264b14-native-sampling', 'local-8c7517e-native-sampling',
                         'local-c278446-native-sampling', 'ci-52367613699-native-sampling',
                         'local-ab1ce83-native-sampling', 'local-ac3a767-native-sampling',
                         'local-8b3fba2-native-sampling'} <= ids)

    def test_retained_normal_sampling_failure_matches_complete_matrix(self):
        witness = json.loads((ROOT / 'docs/research/qualification/publication-sampling-failure.json').read_text())
        raw = (ROOT / witness['source_report_path']).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), witness['source_report_sha256'])
        matrix = json.loads(raw)
        self.assertFalse(matrix['all_runs_passed'])
        self.assertEqual(matrix['input_sha256'], witness['input_sha256'])
        self.assertEqual(matrix['candidate'], witness['candidate'])
        self.assertEqual(len(matrix['runs']), 30)
        failed = [row for row in matrix['runs'] if row['failures']]
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0]['schedule'], witness['failed_schedule'])
        self.assertEqual(failed[0]['failures'], witness['failures'])
        self.assertEqual(failed[0]['result']['resources']['raw_sample_sha256'], witness['raw_sample_sha256'])
        self.assertGreater(failed[0]['result']['resources']['max_sample_gap_ms'], 50)

    def test_private_history_is_reported_separately_from_current_coverage(self):
        report, normal, interrupted = self.fixture()
        interrupted['unresolved_prior_same_input_failure'] = True
        result = AUDIT['audit'](report, normal, interrupted)
        self.assertTrue(result['failure_matrix_covered'])
        self.assertFalse(result['m2_qualified'])
        self.assertIn('interrupted-private-same-input-failure',
                      [row['id'] for row in result['qualification_history']['blockers']])

    def test_complete_promotion_interval_counts_one_commit_and_all_phases(self):
        result = self.measurement()
        self.assertEqual(result['governing_promotions'], 1)
        self.assertEqual(result['elapsed_ns'], 10000000000)
        self.assertEqual(result['promotions_per_second'], .1)
        self.assertEqual(result['negative_validation_observed_ns'] + result['repair_preparation_ns'] + result['positive_validation_observed_ns'], result['elapsed_ns'])
        self.assertFalse(result['numeric_target_met'])
        self.assertFalse(result['qualified_for_admitted_workload'])

    def test_invalid_clock_and_same_revision_cannot_measure_promotion(self):
        for window in (dict(started_ns=True, negative_observed_ns=2, repair_ready_ns=3, promoted_observed_ns=4),
                       dict(started_ns=1, negative_observed_ns=3, repair_ready_ns=2, promoted_observed_ns=4)):
            with self.assertRaises(ValueError):
                self.measurement(window=window)
        with self.assertRaises(ValueError):
            self.measurement(accepted='1'*64)

    def test_duplicate_positive_or_foreign_base_cannot_count(self):
        predicates = [dict(passed=True, purpose='governing-acceptance', composition_id='3'*64, base_revision='1'*64)] * 2
        with self.assertRaises(ValueError):
            self.measurement(predicates=predicates)
        with self.assertRaises(ValueError):
            self.measurement(initial='a'*64)

    def test_skipped_or_missing_critical_test_blocks_coverage(self):
        report, normal, interrupted = self.fixture()
        removed = 'internal/store:TestHeadCASAndActualCommitFailure'
        report['passed_tests_including_subtests_and_fuzz_seeds'] = [name for name in report['passed_tests_including_subtests_and_fuzz_seeds'] if not name.endswith(removed)]
        result = AUDIT['audit'](report, normal, interrupted)
        row = next(row for row in result['cases'] if row['id'] == 'source-cas-rollback')
        self.assertFalse(row['covered'])
        self.assertIn(removed, row['missing_tests'])
        self.assertFalse(result['failure_matrix_covered'])
        self.assertFalse(result['m2_qualified'])

    def test_duplicate_native_schedule_cannot_cover_matrix(self):
        report, normal, interrupted = self.fixture()
        normal['runs'][1]['schedule'] = copy.deepcopy(normal['runs'][0]['schedule'])
        result = AUDIT['audit'](report, normal, interrupted)
        self.assertFalse(next(row for row in result['cases'] if row['id'] == 'native-complete-lifecycles')['covered'])

    def test_unproved_retirement_cannot_hide_behind_passed_flag(self):
        report, normal, interrupted = self.fixture()
        interrupted['runs'][0]['result']['resources']['interrupted_window']['retired_sessions'][0]['absent'] = False
        result = AUDIT['audit'](report, normal, interrupted)
        self.assertFalse(next(row for row in result['cases'] if row['id'] == 'native-interrupted-lifecycles')['covered'])

    def test_mixed_candidate_cannot_be_audited(self):
        report, normal, interrupted = self.fixture()
        interrupted['candidate'] = 'foreign-candidate'
        with self.assertRaisesRegex(ValueError, 'mixed-candidate'):
            AUDIT['audit'](report, normal, interrupted)

    def test_promotion_rate_and_revision_replay_are_independently_recomputed(self):
        _, normal, _ = self.fixture()
        normal['runs'][0]['result']['promotion']['promotions_per_second'] = 1000
        with self.assertRaises(ValueError):
            AUDIT['promotion_summary'](normal, json.loads(AUDIT['BUDGETS'].read_text()))
        _, normal, _ = self.fixture()
        normal['runs'].append(copy.deepcopy(normal['runs'][0]))
        with self.assertRaises(ValueError):
            AUDIT['promotion_summary'](normal, json.loads(AUDIT['BUDGETS'].read_text()))

    def test_fast_mechanism_fixture_does_not_admit_different_workload(self):
        _, normal, _ = self.fixture()
        for index, row in enumerate(normal['runs']):
            result = row['result']
            window = dict(started_ns=1, negative_observed_ns=2, repair_ready_ns=3, promoted_observed_ns=4)
            result['promotion'] = self.measurement(window=window, accepted=result['accepted_revision'],
                                                   dimensions=dict(builders=8, source_files=50, max_source_file_bytes=65536))
        summary = AUDIT['promotion_summary'](normal, json.loads(AUDIT['BUDGETS'].read_text()))
        self.assertTrue(summary['all_numeric_targets_met'])
        self.assertFalse(summary['qualified'])

    def test_duplicate_catalog_case_is_rejected(self):
        report, normal, interrupted = self.fixture()
        catalog = json.loads(AUDIT['CATALOG'].read_text())
        catalog['cases'].append(copy.deepcopy(catalog['cases'][0]))
        with self.assertRaises(ValueError):
            AUDIT['audit'](report, normal, interrupted, catalog=catalog)

    def test_changed_report_digest_is_rejected(self):
        report, _, _ = self.fixture()
        report['input_sha256'] = runpy.run_path(str(ROOT / 'tools/product-check.py'))['inputs']()
        report['compiled_qualification']['report_sha256'] = '0'*64
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'work-results.json'
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, 'digest'):
                AUDIT['load_bound_report'](path)

    def test_embedded_completion_claim_must_match_recomputed_evidence(self):
        report, normal, interrupted = self.fixture()
        report['m2_qualification'] = dict(m2_qualified=True)
        main = AUDIT['main']
        with mock.patch.dict(main.__globals__, load_bound_report=lambda _: (report, normal, interrupted)):
            with mock.patch('sys.argv', ['qualification-audit.py']), self.assertRaisesRegex(SystemExit, 'embedded M2 audit differs'):
                main()
