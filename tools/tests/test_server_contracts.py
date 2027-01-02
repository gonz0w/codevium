# SPDX-License-Identifier: BSD-3-Clause
"""Independent evidence cannot accept exit-zero with a missing/zero RSS emitter."""
import importlib.util
import ast
import json
from types import SimpleNamespace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location('server_contracts', Path(__file__).resolve().parents[1] / 'server-contracts.py')
SERVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SERVER)


def output(peaks=(16777216, 33554432, 16777216), control=67108864):
    return '\n'.join([f'Linux API process {i} kernel high-water RSS bytes: {n}' for i, n in enumerate(peaks, 1)] +
                     [f'Linux control kernel high-water RSS bytes: {control}',
                      f'conservative sum of all API process high-water RSS bytes (including restart): {sum(peaks)}'])


class NativeServerEvidence(unittest.TestCase):
    revocation = ('same-key heartbeat revocation: A denied lookups 2, denied replays 2, '
                  'B exact lookups 2, exact replays 2, restored lookups 4, restored replays 4, '
                  'matched tables 34 in both phases')

    heartbeat_waits = (
        'heartbeat membership wait commit=false: same waiters 4, B exact lookups 2, B exact replays 2, '
        'A original lookups 2, A original replays 2, matched tables 34',
        'heartbeat membership wait commit=true: same waiters 4, B exact lookups 2, B exact replays 2, '
        'A scope-rejected lookups 2, A scope-rejected replays 2, matched tables 34',
    )

    renewal_waits = (
        'fresh heartbeat wait commit=true: same waiters 2, B exact lookups 2, B exact replays 2, '
        'A scope-rejected 2, receipts 0, matched tables 34',
        'fresh heartbeat wait commit=false: same waiters 2, B exact lookups 2, B exact replays 2, '
        'A renewed 1, exact replay 1, receipts 1, matched tables 34',
    )

    def test_disk_stream_requires_current_complete_sample(self):
        child = Mock()
        child.stdin.write.return_value = 2
        with patch.object(SERVER.select, 'select', return_value=([child.stdout], [], [])):
            child.stdout.read.side_effect = [b'2 123', b'4 4194304\n']
            self.assertEqual(SERVER.disk_sample(child, 2), (1234, 4 << 30))
            for raw in (b'', b'1 1234 4194304\n', b'2 0 4194304\n', b'2 100 -1\n',
                        b'2 1 1\n3 2 2\n', b'x' * 129):
                child.stdout.read.side_effect = [raw]
                with self.assertRaises(ValueError):
                    SERVER.disk_sample(child, 2)
        with patch.object(SERVER.select, 'select', return_value=([], [], [])), self.assertRaises(TimeoutError):
            SERVER.disk_sample(child, 2)

    def test_disk_stream_failure_is_not_a_clean_stop(self):
        with patch.object(SERVER.subprocess, 'Popen') as popen:
            child = popen.return_value.__enter__.return_value
            child.wait.return_value = 1
            with self.assertRaisesRegex(RuntimeError, 'session failed'):
                with SERVER.disk_reader(None, 'owned', True, 120):
                    pass
            child.wait.assert_called_once_with(timeout=3)
            child.poll.return_value = None
            with self.assertRaises(TimeoutError):
                with SERVER.disk_reader(None, 'owned', True, 120):
                    raise TimeoutError()
            child.kill.assert_called_once()

    def test_read_api_inventory_includes_client_worker_and_service_fixtures(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            included = ['internal/source/model.go', 'internal/server/schema.sql',
                        'cmd/codevium-client/main.go', 'internal/wire/worker.go',
                        'cmd/codevium-client/console.html', 'cmd/codevium-client/console.css',
                        'internal/serverclient/client.go', 'cmd/codevium-install/main.go',
                        'internal/worker/localvm/run.go', 'cmd/codevium-job-guest/main.go',
                        'internal/toolchain/version.go', 'internal/localrelease/release.go',
                        'internal/validation/model.go', 'examples/first-go-service/go.mod', 'examples/first-go-service/static/label.txt']
            for name in included + ['internal/server/local.log', 'docs/example.go']:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(name)
            captured = [p.relative_to(root).as_posix() for p in SERVER.read_api_source_paths(root)]
            self.assertEqual(captured, sorted(included))
            self.assertTrue(all(SERVER.is_read_api_source(name) for name in captured))
            self.assertFalse(SERVER.is_read_api_source('internal/server/local.log'))

    def test_production_case_is_explicit_and_requires_the_workflow_fixture(self):
        self.assertEqual(SERVER.contract_test(False, False), 'TestPostgresMultiProcessPublicationRecoveryAPI')
        self.assertEqual(SERVER.contract_test(True, False), 'TestPostgresFirstWorkflowRecoveryAPI')
        self.assertEqual(SERVER.contract_test(True, True), 'TestPostgresProductionFirstWorkAPI')
        with self.assertRaises(ValueError):
            SERVER.contract_test(False, True)

    def test_production_proof_requires_exact_pass_and_both_markers(self):
        test = 'TestPostgresProductionFirstWorkAPI'
        passed = f'--- PASS: {test} (13.12s)'
        fetch = 'production client verified the checkpoint revision, tree and both Go service files'
        recovery = 'production first-work: --config replicas and replacement passed'
        full = '\n'.join((fetch, recovery, passed))
        SERVER.require_test_pass(full, test)
        for output in ('', full.replace('PASS', 'SKIP'), full.replace(test, 'TestPostgresFirstWorkflowRecoveryAPI'),
                       full.replace(fetch, ''), full.replace(recovery, ''), full + '\n' + passed):
            with self.subTest(output=output), self.assertRaises(ValueError):
                SERVER.require_test_pass(output, test)

    def test_leased_window_requires_process_mix_and_durable_proof(self):
        test = SERVER.contract_test(False, False, window='leased-preflight')
        self.assertEqual(test, 'TestPostgresLeasedPreflightAPI')
        self.assertEqual(SERVER.contract_test(False, False, window='leased-sustained'), 'TestPostgresLeasedSustainedAPI')
        mix = '[18000 7000 3500 7000 3500 7000 7000 3500 3500]'
        lines = [f'agent process {i} pid {i+100} identities 250 attempts 7500 peak RSS bytes 1234' for i in range(8)]
        lines.extend(['verified 60000 leased arrivals across 8 processes, 2000 owners and 200 projects, aggregate agent peak RSS bytes 9872',
                      f'scheduled {mix} verified {mix} errors map[]',
                      'replacement API verified leased checkpoint receipt',
                      'SQL live leases 2000 agents 2000 projects 200 charged 200 versions 11000 receipts 37500 '
                      '[heartbeat checkpoint upload publish] [18000 9000 7000 3500] revisions 23500',
                      f'--- PASS: {test} (100s)'])
        good = '\n'.join(lines)
        SERVER.require_test_pass(good, test)
        for before, after in [('pid 101', 'pid 102'), ('7500', '7400'), ('9872', '9873'), ('23500', '23499'),
                              ('live leases 2000', 'live leases 1999'), ('verified ' + mix, 'verified []')]:
            with self.assertRaises(ValueError):
                SERVER.require_test_pass(good.replace(before, after), test)
        for line in lines:
            with self.assertRaises(ValueError):
                SERVER.require_test_pass(good.replace(line, ''), test)

    def test_http_windows_reject_wrong_duration_and_missing_or_duplicate_proofs(self):
        for window, total in [('preflight', 60000), ('sustained', 990000)]:
            test = SERVER.contract_test(False, False, window=window)
            passed = f'--- PASS: {test} (1811s)'
            receipts = 2120 if window == 'preflight' else 3980
            marker = f'verified {total} scheduled HTTP outcomes, 2000 identities, 200 projects, {receipts} receipts in 90s'
            waves = 'warm read wave bounded=false verified=128 HTTP429=128\nwarm read wave bounded=true verified=256 HTTP429=0\n'
            proof = (waves if window == 'preflight' else '') + marker + '\n' + passed
            SERVER.require_test_pass(proof, test)
            for wrong in ('', marker.replace(str(total), '500'), marker * 2, marker.replace(str(receipts), '2000')):
                with self.assertRaises(ValueError):
                    SERVER.require_test_pass(proof.replace(marker, wrong), test)
            with self.assertRaises(ValueError):
                SERVER.require_test_pass(waves + proof, test)
            if window == 'preflight':
                for wrong in ('', waves.replace('verified=128', 'verified=127'),
                              waves.replace('verified=128 HTTP429=128', 'verified=256 HTTP429=0'),
                              waves.replace('verified=256 HTTP429=0', 'verified=255 HTTP429=1')):
                    with self.assertRaises(ValueError):
                        SERVER.require_test_pass(proof.replace(waves, wrong), test)
            with self.assertRaises(ValueError):
                SERVER.contract_test(False, False, resilience=True, window=window)

    def test_resilience_requires_its_own_run_and_all_proofs(self):
        case = SERVER.contract_test(False, False, resilience=True)
        self.assertEqual(case, 'TestPostgresResilienceAPI')
        for flags in ((True, False, False), (False, True, False), (False, False, True)):
            with self.assertRaises(ValueError):
                SERVER.contract_test(*flags, resilience=True)
        first = [5, 3, 6, 1, 2, 4, 7, 8, 9, 10]
        order = bytes(first + list(range(11, 201)) + first * 15)
        writes = []
        for i in range(0, 60000, 500):
            arrival = i + (i % 1000 == 0)
            ms = 2 * arrival if arrival < 15000 else (arrival + 15000 if arrival < 45000 else 2 * arrival - 30000)
            writes.append(f' {ms * 1000000}/{(ms + 2) * 1000000}/{"true" if i < 20000 else "false"}')
        markers = ['dispatch projects in ticket order ' + order.hex(),
                   'claim COMMIT lost: project 3 original receipt recovered, replay dispatch fenced',
                   'claimant killed before dispatch: project 6 original receipt recovered, replay dispatch fenced',
                   'four workers verified 350 claims, 200 projects, max opportunity gap 200,', 'fresh anchor refused restored authority, 34 application tables',
                   'client killed at first reply byte: peer receipt before replay, one 8192-byte charge, '
                   'peak RSS 20000000 bytes, elapsed 45000 us',
                   'scheduled completions during client loss: 20',
                   'client killed at quota wait: transaction retired, zero effects, peer unknown, '
                   'original key committed once, peak RSS 21000000 bytes, elapsed 1040000 us',
                   'scheduled completions during quota wait probe: 490',
                   'Linux control kernel high-water RSS bytes: 30000000',
                   'API killed at quota wait: unresolved PUT, zero effects, replacement committed once '
                   'and verified both seeds in 1100000 us',
                   'survivor completions during API recovery: 540',
                   'survivor and replacement verified 120 scheduled write acknowledgments, origins by key: ' +
                   'KS' * 48 + 'SS' + 'RS' * 11,
                   'scheduled calls 60016, retry/rejoin arrivals by odd lane:' +
                   ''.join(f' {47520+n}/{48064+n}' for n in range(1, 32, 2)),
                   'snapshot bracket ns 35000000000/35000500000, dispatch/completion/restored by key:' + ''.join(writes),
                   'restored new blobs by key ' + '1' * 10 + '0' * 80 + ', charged bytes 81920, '
                   'both APIs verified 90 new blobs, live charged bytes 737280',
                   'post-drain survivor/replacement exact 120/120 conflicts 120/120, '
                   'expired at start 72, snapshot keys 40, unchanged tables 34',
                   'publication membership wait commit=false, continued 2, blocked 2, verified 2, fresh 0, matched tables 34',
                   'project B committed during revocation in 12500 us, authorized 2, fresh 1, replays 1, reads verified 2, same waiters 4, new receipts 1, charged bytes 0',
                   'project B mixed retries during revocation: authorized 4, survivor/replacement exact 1/1, '
                   'body conflicts 1/1, receipt reads 1/1, unchanged tables 34',
                   'publication membership wait commit=true, continued 4, blocked 4, verified 4, fresh 2, matched tables 34',
                   'live revocation survivor/replacement warm receipts 1/1, '
                   'denied 3/3, allowed 3/3, unchanged tables 34',
                   'all 60000 scheduled responses verified, snapshot receipts 44, final receipts 126',
                   f'--- PASS: {case} (101s)']
        SERVER.require_test_pass('\n'.join(markers), case)
        proof = '\n'.join(markers)
        progress = next(line for line in markers if line.startswith('project B committed'))
        SERVER.require_test_pass(proof.replace('12500 us', '1000000 us'), case)
        for invalid in ('', progress + '\n' + progress, progress.replace('12500', '0'),
                        progress.replace('12500', '1000001'), progress.replace('verified', 'unknown'),
                        progress.replace('waiters 4', 'waiters 3'), progress.replace('receipts 1', 'receipts 2'),
                        progress.replace('authorized 2', 'authorized 1'), progress.replace('fresh 1', 'fresh 2'),
                        progress.replace('replays 1', 'replays 0'), progress.replace('verified 2', 'verified 1'),
                        progress.replace('bytes 0', 'bytes 8192')):
            with self.assertRaisesRegex(ValueError, 'project B progress'):
                SERVER.require_test_pass(proof.replace(progress, invalid), case)
        mixed = next(line for line in markers if line.startswith('project B mixed'))
        for invalid in ('', mixed + '\n' + mixed, mixed.replace('authorized 4', 'authorized 3'),
                        mixed.replace('exact 1/1', 'exact 2/0'), mixed.replace('conflicts 1/1', 'conflicts 0/2'),
                        mixed.replace('reads 1/1', 'reads 1/0'), mixed.replace('tables 34', 'tables 33')):
            with self.assertRaisesRegex(ValueError, 'mixed retries'):
                SERVER.require_test_pass(proof.replace(mixed, invalid), case)
        live = next(line for line in markers if line.startswith('live revocation'))
        for invalid in ('', live + '\n' + live, live.replace('1/1', '1/0'),
                        live.replace('denied 3/3', 'denied 2/3'),
                        live.replace('allowed 3/3', 'allowed 3/2'), live.replace('34', '35')):
            with self.assertRaisesRegex(ValueError, 'live revocation'):
                SERVER.require_test_pass(proof.replace(live, invalid), case)
        rollback, commit = (line for line in markers if line.startswith('publication membership wait'))
        for wait, opposite in ((rollback, commit), (commit, rollback)):
            count = '2' if wait == rollback else '4'
            for invalid in ('', wait + '\n' + wait, wait.replace('continued ' + count, 'continued 1'),
                            wait.replace('blocked ' + count, 'blocked 1'), wait.replace('verified ' + count, 'verified 1'),
                            wait.replace('fresh 0', 'fresh 1').replace('fresh 2', 'fresh 0'),
                            wait.replace('34', '33'), opposite):
                with self.assertRaisesRegex(ValueError, 'publication membership waits'):
                    SERVER.require_test_pass(proof.replace(wait, invalid), case)
        # Valid field values from the other decision must also fail.
        for field in ('continued', 'blocked', 'verified'):
            with self.assertRaisesRegex(ValueError, 'publication membership waits'):
                SERVER.require_test_pass(proof.replace(commit, commit.replace(field + ' 4', field + ' 2')), case)
        with self.assertRaisesRegex(ValueError, 'publication membership waits'):
            SERVER.require_test_pass(proof.replace(rollback, rollback.replace('fresh 0', 'fresh 2')), case)
        # The next write starts at 35.001 s. A snapshot that overlaps
        # its request can include or exclude it.
        overlapping = proof.replace('35000500000', '35002000000')
        SERVER.require_test_pass(overlapping, case)
        included = overlapping.replace(writes[40], writes[40].replace('false', 'true'))
        included = included.replace('44, final', '45, final')
        with self.assertRaisesRegex(ValueError, 'snapshot content'):
            SERVER.require_test_pass(included, case)
        included = included.replace('1' * 10 + '0' * 80, '1' * 11 + '0' * 79)
        included = included.replace('charged bytes 81920', 'charged bytes 90112')
        SERVER.require_test_pass(included.replace('snapshot keys 40', 'snapshot keys 41'), case)
        for old, new in [('exact 120/120', 'exact 119/120'), ('conflicts 120/120', 'conflicts 120/119'),
                         ('at start 72', 'at start 0'), ('at start 72', 'at start 120'),
                         ('snapshot keys 40', 'snapshot keys 39'), ('unchanged tables 34', 'unchanged tables 33')]:
            with self.assertRaisesRegex(ValueError, 'post-drain replay'):
                SERVER.require_test_pass(proof.replace(old, new), case)
        for old, new in [('1' * 10 + '0' * 80, '0' + '1' * 10 + '0' * 79),
                         ('charged bytes 81920', 'charged bytes 81919'),
                         ('verified 90 new blobs', 'verified 89 new blobs'),
                         ('live charged bytes 737280', 'live charged bytes 737281')]:
            with self.assertRaisesRegex(ValueError, 'snapshot content'):
                SERVER.require_test_pass(proof.replace(old, new), case)
        # Change membership without changing the count. Either error must fail.
        swapped = proof.replace(writes[0], writes[0].replace('true', 'false')).replace(
            writes[-1], writes[-1].replace('false', 'true'))
        with self.assertRaisesRegex(ValueError, 'snapshot boundary'):
            SERVER.require_test_pass(swapped, case)
        for old, new in [(writes[-1], ''), (writes[0], ' 0/1/true'), ('44, final', '45, final'),
                         ('35000500000', '34999999999'), (writes[-1], writes[-1].replace('false', 'true'))]:
            with self.assertRaises(ValueError):
                SERVER.require_test_pass(proof.replace(old, new), case)
        # A lane can rejoin on a fresh write, but cannot retry one.
        rejoined = '\n'.join(markers).replace('47521/48065', '47521/48001')
        with self.assertRaisesRegex(ValueError, 'peer write origins'):
            SERVER.require_test_pass(rejoined, case)
        SERVER.require_test_pass(rejoined.replace('KS' * 48 + 'SS', 'KS' * 48 + 'RS'), case)
        for marker in markers:
            for change in ('', marker + '\n' + marker):
                with self.assertRaises(ValueError):
                    SERVER.require_test_pass('\n'.join(markers).replace(marker, change), case)

        for old, new in [('45000 us', '5000001 us'), ('loss: 20', 'loss: 0'), ('receipts 126', 'receipts 125'),
                         ('1100000 us', '30000001 us'), ('recovery: 540', 'recovery: 0'),
                         ('recovery: 540', 'recovery: 552'), ('120 scheduled', '119 scheduled'),
                         ('origins by key: KS', 'origins by key: SS'), ('SSRS', 'SSKS'),
                         ('survivor and replacement', 'replacement'), ('KSSSRS', 'KSKSRS'),
                         ('47521/48065', '48001/48065'),
                         ('unresolved PUT', 'successful PUT'), ('60016', '60015'),
                         ('47521/48065', '47523/48067'), ('47521/48065', '47520/48064'),
                         ('47521/48065', '47521/47521'), ('47521/48065', '47521/60001'),
                         ('47521/48065', '1/48065'), (' 47521/48065', ''),
                         ('1040000 us', '5000001 us'), ('probe: 490', 'probe: 0'), ('zero effects', 'pending'),
                         ('21000000 bytes', '0 bytes'), ('30000000', '500000000'),
                         ('20000000 bytes', '0 bytes'), ('30000000', '520000000'), ('44, final', '124, final')]:
            with self.assertRaises(ValueError):
                SERVER.require_test_pass('\n'.join(markers).replace(old, new), case)
        for changed in (order[:-1], order[::-1], order[:-1] + b'\x01',
                        order[:200] + order[201:202] + order[200:201] + order[202:]):
            with self.assertRaises(ValueError):
                SERVER.require_test_pass('\n'.join(markers).replace(order.hex(), changed.hex()), case)
        with self.assertRaises(ValueError):
            SERVER.require_test_pass('\n'.join(markers).replace('gap 200', 'gap 199'), case)

    def test_expiry_requires_all_certificate_and_charter_waits(self):
        case = 'TestPostgresMultiProcessPublicationRecoveryAPI'
        passed = f'--- PASS: {case} (24.00s)'
        trials = ('leaf', 'intermediate', 'root')
        proof = [f'client {role} expiry during authentication: warm connections 2, body-mismatch 400 controls 2, '
                 'same membership waiters across DB deadline 2, identity-rejected 401 replies 2, matched tables 34'
                 for role in trials]
        proof.extend(f'client {role} expiry during publication: warm connections 2, fresh uploads 2, '
                     'same quota waiters across DB deadline 2, expired-authority 409 replies 2, matched tables 34'
                     for role in trials)
        proof.extend(f'client {role} expiry during receipt wait: warm connections 6, historical replays 2, '
                     'committed lookups 2, unknown lookups 2, same waiters across DB deadline 6, '
                     'scope-rejected 403 replies 6, charter live, matched tables 34' for role in trials)
        proof.extend(f'client {role} expiry during read wait: warm connections 6, content 200 controls 2, '
                     'missing 404 controls 2, discovery 200 controls 2, same waiters across DB deadline 6, '
                     'scope-rejected 403 replies 6, charter live, matched tables 34' for role in trials)
        proof.extend([
            'project charter expiry during receipt wait: warm connections 6, historical replays 2, '
            'committed lookups 2, unknown lookups 2, same waiters across DB deadline 6, '
            'scope-rejected 403 replies 6, authenticated empty pages 2, matched tables 34',
            'project charter expiry during read wait: warm connections 6, content 200 controls 2, '
            'missing 404 controls 2, discovery 200 controls 2, same waiters across DB deadline 6, '
            'scope-rejected 403 replies 6, authenticated empty pages 2, matched tables 34',
        ])
        proof.extend(f'client {role} expiry during empty discovery: warm connections 2, empty controls 2, '
                     'same waiters across DB deadline 2, scope-rejected 403 replies 2, charter live, matched tables 34'
                     for role in trials)
        proof.extend(f'{role} charter expiry during pagination: warm connections 2, cursor controls 2, '
                     'same waiters across DB deadline 2, scope-rejected 403 replies 2, survivor pages 2, '
                     'prior cursor checks 2, matched tables 34' for role in ('returned', 'lookahead'))
        heartbeat = ('same-key heartbeat: B committed in 1000000000 ns while A blocked, stale A unknown, '
                     'distinct commits 2, lookups 6, exact replays 4, matched tables 34')
        passed = '\n'.join(self.heartbeat_waits + self.renewal_waits) + '\n' + self.revocation + '\n' + heartbeat + '\n' + passed
        SERVER.require_test_pass('\n'.join([*proof, passed]), case)
        for i, line in enumerate(proof):
            if i < len(trials):
                faults = [line.replace('400', '403'), line.replace('401', '403')]
            elif i < 2 * len(trials):
                faults = [line.replace('409', '401'), line.replace('fresh uploads 2', 'fresh uploads 1'),
                          line.replace('expired-authority', 'expired-request'), line.replace('quota', 'membership')]
            else:
                faults = [line.replace('403', '401'), line.replace('scope-rejected', 'identity-rejected')]
                if 'during pagination:' in line:
                    faults.extend(line.replace(field + ' 2', field + ' 1') for field in
                                  ('cursor controls', 'survivor pages', 'prior cursor checks'))
                elif line.startswith('project charter'):
                    faults.extend([line.replace('authenticated empty pages 2', 'charter live'),
                                   line.replace('authenticated empty pages 2', 'authenticated empty pages 1')])
                else:
                    faults.append(line.replace('charter live, ', ''))
                if 'receipt wait:' in line:
                    faults.extend(line.replace(field + ' 2', field + ' 1') for field in
                                  ('historical replays', 'committed lookups', 'unknown lookups'))
                elif 'empty discovery:' in line:
                    faults.append(line.replace('empty controls 2', 'empty controls 1'))
                elif 'read wait:' in line:
                    faults.extend(line.replace(field, field + ' invalid') for field in
                                  ('content 200', 'missing 404', 'discovery 200'))
                    faults.append(line.replace('403 replies', '404 replies'))
            count = 6 if ' wait:' in line else 2
            for field in ('connections', 'deadline', 'replies'):
                faults.append(line.replace(f'{field} {count}', f'{field} {count - 1}'))
            for incomplete in ('', line + '\n' + line, proof[i-1], line.replace('34', '33'),
                               line + '0', proof[i-len(trials)], *faults):
                with self.subTest(trial=i, incomplete=incomplete), self.assertRaisesRegex(ValueError, 'expiry'):
                    records = proof.copy()
                    records[i] = incomplete
                    SERVER.require_test_pass('\n'.join([*records, passed]), case)

    def test_archived_fresh_renewals(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        run = archive / '71cb4777b3dc4665b85034bda2abb069'
        self.assertTrue(json.loads((run / 'result.json').read_bytes())['passed'])
        SERVER.require_test_pass((run / 'contracts.stdout').read_text(),
                                 'TestPostgresMultiProcessPublicationRecoveryAPI')

    def test_historical_replies_do_not_prove_fresh_renewals(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        run = archive / '5b4f7c43cd1e483181ee82a67450f0c8'
        self.assertTrue(json.loads((run / 'result.json').read_bytes())['passed'])
        previous = (run / 'contracts.stdout').read_text()

        def check(*lines):
            SERVER.require_test_pass('\n'.join([previous, *lines]), 'TestPostgresMultiProcessPublicationRecoveryAPI')

        with self.assertRaisesRegex(ValueError, 'fresh heartbeat wait'):
            check()
        check(*self.renewal_waits)
        for i, line in enumerate(self.renewal_waits):
            other = self.renewal_waits[1-i]
            fields = line.split(': ')[1].split(', ')
            for bad in ('', other, line + '\n' + line, line + ' extra',
                        line.replace('commit=true', 'commit=no').replace('commit=false', 'commit=yes'),
                        *(line.replace(field, field[:-1] + '9') for field in fields)):
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'fresh heartbeat wait'):
                    check(other, bad)

    def test_completed_revocation_does_not_prove_pending_heartbeat_order(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        run = archive / '6fed0d2e92254517bce03766d80f6622'
        self.assertTrue(json.loads((run / 'result.json').read_bytes())['passed'])
        case = 'TestPostgresMultiProcessPublicationRecoveryAPI'
        previous = (run / 'contracts.stdout').read_text()

        def check(*lines):
            SERVER.require_test_pass('\n'.join([*lines, previous]), case)

        check(*self.heartbeat_waits, *self.renewal_waits)
        with self.assertRaisesRegex(ValueError, 'heartbeat membership wait'):
            check()
        for i, line in enumerate(self.heartbeat_waits):
            other = self.heartbeat_waits[1-i]
            for bad in ('', other, line + '\n' + line, line + ' extra',
                        line.replace('original', 'denied').replace('scope-rejected', 'original'),
                        line.replace('same waiters 4', 'same waiters 3'),
                        line.replace('B exact lookups 2', 'B exact lookups 1'),
                        line.replace('B exact replays 2', 'B exact replays 1'),
                        line.replace('lookups 2, A', 'lookups 1, A'),
                        line.replace('replays 2, matched', 'replays 1, matched'),
                        line.replace('tables 34', 'tables 33')):
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'heartbeat membership wait'):
                    check(other, bad)

    def test_same_key_heartbeat_requires_revocation_on_both_apis(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        run = archive / 'aeb1a3c2a68342d3a536cb66209f3b0d'
        self.assertTrue(json.loads((run / 'result.json').read_bytes())['passed'])
        case = 'TestPostgresMultiProcessPublicationRecoveryAPI'
        historical = '\n'.join([*self.heartbeat_waits, *self.renewal_waits, (run / 'contracts.stdout').read_text()])
        marker = self.revocation
        passed = '--- PASS: ' + case + ' ('

        def check(proof):
            SERVER.require_test_pass(historical.replace(passed, proof + '\n' + passed, 1), case)

        check(marker)
        for bad in ('', marker + '\n' + marker, marker + ' extra', marker.replace('A denied', 'B denied'),
                    marker.replace('B exact', 'A exact'), marker.replace('both phases', 'one phase'),
                    *(marker.replace(field, field[:-1] + '1') for field in (
                        'denied lookups 2', 'denied replays 2', 'exact lookups 2', 'exact replays 2',
                        'restored lookups 4', 'restored replays 4', 'matched tables 34'))):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'same-key heartbeat revocation'):
                check(bad)

    def test_pagination_run_does_not_prove_same_key_heartbeat(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        run = archive / 'ba21744f9ccd46dcb0a8a8cf6dd391ac'
        self.assertTrue(json.loads((run / 'result.json').read_bytes())['passed'])
        case = 'TestPostgresMultiProcessPublicationRecoveryAPI'
        stdout = (run / 'contracts.stdout').read_text()
        stdout += '\n' + '\n'.join([self.revocation, *self.heartbeat_waits, *self.renewal_waits])
        marker = ('same-key heartbeat: B committed in 123456 ns while A blocked, stale A unknown, '
                  'distinct commits 2, lookups 6, exact replays 4, matched tables 34')
        SERVER.require_test_pass(stdout + '\n' + marker, case)
        for bad in ('', marker + '\n' + marker, marker + '0', marker.replace('123456', '1000000001'),
                    marker.replace('123456', '0'), marker.replace('while A blocked', 'after release'),
                    marker.replace('unknown', 'committed'), marker.replace('commits 2', 'commits 1'),
                    marker.replace('lookups 6', 'lookups 5'), marker.replace('replays 4', 'replays 3'),
                    marker.replace('tables 34', 'tables 33')):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'same-key heartbeat'):
                SERVER.require_test_pass(stdout + '\n' + bad, case)

    def test_charter_wait_run_does_not_prove_empty_discovery_expiry(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        run = archive / '00cdd4229e814bb0a8d4e8e034cbd037'
        self.assertTrue(json.loads((run / 'result.json').read_bytes())['passed'])
        with self.assertRaisesRegex(ValueError, 'client leaf expiry during empty discovery'):
            SERVER.require_test_pass((run / 'contracts.stdout').read_text(),
                                     'TestPostgresMultiProcessPublicationRecoveryAPI')

    def test_chain_wait_run_does_not_prove_charter_expiry(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        run = archive / 'abe52a8996f749d593b5044ff9b1fd7c'
        self.assertTrue(json.loads((run / 'result.json').read_bytes())['passed'])
        with self.assertRaisesRegex(ValueError, 'project charter expiry during receipt wait'):
            SERVER.require_test_pass((run / 'contracts.stdout').read_text(),
                                     'TestPostgresMultiProcessPublicationRecoveryAPI')

    def test_receipt_run_does_not_prove_read_expiry(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        run = archive / 'c481308d0e4e4f83b4b53c62a8b9136c'
        self.assertTrue(json.loads((run / 'result.json').read_bytes())['passed'])
        with self.assertRaisesRegex(ValueError, 'client leaf expiry during read wait'):
            SERVER.require_test_pass((run / 'contracts.stdout').read_text(),
                                     'TestPostgresMultiProcessPublicationRecoveryAPI')

    def test_quota_run_does_not_prove_receipt_wait_expiry(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        run = archive / '1912392ff62647c2aa882d461f6ac487'
        self.assertTrue(json.loads((run / 'result.json').read_bytes())['passed'])
        with self.assertRaisesRegex(ValueError, 'client leaf expiry during receipt wait'):
            SERVER.require_test_pass((run / 'contracts.stdout').read_text(),
                                     'TestPostgresMultiProcessPublicationRecoveryAPI')

    def test_authentication_run_does_not_prove_quota_expiry(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        run = archive / 'a2646a6b6c394b43a10d853ef71f0db6'
        self.assertTrue(json.loads((run / 'result.json').read_bytes())['passed'])
        with self.assertRaisesRegex(ValueError, 'client leaf expiry during publication'):
            SERVER.require_test_pass((run / 'contracts.stdout').read_text(),
                                     'TestPostgresMultiProcessPublicationRecoveryAPI')

    def test_leaf_run_does_not_prove_issuer_expiry(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        run = archive / '1f378e306be54c4589526e7192c51a1a'
        self.assertTrue(json.loads((run / 'result.json').read_bytes())['passed'])
        with self.assertRaisesRegex(ValueError, 'client intermediate expiry'):
            SERVER.require_test_pass((run / 'contracts.stdout').read_text(),
                                     'TestPostgresMultiProcessPublicationRecoveryAPI')

    def test_mixed_retries_match_publication_inputs_and_binaries(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        loss = archive / 'fd7e117bb72b4166900fadbae1b8e945'
        publication = archive / 'f49d3c54b6944755a136744963e82329'
        for name in ('inputs.json', 'binaries.json', 'candidate.json'):
            self.assertEqual((loss / name).read_bytes(), (publication / name).read_bytes())
        for run in (loss, publication):
            self.assertTrue(json.loads((run / 'result.json').read_bytes())['passed'])
        SERVER.require_test_pass((loss / 'contracts.stdout').read_text(), 'TestPostgresResilienceAPI')
        with self.assertRaisesRegex(ValueError, 'client leaf expiry'):
            SERVER.require_test_pass((publication / 'contracts.stdout').read_text(),
                                     'TestPostgresMultiProcessPublicationRecoveryAPI')

    def test_duplicate_commit_alone_does_not_prove_mixed_retries(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        loss = archive / '4f3cf50845654179ba339213071d1d72'
        publication = archive / 'fe38bb5173e642aaa7052d5cca3d00ef'
        self.assertEqual((loss / 'inputs.json').read_bytes(), (publication / 'inputs.json').read_bytes())
        for run, case in ((loss, 'TestPostgresResilienceAPI'),
                          (publication, 'TestPostgresMultiProcessPublicationRecoveryAPI')):
            self.assertTrue(json.loads((run / 'result.json').read_text())['passed'])
            if run == loss:
                with self.assertRaisesRegex(ValueError, 'mixed retries'):
                    SERVER.require_test_pass((run / 'contracts.stdout').read_text(), case)
            else:
                with self.assertRaisesRegex(ValueError, 'client leaf expiry'):
                    SERVER.require_test_pass((run / 'contracts.stdout').read_text(), case)

    def test_earlier_progress_runs_do_not_prove_concurrent_duplicates(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        pairs = [
            ('9ff540155a4b4d48a4d2ea4cfae03d75', '7891b9b794cc4802ac9d93637a67af98'),
            ('f2b3f955b6a94ef987ae6e20cdeaf035', '95f48ed1f24e4bcab21fb3ae54121cec'),
        ]
        for loss_id, publication_id in pairs:
            with self.subTest(loss=loss_id):
                loss, publication = archive / loss_id, archive / publication_id
                self.assertEqual((loss / 'inputs.json').read_bytes(), (publication / 'inputs.json').read_bytes())
                for run in (loss, publication):
                    self.assertTrue(json.loads((run / 'result.json').read_text())['passed'])
                with self.assertRaisesRegex(ValueError, 'project B progress'):
                    SERVER.require_test_pass((loss / 'contracts.stdout').read_text(), 'TestPostgresResilienceAPI')
                with self.assertRaisesRegex(ValueError, 'client leaf expiry'):
                    SERVER.require_test_pass((publication / 'contracts.stdout').read_text(),
                                             'TestPostgresMultiProcessPublicationRecoveryAPI')

    def test_replay_only_runs_do_not_establish_fresh_revocation(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        pairs = [
            ('dcf5a8b72242488f90b3cae40e87d796', '384467f7e43747c38e310cb49fac8ed0'),
            ('00d26535632747709cec0715a09675be', '1d85c3693b5245c0930f00331ca6681d'),
        ]
        for loss_id, publication_id in pairs:
            with self.subTest(loss=loss_id):
                loss, publication = archive / loss_id, archive / publication_id
                self.assertEqual((loss / 'inputs.json').read_bytes(), (publication / 'inputs.json').read_bytes())
                for run in (loss, publication):
                    self.assertTrue(json.loads((run / 'result.json').read_text())['passed'])
                with self.assertRaisesRegex(ValueError, 'publication membership waits'):
                    SERVER.require_test_pass((loss / 'contracts.stdout').read_text(), 'TestPostgresResilienceAPI')

    def test_live_revocation_matches_publication_and_preserves_first_failure(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        failed = archive / '839ea7a4afc043c1b6c129416b530c4c'
        loss = archive / '24275048a3c745279c5a171b19a3136e'
        publication = archive / '2bf231ccf32f4c45ba87fd231c7512b1'
        self.assertFalse(json.loads((failed / 'result.json').read_text())['passed'])
        original = (failed / 'contracts.stdout').read_text()
        self.assertIn('replay/0:1', original)
        with self.assertRaises(ValueError):
            SERVER.require_test_pass(original, 'TestPostgresResilienceAPI')
        self.assertEqual((loss / 'inputs.json').read_bytes(), (publication / 'inputs.json').read_bytes())
        for run in (loss, publication):
            self.assertTrue(json.loads((run / 'result.json').read_text())['passed'])
        with self.assertRaisesRegex(ValueError, 'publication membership waits'):
            SERVER.require_test_pass((loss / 'contracts.stdout').read_text(), 'TestPostgresResilienceAPI')

    def test_replay_continuity_matches_publication_inputs(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        loss = archive / '4145307568d74d23bd32a9af4dd1a8a3'
        publication = archive / 'f979d193de1c45f6abcc747738bce06c'
        self.assertEqual((loss / 'inputs.json').read_bytes(), (publication / 'inputs.json').read_bytes())
        for run in (loss, publication):
            self.assertTrue(json.loads((run / 'result.json').read_text())['passed'])
        with self.assertRaisesRegex(ValueError, 'live revocation'):
            SERVER.require_test_pass((loss / 'contracts.stdout').read_text(), 'TestPostgresResilienceAPI')

    def test_snapshot_content_matches_publication_inputs(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        loss = archive / 'e528aa86c6194109a4621f3732a7379f'
        publication = archive / '8ab09bdbcc6b46708305ff1cb9e868e1'
        self.assertEqual((loss / 'inputs.json').read_bytes(), (publication / 'inputs.json').read_bytes())
        for run in (loss, publication):
            self.assertTrue(json.loads((run / 'result.json').read_text())['passed'])
        with self.assertRaisesRegex(ValueError, 'post-drain replay'):
            SERVER.require_test_pass((loss / 'contracts.stdout').read_text(), 'TestPostgresResilienceAPI')

    def test_snapshot_receipts_match_publication_inputs(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        loss = archive / 'daed5e9c0df4430093305b8442a118bf'
        publication = archive / '6eefa36930594058875defadd0a57a97'
        self.assertEqual((loss / 'inputs.json').read_bytes(), (publication / 'inputs.json').read_bytes())
        for run in (loss, publication):
            self.assertTrue(json.loads((run / 'result.json').read_text())['passed'])
        with self.assertRaisesRegex(ValueError, 'snapshot content'):
            SERVER.require_test_pass((loss / 'contracts.stdout').read_text(), 'TestPostgresResilienceAPI')

    def test_peer_receipts_match_publication_inputs(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        loss = archive / '4d93fc1a14964c6dbef258c3ccf168ba'
        publication = archive / '950b9cf2037445bfaa0b1789d48c7e38'
        self.assertEqual((loss / 'inputs.json').read_bytes(), (publication / 'inputs.json').read_bytes())
        for run in (loss, publication):
            self.assertTrue(json.loads((run / 'result.json').read_text())['passed'])
        with self.assertRaisesRegex(ValueError, 'snapshot receipt trace'):
            SERVER.require_test_pass((loss / 'contracts.stdout').read_text(), 'TestPostgresResilienceAPI')

    def test_live_routing_retains_latency_failure_and_matches_publication(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        failed = archive / '8570a09632cb46f29b11d510b06e59e4'
        self.assertFalse(json.loads((failed / 'result.json').read_text())['passed'])
        self.assertIn('steady HTTP component budget exceeded', (failed / 'contracts.stdout').read_text())
        loss = archive / '3bbed19a6233470f81b929d5bd86be44'
        publication = archive / 'a5f6e0f8fbfc4a7ab35160f108abd93d'
        self.assertEqual((loss / 'inputs.json').read_bytes(), (publication / 'inputs.json').read_bytes())
        for run in (loss, publication):
            self.assertTrue(json.loads((run / 'result.json').read_text())['passed'])
        with self.assertRaisesRegex(ValueError, 'peer write origins'):
            SERVER.require_test_pass((loss / 'contracts.stdout').read_text(), 'TestPostgresResilienceAPI')

    def test_api_loss_during_traffic_matches_publication_inputs(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        loss = archive / '5b0638e1a97247dfb3abb90575bf1044'
        publication = archive / 'd897dc4c2d724742af7a938261e14c00'
        self.assertEqual((loss / 'inputs.json').read_bytes(), (publication / 'inputs.json').read_bytes())
        for run in (loss, publication):
            self.assertTrue(json.loads((run / 'result.json').read_text())['passed'])
        with self.assertRaisesRegex(ValueError, 'API handoff trace'):
            SERVER.require_test_pass((loss / 'contracts.stdout').read_text(), 'TestPostgresResilienceAPI')

    def test_client_loss_alone_cannot_prove_api_recovery(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        loss = archive / 'ae5609e5bf404266934477be61bae3bd'
        publication = archive / '94e17b7ee92349d68bcf4851aea019f5'
        self.assertEqual((loss / 'inputs.json').read_bytes(), (publication / 'inputs.json').read_bytes())
        for run in (loss, publication):
            self.assertTrue(json.loads((run / 'result.json').read_text())['passed'])
        with self.assertRaisesRegex(ValueError, 'client loss proof'):
            SERVER.require_test_pass((loss / 'contracts.stdout').read_text(), 'TestPostgresResilienceAPI')

    def test_reply_loss_alone_cannot_prove_precommit_recovery(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        loss = archive / '083b88adf7ac4da0a939447e6b06942c'
        publication = archive / 'a5b662acd04e4b1b9eaa6daa568128fb'
        self.assertEqual((loss / 'inputs.json').read_bytes(), (publication / 'inputs.json').read_bytes())
        for run in (loss, publication):
            self.assertTrue(json.loads((run / 'result.json').read_text())['passed'])
        with self.assertRaisesRegex(ValueError, 'client loss proof'):
            SERVER.require_test_pass((loss / 'contracts.stdout').read_text(), 'TestPostgresResilienceAPI')

    def test_archived_claim_loss_and_fairness_failure(self):
        archive = Path(__file__).resolve().parents[2] / 'docs/implementation/server-read-api/evidence'
        passed = archive / 'c5cb07ebc1654eb390f8cd6fdb236035'
        failed = archive / 'd7a6a96f02dd487199acd281488ee602'
        publication = archive / 'f9d242b1a8994043a66e7bfc9a38653b'
        case = SERVER.contract_test(False, False, resilience=True)
        self.assertEqual((passed / 'inputs.json').read_bytes(), (publication / 'inputs.json').read_bytes())
        self.assertTrue(json.loads((passed / 'result.json').read_text())['passed'])
        historical = (passed / 'contracts.stdout').read_text()
        SERVER.check_turn_order(historical)
        with self.assertRaisesRegex(ValueError, 'client loss proof'):
            SERVER.require_test_pass(historical, case)
        self.assertFalse(json.loads((failed / 'result.json').read_text())['passed'])
        output = (failed / 'contracts.stdout').read_text()
        self.assertIn('worker fairness/accounting <nil> 350 350 4 400 200 350 201', output)
        with self.assertRaises(ValueError):
            SERVER.require_test_pass(output, case)

    def test_worker_custody_uses_its_own_case_and_exact_measurement(self):
        test = SERVER.contract_test(False, False, True)
        self.assertEqual(test, 'TestPostgresWorkerRecoveryAPI')
        for flags in ((True, False), (False, True), (True, True)):
            with self.assertRaises(ValueError):
                SERVER.contract_test(*flags, True)
        marker = 'lost finish COMMIT reply, fresh worker pool and replacement API recovered 5800106 identical bytes over mTLS'
        passed = f'--- PASS: {test} (1.23s)'
        SERVER.require_test_pass(marker + '\n' + passed, test)
        for text in (marker, passed, marker + '\n' + marker + '\n' + passed):
            with self.assertRaises(ValueError):
                SERVER.require_test_pass(text, test)
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / 'artifact'
            with file.open('wb') as out:
                out.truncate(5800106)
            with self.assertRaisesRegex(ValueError, 'differs'):
                SERVER.worker_input(file)
            link = file.with_suffix('.link')
            link.symlink_to(file)
            with self.assertRaisesRegex(ValueError, 'regular'):
                SERVER.worker_input(link)

    def test_complete_positive_record(self):
        self.assertEqual(SERVER.resource_evidence(output())['conservative_api_peak_sum_bytes'], 67108864)

    def test_workflow_requires_both_admin_peaks_in_combined_total(self):
        admin = 'Linux Admin process {} kernel high-water RSS bytes: 8192'
        raw = output().replace('including restart): 67108864', 'including restart): 67125248')
        full = '\n'.join((raw, admin.format(1), admin.format(2)))
        result = SERVER.resource_evidence(full, True)
        self.assertEqual(result['admin_kernel_high_water_bytes'], {'1': 8192, '2': 8192})
        for invalid in (raw, full.replace('Admin process 2', 'Admin process 1'),
                        full.replace('8192', '0'), full.replace('67125248', '67108864')):
            with self.subTest(raw=invalid), self.assertRaises(ValueError):
                SERVER.resource_evidence(invalid, True)
        with self.assertRaises(ValueError):
            SERVER.resource_evidence(full)

    def test_workflow_completes_only_after_its_service_cgroup_disappears(self):
        owner = dict(name='codevium-b02-test', directory='/var/tmp/codevium-b02-test')
        unit = owner['name'] + '-workflow.service'
        group = '/user.slice/user@1000.service/app.slice/' + unit
        for member, absent in [('0::' + group, True), ('0::/other.service', True),
                               ('0::' + group, False)]:
            with self.subTest(member=member, absent=absent):
                def remote(argv, **kwargs):
                    if argv[0] == 'systemd-run':
                        self.assertIn('--property=KillMode=control-group', argv)
                        self.assertIn('--property=RuntimeMaxSec=125s', argv)
                        return SimpleNamespace(returncode=0)
                    if argv[0] == 'cat':
                        return SimpleNamespace(stdout=member)
                    self.assertEqual(argv, ['test', '!', '-e', '/sys/fs/cgroup' + group])
                    if not absent:
                        raise RuntimeError('live cgroup')
                lab = SimpleNamespace(remote=remote)
                if absent and member == '0::' + group:
                    self.assertEqual(SERVER.run_first_workflow(lab, owner, ['true'])[1], group)
                else:
                    with self.assertRaises(RuntimeError):
                        SERVER.run_first_workflow(lab, owner, ['true'])

    def test_exit_zero_with_zero_or_missing_emitter_fails(self):
        for raw in ['PASS', output((0, 0, 0)), output().replace('Linux API process 2', 'missing process 2')]:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                SERVER.resource_evidence(raw)

    def test_duplicates_inconsistent_sum_and_resource_caps_fail(self):
        for raw in [output() + '\nLinux API process 1 kernel high-water RSS bytes: 1',
                    output() + '\nLinux API process 4 kernel high-water RSS bytes: 1',
                    output().replace('including restart): 67108864', 'including restart): 1'),
                    output((536870913, 1, 1)), output((536870912, 536870912, 1)),
                    output(control=0), output(control=536870913)]:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                SERVER.resource_evidence(raw)


class ObserverCompletion(unittest.TestCase):
    def test_both_modes_require_complete_observation_before_cleanup(self):
        sample = {'elapsed_seconds': 2, 'owned_data_bytes': 1234, 'vm_free_bytes': 5 << 30}
        for first_workflow in (False, True):
            for case in ('healthy', 'missing', 'error_only', 'error_after_sample', 'late_breach', 'still_running'):
                with self.subTest(first_workflow=first_workflow, case=case), tempfile.TemporaryDirectory() as tmp:
                    directory = Path(tmp)
                    (directory / 'owner.json').write_text('{}')
                    private = directory / 'private.env'
                    private.touch(mode=0o600)
                    result = {'passed': True}
                    samples = [] if case in ('missing', 'error_only') else [sample]
                    breaches = []
                    observer = Mock()
                    observer.is_alive.return_value = case == 'still_running'

                    def finish_sample(timeout):
                        if case in ('error_only', 'error_after_sample'):
                            samples.append({'observer_error': 'TimeoutError'})
                        if case == 'late_breach':
                            breaches.append('data/free disk budget exceeded')

                    observer.join.side_effect = finish_sample
                    lab = Mock()
                    with patch.object(SERVER, 'stop_first_workflow', return_value={}) as stop_lab:
                        def finish():
                            SERVER.finish_contract(directory, lab, first_workflow, result, 0,
                                                   observer, samples, breaches)

                        if case == 'still_running':
                            with self.assertRaisesRegex(RuntimeError, 'unresolved'):
                                finish()
                            self.assertIn('UNKNOWN', result['ownership'])
                        else:
                            finish()
                        self.assertEqual(stop_lab.call_count, int(first_workflow and case != 'still_running'))
                        self.assertEqual(lab.down.call_count, int(not first_workflow and case != 'still_running'))
                    observer.join.assert_called_once_with(timeout=15)
                    self.assertEqual(private.exists(), first_workflow or case == 'still_running')
                    saved = json.loads((directory / 'result.json').read_text())
                    self.assertEqual(saved, result)
                    self.assertEqual(saved['passed'], case == 'healthy')
                    self.assertEqual(bool(saved.get('resource_breaches')), case != 'healthy')
                    self.assertEqual(json.loads((directory / 'resources.json').read_text()), samples)


class FirstWorkflowDriver(unittest.TestCase):
    def test_existing_setup_is_reused_without_registry_or_pull(self):
        template = (SERVER.TEMPLATE / 'bootstrap.py.txt').read_text()
        adapted = SERVER.first_workflow_bootstrap(template)
        parsed = ast.parse(adapted)
        setup = next(n for n in parsed.body if isinstance(n, ast.FunctionDef) and n.name == 'up')
        calls = [n for n in ast.walk(setup) if isinstance(n, ast.Call)]
        self.assertFalse(any(isinstance(n.func, ast.Attribute) and n.func.attr == 'urlopen' for n in calls))
        self.assertFalse(any(isinstance(n.func, ast.Name) and n.func.id == 'remote' and n.args and isinstance(n.args[0], ast.List) and len(n.args[0].elts) > 1 and isinstance(n.args[0].elts[1], ast.Constant) and n.args[0].elts[1].value == 'pull' for n in calls))
        self.assertIn("command=['podman','run','--pull=never','-d'", adapted)
        self.assertIn("owner['image'] not in local[0].get('RepoDigests',[])", adapted)
        self.assertIn("local[0].get('Architecture')!='arm64'", adapted)
        self.assertIn("local[0].get('Os')!='linux'", adapted)
        self.assertEqual(template, (SERVER.TEMPLATE / 'bootstrap.py.txt').read_text())

    def test_option_namespace_is_not_replaced_by_build_loop(self):
        parsed = ast.parse((Path(SERVER.__file__)).read_text())
        main = next(n for n in parsed.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
        assignment = next(n for n in ast.walk(main) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Attribute) and n.value.func.attr == 'parse_args')
        namespace = assignment.targets[0].id
        for loop in (n for n in ast.walk(main) if isinstance(n, (ast.For, ast.comprehension))):
            self.assertFalse(any(isinstance(n, ast.Name) and n.id == namespace for n in ast.walk(loop.target)), 'build/iteration replaced the parsed option namespace')

    def test_retained_stop_binds_immutable_container_identity(self):
        owner = {'container_id': 'a' * 64, 'name': 'codevium-b02-test', 'token': 'owner'}
        for failure in ('none', 'before-id', 'before-owner', 'after-id', 'still-running'):
            with self.subTest(failure=failure):
                calls = []
                def remote(argv, **kwargs):
                    calls.append(argv)
                    if argv[1] == 'stop':
                        return SimpleNamespace(stdout='')
                    row = {'Id': owner['container_id'], 'Name': owner['name'], 'Config': {'Labels': {'io.codevium.b02.owner': owner['token']}}, 'State': {'Running': len(calls) == 1}}
                    if failure == 'before-id' and len(calls) == 1 or failure == 'after-id' and len(calls) > 1:
                        row['Id'] = 'b' * 64
                    if failure == 'before-owner':
                        row['Config']['Labels']['io.codevium.b02.owner'] = 'different'
                    if failure == 'still-running':
                        row['State']['Running'] = True
                    return SimpleNamespace(stdout=json.dumps([row]))
                lab = SimpleNamespace(remote=remote)
                if failure == 'none':
                    self.assertTrue(SERVER.stop_first_workflow(lab, owner)['container_stopped'])
                else:
                    with self.assertRaises(RuntimeError):
                        SERVER.stop_first_workflow(lab, owner)
                stops = [argv for argv in calls if argv[1] == 'stop']
                self.assertEqual(len(stops), 0 if failure.startswith('before-') else 1)
                self.assertTrue(all(argv[-1] == owner['container_id'] for argv in calls))
