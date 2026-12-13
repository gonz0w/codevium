#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Compare one artifact size with B02 or the first-service N02 budget. No execution or admission."""
import argparse
import hashlib
import json
from pathlib import Path
import stat

ROOT = Path(__file__).resolve().parents[1]
BUDGET = ROOT / 'docs/milestones/B-production-server/budgets.json'
# The model below assumes this exact workload. Review its arithmetic on any change.
BUDGET_SHA256 = '3ee66b9b1f36de4f8782f68de1fe440839bb48e7020cea6ebe58589856aa39c7'
WORKER_PROTOCOL_BYTES = 16 << 20  # internal/worker.Profile.Check


PROFILE = Path('docs/milestones/N01-go-worker/first-service-capacity.json')
PROFILE_SHA256 = 'bfce03f46c03ae23e681c358a626e3d85df3d270cdacef9d504f29ac2379945d'
MEASUREMENT = Path('docs/implementation/first-go-service-go1275.json')


def service_inputs(root=ROOT):
    """Require the reviewed evidence and its exact inputs before using N02."""
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    raw = (root / PROFILE).read_bytes()
    if hashlib.sha256(raw).hexdigest() != PROFILE_SHA256:
        raise ValueError('N02 profile changed. Review its limits before use.')
    profile = json.loads(raw)
    evidence = (root / MEASUREMENT).read_bytes()
    if (profile['baseline_sha256'] != BUDGET_SHA256 or
            hashlib.sha256(evidence).hexdigest() != profile['measurement_sha256']):
        raise ValueError('N02 baseline or measurement changed')
    record = json.loads(evidence)
    version = 'go' + (root / '.go-version').read_text().strip()
    pins = json.loads((root / 'tools/go-artifacts.json').read_bytes())
    if (pins['version'] != version or record['compiler'] != f'go version {version} darwin/arm64' or
            pins['artifacts']['darwin_arm64']['sha256'] != record['compiler_archive_sha256']):
        raise ValueError('compiler changed. Remeasure the service.')
    service = root / record['service']
    files = {}
    for path in service.rglob('*'):
        if path.is_symlink():
            raise ValueError('unexpected symlink in service')
        if path.is_file():
            files[path.relative_to(service).as_posix()] = digest(path)
    if (files != record['source_sha256'] or
            digest(root / 'internal/worker/native_guest.go') != record['worker_build_plan_sha256']):
        raise ValueError('source or worker build plan changed. Remeasure the service.')
    first, second = record['builds']
    if (first['bytes'], first['sha256']) != (second['bytes'], second['sha256']):
        raise ValueError('clean build measurements disagree')
    return profile, first['bytes']


def plan(size, raw, profile=None):
    if type(size) is not int or size <= 0:
        raise ValueError('artifact size must be a positive integer')
    if hashlib.sha256(raw).hexdigest() != BUDGET_SHA256:
        raise ValueError('B02 budget changed. Review the planning model before use.')
    budget = json.loads(raw)
    src = budget['source']
    steady = budget['steady']
    mix = steady['request_mix_per_second']
    execution = budget['actual_execution']
    transfer = budget['content_transfer']
    contention = budget['contention']

    # First revision is a full tree. Subsequent revisions charge only changed blobs.
    initial = src['file_bytes'] * (src['files_per_repository'] +
                                  (src['initial_history_revisions_per_repository'] - 1) *
                                  src['changed_files_per_revision'])
    seconds = steady['duration_seconds']
    writes = seconds * (mix['content_upload'] * src['file_bytes'] +
                        mix['checkpoint'] * steady['checkpoint_bytes'])
    deliveries = seconds * execution['synthetic_observed_deliveries_per_second']
    projects = budget['repositories']
    steady_total = projects * initial + writes + deliveries * size

    # Six full bursts replace steady seconds. Heartbeats and the independent
    # delivery lane stay fixed. Only the other agent routes rise proportionally.
    bursts = budget['bursts']
    steady_rps = steady['agent_http_requests_per_second']
    burst_seconds = seconds // bursts['repeat_every_seconds'] * bursts['duration_seconds']
    extra_requests = burst_seconds * (bursts['requests_per_second'] - steady_rps)
    extra_bytes = (writes // seconds) * extra_requests // (steady_rps - mix['heartbeat'])

    # Equal shares within the hot set. The TDD's separate 90-artifact stress
    # example applies the same skew to delivery. Steady delivery is round robin.
    def hot_share(total):
        return total * contention['hot_project_mutation_percent'] // (100 * contention['hot_projects'])

    hot_base = initial + hot_share(writes + extra_bytes)
    steady_count = deliveries // projects
    stress_count = hot_share(deliveries)
    stress_bytes = hot_base + stress_count * size
    quota = src['project_quota_bytes']
    caps = budget if profile is None else profile
    rates = execution if profile is None else profile
    if profile is not None:
        quota = profile['hot_quota_bytes'] - profile['hot_reserve_bytes']
    rate = size * (execution['artifact_uploads_per_second'] + execution['artifact_downloads_per_second'])
    reservation = size * transfer['reservation_factor']
    limits = {
        'planning_artifact': (size, caps['artifact_bytes']),
        'worker_protocol': (size, WORKER_PROTOCOL_BYTES),
        'content_object': (size, min(transfer['max_object_bytes'], src['content_object_limit_bytes'])),
        'artifact_transfer': (rate, rates['artifact_transfer_bytes_per_second']),
        'single_api_reservation': (reservation, transfer['reserved_bytes_per_api']),
        'round_robin_project_quota': (hot_base + steady_count * size, quota),
        'stress_project_quota': (stress_bytes, quota),
        'persistent_storage': (steady_total + extra_bytes, budget['qualification_hardware']['persistent_storage_bytes']),
    }
    details = {}
    if profile is not None:
        # The two distributions are alternatives. A cold project retains more
        # artifacts in round robin. Round partial payload shares up to a full write.
        hot = contention['hot_projects']
        cold = projects - hot
        writes_left = writes + extra_bytes - hot * (hot_base - initial)
        unit = src['file_bytes']
        cold_writes = (writes_left + cold * unit - 1) // (cold * unit)
        cold_payload = initial + cold_writes * unit + steady_count * size
        cold_available = profile['cold_quota_bytes'] - profile['cold_reserve_bytes']
        allocated = hot * profile['hot_quota_bytes'] + cold * profile['cold_quota_bytes']
        storage = sum(profile[key] for key in ('content_bytes', 'database_overhead_bytes',
                                               'wal_and_temporary_bytes', 'worker_bytes', 'recovery_floor_bytes'))
        limits['cold_project_quota'] = (cold_payload, cold_available)
        limits['project_allocation'] = (allocated, profile['content_bytes'])
        limits['persistent_storage'] = (storage, budget['qualification_hardware']['persistent_storage_bytes'])
        source_rate = (execution['source_download_bytes_per_build'] *
                       execution['go_build_and_independent_http_validation_per_second'])
        details = {
            'profile_sha256': PROFILE_SHA256,
            'source_and_artifact_bytes_per_second': rate + source_rate,
            'cold_project_headroom_bytes': cold_available - cold_payload,
            'project_allocation_bytes': allocated,
            'unallocated_content_bytes': profile['content_bytes'] - allocated,
            'planned_storage_bytes': storage,
        }
    exceeded = [name for name, (amount, cap) in limits.items() if amount > cap]
    return {
        **details,
        'budget_sha256': BUDGET_SHA256,
        'artifact_bytes': size,
        'artifact_transfer_bytes_per_second': rate,
        'artifact_reservation_bytes': reservation,
        'full_artifact_reservations_per_api': transfer['reserved_bytes_per_api'] // reservation,
        'round_robin_artifacts_per_project': steady_count,
        'round_robin_hot_project_payload_bytes': hot_base + steady_count * size,
        'steady_payload_bytes': steady_total,
        'burst_extra_payload_bytes': extra_bytes,
        'burst_window_payload_bytes': steady_total + extra_bytes,
        'stress_artifacts_per_hot_project': stress_count,
        'stress_project_payload_bytes': stress_bytes,
        'stress_project_headroom_bytes': quota - stress_bytes,
        'stress_max_artifact_bytes_before_overhead': (quota - hot_base) // stress_count,
        'exceeded': exceeded,
        'planning_fit': not exceeded,
        'native_qualified': False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=('b02', 'n02'), default='b02')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--recorded', action='store_true', help='use the two recorded N02 builds')
    group.add_argument('--artifact-bytes', type=int, help='explicit size in bytes')
    group.add_argument('--artifact', type=Path, help='regular file to measure by metadata only')
    args = parser.parse_args()
    try:
        profile = None
        size = args.artifact_bytes
        if args.profile == 'n02':
            profile, recorded = service_inputs()
            if args.recorded:
                size = recorded
        elif args.recorded:
            raise ValueError('--recorded requires --profile n02')
        if args.artifact is not None:
            info = args.artifact.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise ValueError('expected a regular artifact file')
            size = info.st_size
        report = plan(size, BUDGET.read_bytes(), profile)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))
    return 0 if report['planning_fit'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
