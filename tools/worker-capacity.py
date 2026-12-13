#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Compare one artifact size with the frozen B02 workload. No execution or admission."""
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


def plan(size, raw):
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
    rate = size * (execution['artifact_uploads_per_second'] + execution['artifact_downloads_per_second'])
    reservation = size * transfer['reservation_factor']
    limits = {
        'planning_artifact': (size, budget['artifact_bytes']),
        'worker_protocol': (size, WORKER_PROTOCOL_BYTES),
        'content_object': (size, min(transfer['max_object_bytes'], src['content_object_limit_bytes'])),
        'artifact_transfer': (rate, execution['artifact_transfer_bytes_per_second']),
        'single_api_reservation': (reservation, transfer['reserved_bytes_per_api']),
        'round_robin_project_quota': (hot_base + steady_count * size, quota),
        'stress_project_quota': (stress_bytes, quota),
        'persistent_storage': (steady_total + extra_bytes, budget['qualification_hardware']['persistent_storage_bytes']),
    }
    exceeded = [name for name, (amount, cap) in limits.items() if amount > cap]
    return {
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
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--artifact-bytes', type=int, help='explicit size in bytes')
    group.add_argument('--artifact', type=Path, help='regular file to measure by metadata only')
    args = parser.parse_args()
    try:
        size = args.artifact_bytes
        if args.artifact is not None:
            info = args.artifact.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise ValueError('expected a regular artifact file')
            size = info.st_size
        report = plan(size, BUDGET.read_bytes())
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))
    return 0 if report['planning_fit'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
