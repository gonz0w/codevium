#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Measure observed governing promotions without counting proposals or replays."""
import re


def promotion_measurement(window, initial, accepted, composition, predicates, dimensions, target):
    keys = ('started_ns', 'negative_observed_ns', 'repair_ready_ns', 'promoted_observed_ns')
    points = [window[key] for key in keys]
    if any(type(value) is not int or value <= 0 for value in points) or any(a >= b for a, b in zip(points, points[1:])):
        raise ValueError('invalid monotonic promotion interval')
    if any(not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value) for value in (initial, accepted, composition)) or initial == accepted:
        raise ValueError('promotion requires a distinct immutable accepted revision')
    passing = [p for p in predicates if p['passed'] is True]
    failing = [p for p in predicates if p['passed'] is False]
    if (len(passing) != 1 or len(failing) != 1 or
            passing[0]['purpose'] != 'governing-acceptance' or failing[0]['purpose'] != 'governing-acceptance' or
            passing[0]['composition_id'] != composition or failing[0]['composition_id'] == composition or
            any(p['base_revision'] != initial for p in predicates)):
        raise ValueError('promotion does not bind one negative/positive governing transition')
    if any(type(dimensions[key]) is not int or dimensions[key] <= 0 for key in ('builders', 'source_files', 'max_source_file_bytes')):
        raise ValueError('missing executed promotion workload dimensions')
    elapsed = points[-1] - points[0]
    rate = 1e9 / elapsed
    return dict(schema='codevium.governed-promotion-measurement/v1', window=window,
                accepted_revisions=[accepted], governing_promotions=1, elapsed_ns=elapsed,
                negative_validation_observed_ns=points[1]-points[0],
                repair_preparation_ns=points[2]-points[1],
                positive_validation_observed_ns=points[3]-points[2],
                promotions_per_second=rate, target_promotions_per_second=target,
                numeric_target_met=rate >= target, dimensions=dimensions,
                admitted_dimensions_match=dimensions == dict(builders=8, source_files=50, max_source_file_bytes=65536),
                qualified_for_admitted_workload=False,
                limits='One observed committed governing promotion of an explicitly recorded fixed Go fixture. Preparation, queue, negative/positive builds, independent HTTP oracle, upload, signing and commit-observation latency are charged without subtraction. Declared dimensions alone do not establish executed workload or steady-state rate; the independent audit requires profile/barrier/source/causal proof and compiler-time coverage. No proposal, repair, replay or cache hit is another promotion.')
