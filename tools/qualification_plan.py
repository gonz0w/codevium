# SPDX-License-Identifier: BSD-3-Clause
"""C01 data contracts. These functions cannot dispatch work or accept evidence."""
from datetime import datetime, timezone
import json
import re


def exact_keys(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError('missing or unknown contract fields')


def digest(value, width=64):
    if not isinstance(value, str) or re.fullmatch('[0-9a-f]{' + str(width) + '}', value) is None:
        raise ValueError('noncanonical object/digest identity')
    return value


def strict_json(raw):
    if len(raw.encode('utf-8') if isinstance(raw, str) else raw) > 65536:
        raise ValueError('contract byte limit')
    # Bound nesting before the decoder. Delimiters inside strings are data.
    text = raw.decode('utf-8') if isinstance(raw, bytes) else raw
    depth, quoted, escaped = 0, False, False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in '[{':
            depth += 1
            if depth > 32:
                raise ValueError('contract nesting limit')
        elif char in ']}':
            depth -= 1

    def pairs(values):
        out = {}
        for key, value in values:
            if key in out:
                raise ValueError('duplicate contract key')
            out[key] = value
        return out

    def constant(_):
        raise ValueError('nonfinite contract value')

    def floating(_):
        raise ValueError('contract has no floating-point fields')

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant, parse_float=floating)


def validate_binding(binding):
    exact_keys(binding, ('repository', 'base', 'head', 'tree', 'verifier_sha256', 'checker_sha256', 'python_sha256', 'git_sha256'))
    if binding['repository'] != 'gonz0w/codevium':
        raise ValueError('wrong repository scope')
    for name in ('base', 'head', 'tree'):
        digest(binding[name], 40)
    for name in ('verifier_sha256', 'checker_sha256', 'python_sha256', 'git_sha256'):
        digest(binding[name])


def validation_plan(binding):
    validate_binding(binding)
    return {
        'schema': 'codevium.validation-plan/v1',
        'binding': dict(binding),
        'source_review': {
            'status': 'NOT_RUN',
            'remaining': ['protected-controller/result-issuer admission', 'verified owner/event/base/head/merge binding',
                          'contributor/canonical signatures and DCO', 'trusted secret/dependency/evidence checks', 'independent review'],
        },
        'portable': {
            'status': 'NOT_RUN', 'executes_candidate_code': True,
            'requires_separate_bounded_execution': True,
            'commands': [
                ['python3', '-I', '-B', '-m', 'unittest', 'discover', '-s', 'tools/tests', '-p', 'test_source_review.py'],
                ['go', 'test', '-p=1', '-parallel=1', '-count=1', '-timeout=60s', './internal/server', '-run',
                 '^Test(Revision|ContentExpiry|Upload|Heartbeat|Command|Assembled|Explicit|Admission|Plaintext|Handshake)'],
                ['go', 'vet', '-p=1', './internal/server'],
            ],
        },
        'native': {
            'status': 'NOT_RUN', 'dispatch_allowed': False, 'schedule': None,
            'current_required_obligations': ['unchanged current make verify research/product/server native assertions'],
            'platform_claims': 'Mac/Linux historical profiles remain distinct; proposed FreeBSD/OpenBSD support requires actual separate qualification',
            'release_obligations': ['BS-T01..10/CV-T17', 'unchanged full production workload and budgets', 'applicable execution/provider/recovery/support gates'],
        },
        'merge': {'eligible': False, 'tested_merge_binding': 'NOT_RUN', 'required_contexts': ['repo-hygiene', 'pr-title', 'dco']},
    }


def native_request(plan, request, now):
    """Validate an inert scheduling request, never its authenticity/admission.

    The controller must authenticate all authority, exact packet inputs, resource
    limits and original retained ownership/debt separately at action time.
    """
    exact_keys(plan, ('schema', 'binding', 'source_review', 'portable', 'native', 'merge'))
    canonical = lambda value: json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)
    if canonical(plan) != canonical(validation_plan(plan['binding'])):
        raise ValueError('modified or unsupported validation plan')
    exact_keys(request, ('schema', 'binding', 'execution_packet_sha256', 'authority_receipt_sha256', 'scheduled_at', 'expires_at'))
    if request['schema'] != 'codevium.native-request/v1' or request['binding'] != plan['binding']:
        raise ValueError('native request source binding differs')
    digest(request['execution_packet_sha256'])
    digest(request['authority_receipt_sha256'])

    def utc(value):
        if not isinstance(value, str) or re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', value) is None:
            raise ValueError('canonical UTC schedule required')
        return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)

    if not isinstance(now, datetime) or now.tzinfo != timezone.utc or not now <= utc(request['scheduled_at']) < utc(request['expires_at']):
        raise ValueError('expired or invalid scheduling interval')
    return {
        'schema': 'codevium.native-request-check/v1', 'binding': dict(plan['binding']),
        'request_syntax_valid': True, 'request': request,
        'authority_authenticated': False, 'original_custody_verified': False,
        'status': 'NOT_RUN', 'dispatch_allowed': False, 'merge_eligible': False,
    }
