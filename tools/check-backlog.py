#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Validate canonical issue contracts and reject ambiguous or cyclic dependencies."""
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def validate(data):
    if not isinstance(data, dict) or data.get('repository') != 'gonz0w/codevium':
        raise ValueError('backlog must target gonz0w/codevium')
    milestones = data.get('milestones', [])
    titles = [item['title'] for item in milestones]
    if not titles or len(titles) != len(set(titles)):
        raise ValueError('milestone titles must be present and unique')
    issues = data.get('issues', [])
    ids = [item['id'] for item in issues]
    if not ids or len(ids) != len(set(ids)):
        raise ValueError('issue IDs must be present and unique')
    by_id = {item['id']: item for item in issues}
    for item in issues:
        if not re.fullmatch(r'[A-Z][0-9]{2}', item['id']):
            raise ValueError('invalid stable issue ID')
        if item['milestone'] not in titles:
            raise ValueError(f"{item['id']}: unknown milestone")
        if not re.fullmatch(r'(chore|research|docs|feat|test|epic)\([a-z]+\): .{3,180}', item['title']):
            raise ValueError(f"{item['id']}: invalid issue title")
        if item['state'] not in ('open', 'closed'):
            raise ValueError(f"{item['id']}: invalid desired state")
        for key in ('objective', 'timebox'):
            if not isinstance(item.get(key), str) or not item[key].strip():
                raise ValueError(f"{item['id']}: missing {key}")
        for key in ('deliverables', 'acceptance', 'labels'):
            values = item.get(key)
            if not isinstance(values, list) or not values or any(not isinstance(v, str) or not v.strip() for v in values):
                raise ValueError(f"{item['id']}: empty {key}")
        dependencies = item['dependencies']
        if len(dependencies) != len(set(dependencies)):
            raise ValueError(f"{item['id']}: duplicate dependencies")
        for dependency in dependencies:
            if dependency not in by_id:
                raise ValueError(f"{item['id']}: unknown dependency {dependency}")
    done, active = set(), set()

    def visit(identity):
        if identity in active:
            raise ValueError(f'dependency cycle at {identity}')
        if identity in done:
            return
        active.add(identity)
        for dependency in by_id[identity]['dependencies']:
            visit(dependency)
        active.remove(identity)
        done.add(identity)

    for identity in ids:
        visit(identity)
    return by_id


if __name__ == '__main__':
    try:
        data = json.loads((ROOT / 'docs/backlog/backlog.json').read_text())
        validate(data)
    except (ValueError, KeyError, TypeError) as exc:
        sys.exit(f'Invalid backlog: {exc}')
    print(f"Backlog: {len(data['issues'])} contracts, known milestones, acyclic dependencies")
