#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Idempotently publish canonical milestones/issue contracts using stable markers."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = 'gonz0w/codevium'


def api(endpoint, method='GET', payload=None, paginate=False):
    command = ['gh', 'api', endpoint]
    if paginate:
        command += ['--paginate', '--slurp']
    if method != 'GET':
        command += ['--method', method]
    if payload is None:
        result = subprocess.run(command, check=True, capture_output=True, text=True)
    else:
        with tempfile.NamedTemporaryFile(mode='w+', suffix='.json') as stream:
            json.dump(payload, stream)
            stream.flush()
            result = subprocess.run(command + ['--input', stream.name], check=True, capture_output=True, text=True)
    return json.loads(result.stdout) if result.stdout.strip() else None


def pages(endpoint):
    return [item for page in api(endpoint, paginate=True) for item in page]


def marker(identity):
    return f'<!-- codevium-backlog:{identity} -->'


def render(item, identities):
    dependencies = '\n'.join(f"- [{identity}]({identities[identity]['url']})" for identity in item['dependencies']) or 'None.'
    deliverables = '\n'.join('- ' + value for value in item['deliverables'])
    acceptance = '\n'.join('- [ ] ' + value for value in item['acceptance'])
    return f"""{marker(item['id'])}
Stable ID: **{item['id']}**

## Outcome

{item['objective']}

## Prerequisites

{dependencies}

## Deliverables

{deliverables}

## Acceptance criteria

{acceptance}

## Research or execution budget

{item['timebox']}

## Working contract

Canonical scope: [backlog.json](https://github.com/{REPOSITORY}/blob/main/docs/backlog/backlog.json).
Read [START_HERE](https://github.com/{REPOSITORY}/blob/main/START_HERE.md) and the relevant designs.
Record exact inputs, reproducible method, actual results, cleanup, and decision
in repository docs. Research findings are not architecture until adopted.
Implementation requires its admitted milestone PRD/EDD/TDD. Simulator and
cross-build evidence must not be presented as native or FWS qualification.
"""


def publish(data):
    repo = api(f'repos/{REPOSITORY}')
    if not repo['private']:
        raise ValueError('this bootstrap publication is scoped to a private repository')
    milestone_ids = {}
    existing_milestones = pages(f'repos/{REPOSITORY}/milestones?state=all&per_page=100')
    for planned in data['milestones']:
        matches = [item for item in existing_milestones if item['title'] == planned['title']]
        if len(matches) > 1:
            raise ValueError('ambiguous milestone: ' + planned['title'])
        payload = {'title': planned['title'], 'description': planned['description']}
        if matches:
            milestone = matches[0]
            if milestone.get('description') != planned['description']:
                milestone = api(f"repos/{REPOSITORY}/milestones/{milestone['number']}", 'PATCH', payload)
        else:
            milestone = api(f'repos/{REPOSITORY}/milestones', 'POST', payload)
        milestone_ids[planned['title']] = milestone['number']

    existing_labels = {item['name'] for item in pages(f'repos/{REPOSITORY}/labels?per_page=100')}
    required = sorted({label for item in data['issues'] for label in item['labels']} | {'bug'})
    for label in required:
        if label not in existing_labels:
            color = '0052cc' if label.startswith('area/') else '5319e7'
            api(f'repos/{REPOSITORY}/labels', 'POST', {'name': label, 'color': color, 'description': 'Codevium ' + label})

    existing = [item for item in pages(f'repos/{REPOSITORY}/issues?state=all&per_page=100') if 'pull_request' not in item]
    identities, records = {}, {}
    for item in data['issues']:
        matches = [entry for entry in existing if marker(item['id']) in (entry.get('body') or '')]
        if len(matches) > 1:
            raise ValueError('ambiguous stable issue marker: ' + item['id'])
        if matches:
            issue = matches[0]
        else:
            issue = api(f'repos/{REPOSITORY}/issues', 'POST', {
                'title': item['title'], 'body': marker(item['id']) + '\nPublishing canonical contract.',
                'labels': item['labels'], 'milestone': milestone_ids[item['milestone']]})
        identities[item['id']] = {'number': issue['number'], 'url': issue['html_url']}
        records[item['id']] = issue
        # Recoverable mapping after each successful creation, including interrupted runs.
        (ROOT / 'docs/backlog/github.json').write_text(json.dumps({'repository': REPOSITORY, 'issues': identities}, indent=2) + '\n')

    for item in data['issues']:
        issue = records[item['id']]
        body = render(item, identities)
        title = f"[{item['id']}] {item['title']}"
        wanted_labels = set(item['labels'])
        present_labels = {label['name'] for label in issue.get('labels', [])}
        current_milestone = (issue.get('milestone') or {}).get('number')
        # Completion is not reset by ordinary contract synchronization.
        payload = {'title': title, 'body': body,
                   'labels': sorted(wanted_labels | present_labels),
                   'milestone': milestone_ids[item['milestone']]}
        if item['state'] == 'closed' and issue['state'] != 'closed':
            payload['state'] = 'closed'
            payload['state_reason'] = 'completed'
        changed = (issue['title'] != title or issue.get('body') != body or
                   not wanted_labels.issubset(present_labels) or
                   current_milestone != payload['milestone'] or 'state' in payload)
        if changed:
            api(f"repos/{REPOSITORY}/issues/{issue['number']}", 'PATCH', payload)
        print(f"{item['id']}: {identities[item['id']]['url']}", flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true', help='publish contracts using authenticated gh')
    args = parser.parse_args()
    specification = importlib.util.spec_from_file_location('backlog', ROOT / 'tools/check-backlog.py')
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    data = json.loads((ROOT / 'docs/backlog/backlog.json').read_text())
    module.validate(data)
    if args.apply:
        publish(data)
    else:
        print(f"Validated {len(data['issues'])} contracts; use --apply to publish.")
