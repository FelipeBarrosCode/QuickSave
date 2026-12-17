# SPDX-License-Identifier: GPL-3.0-only
"""Require the promotion checks after the bootstrap PR is merged."""
import base64
import json
import subprocess
import sys

REPO = 'repos/FelipeBarrosCode/QuickSave'
CHECKS = ['QuickSave PR source', 'QuickSave validation', 'QuickSave desktop matrix']


def read(path):
    return json.loads(subprocess.check_output(['gh', 'api', REPO + path]))


def main():
    if sys.argv[1:] not in ([], ['--apply']):
        sys.exit('Run without arguments to preview or with --apply to enforce')
    read('/branches/dev')
    sha = read('/branches/main')['commit']['sha']
    for workflow, markers in [('ci', CHECKS[:2]), ('desktop-build', CHECKS[2:]),
                              ('main-source', ['pull_request_target:', 'github.rest.pulls.update'])]:
        data = read(f'/contents/.github/workflows/{workflow}.yml?ref={sha}')
        text = base64.b64decode(data['content']).decode()
        if not all(marker in text for marker in markers):
            sys.exit(f'Roll out {workflow}.yml on main before enabling merge checks')
    name = 'QuickSave required promotion checks'
    if any(rule['name'] == name for rule in read('/rulesets?per_page=100')):
        sys.exit('Promotion ruleset already exists; inspect it before making changes')
    payload = {
        'name': name, 'target': 'branch', 'enforcement': 'active', 'bypass_actors': [],
        'conditions': {'ref_name': {'include': ['refs/heads/main'], 'exclude': []}},
        'rules': [{'type': 'required_status_checks', 'parameters': {
            'strict_required_status_checks_policy': False,
            'required_status_checks': [{'context': check, 'integration_id': 15368} for check in CHECKS],
        }}],
    }
    print(json.dumps(payload, indent=2))
    if sys.argv[1:]:
        subprocess.run(['gh', 'api', REPO + '/rulesets', '-X', 'POST', '--input', '-'],
                       input=json.dumps(payload).encode(), check=True)


if __name__ == '__main__':
    main()
