#!/usr/bin/env python3
"""Strict, offline translator for the three reviewed Veracode templates.
JSON output is valid YAML 1.2 and can be opened in the native policy builder.
No network access, no policy creation, no arbitrary Rego execution.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

TEMPLATES = {
    '9b4aea1c0aea7d4fc2203851ec629e31aad3b3554e58b74f0f66f139c4a2a5c2': ('6dbc641d-75ff-43f2-805c-a2fe57b27fe8', 'medium', None),
    'e89c18e9646a4ddaa2009704421d01b24aa5b0c5cf68a4dd335f019256ef462b': ('2a29e36e-a1a0-423e-ba26-bdaeea976dfa', 'high', 8.0),
    'c9018e8418266c325dd9003fd52a8193a98c9e8852a29da609b995aa4a025e46': ('72ba5853-a4ba-4cd4-a72c-df75d7abd30e', 'high', 7.0),
}
LEVELS = ('info', 'low', 'medium', 'high', 'critical')


def translate(raw: bytes, repository: str, branch: str):
    if not re.fullmatch(r'[\w.-]+/[\w.-]+', repository) or not re.fullmatch(r'[\w./-]+', branch):
        raise ValueError('Explicit non-wildcard owner/repo and branch required')
    digest = hashlib.sha256(raw).hexdigest()
    if digest not in TEMPLATES:
        raise ValueError('Unsupported or modified Rego template; review required. No policy generated.')
    source_id, floor, cvss = TEMPLATES[digest]
    identity = hashlib.sha256(f'{source_id}|{repository}|{branch}'.encode()).hexdigest()[:16]
    def policy(suffix, sections):
        return {'policy': {'name': f'veracode-{identity}-{suffix}', 'version': '1.0', 'enabled': True,
            'scope': {'repositories': {'include': [f'{repository}:{branch}'], 'exclude': []}},
            'defaults': {'on_failure': 'block', **sections}}}
    docs = [policy('severity', {bucket: {'enabled': True, 'thresholds': {s: 0 for s in LEVELS[LEVELS.index(floor):]}} for bucket in ('iac','secrets','sca')})]
    if cvss is not None:
        docs.append(policy('cvss', {'sca': {'enabled': True, 'cvss_minimum': cvss, 'thresholds': {s: 0 for s in LEVELS}}}))
    return {'source_policy_id': source_id, 'source_sha256': digest, 'repository': repository, 'branch': branch,
            'mapping_mode': 'reviewed-template-only', 'policies': docs}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('rego', type=Path)
    p.add_argument('--repository', required=True)
    p.add_argument('--branch', required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    try:
        result = translate(a.rego.read_bytes(), a.repository, a.branch)
        a.output.mkdir(parents=True, exist_ok=True)
        for doc in result['policies']:
            (a.output / (doc['policy']['name'] + '.yaml')).write_text(json.dumps(doc, indent=2) + '\n')
        (a.output / 'manifest.json').write_text(json.dumps(result, indent=2) + '\n')
    except (OSError, ValueError) as e:
        p.exit(2, f'{e}\n')
    print(f"Generated {len(result['policies'])} policy document(s); no platform state changed.")

if __name__ == '__main__':
    main()
