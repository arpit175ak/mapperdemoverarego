#!/usr/bin/env python3
"""Veracode demo policy registration PoC using the observed web UI API contract.
Never updates/deletes existing policies. Requires a user JWT in the environment.
"""
import argparse
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

from mapper import translate

BASE = 'https://cwpp.demo.accuknox.com/policymanagement/v4'
TENANT = int(os.environ.get("VC_WORKSPACE_ID") or "0")
if TENANT <= 0 or TENANT == 3730:
    raise ValueError("Set the Veracode demo workspace ID. SERAN is excluded.")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(path, payload, token):
    req = urllib.request.Request(BASE + path, data=json.dumps(payload).encode(), method='POST',
                                 headers={'Authorization': 'Bearer ' + token, 'X-Tenant-Id': str(TENANT),
                                          'Content-Type': 'application/json', 'Accept': 'application/json'})
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=25) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        raise ValueError(f'Policy API {path} rejected request (HTTP {exc.code}); no blind retry') from None
    except (urllib.error.URLError, TimeoutError) as exc:
        raise ValueError(f'Policy API {path} unavailable; creation outcome may be unknown, inspect list before retry') from None


def list_policies(token, send=request):
    """Page over the observed list endpoint; fail on unexpected pagination."""
    rows = []
    seen = set()
    for start in range(0, 1000, 10):
        response = send('/list-policy', {'workspace_id': TENANT, 'page_previous': start,
                    'page_next': start + 10, 'filter': {'name': {'regex': []}, 'tldr': {'regex': []}}}, token)
        page = response.get('list_of_policies') if isinstance(response, dict) else None
        # Observed on SERAN: after a full page, the empty next page is explicitly
        # {'list_of_policies': null}, not []. Do not accept a missing field or
        # an unexpected null on the initial page as proof that no policies exist.
        if start > 0 and rows and isinstance(response, dict) and response.get('list_of_policies', []) is None:
            return rows
        if not isinstance(page, list):
            keys = sorted(response) if isinstance(response, dict) else []
            raise ValueError(f'Unexpected policy list response: offset={start}, keys={keys}, list_of_policies type={type(page).__name__}')
        for row in page:
            if not isinstance(row, dict) or not row.get('policy_id') or row['policy_id'] in seen:
                raise ValueError('Unverified pagination or policy identity; refusing creation')
            seen.add(row['policy_id']); rows.append(row)
        if len(page) < 10: return rows
        if len(page) > 10: raise ValueError('Unexpected policy page size; refusing creation')
    raise ValueError('Policy list exceeded safety bound; refusing creation')


def equivalent(row, doc):
    try:
        import yaml
        stored = yaml.safe_load(row['policy_yaml'])
    except Exception as exc:
        raise ValueError('Cannot validate existing policy YAML') from exc
    return (stored == doc and row.get('category') == 'cicd-security' and row.get('policy_kind') == 'cicd-gate'
            and row.get('operational_status') == 'Active' and row.get('processing_status') == 'PROCESSED'
            and row.get('enabled') is True)


def register(mapped, token, send=request):
    if not token or mapped['repository'] != os.environ.get('GITHUB_REPOSITORY') or mapped['branch'] != 'main':
        raise ValueError('Registrar PoC restricted to the designated demo repository on main and a user token')
    results = []
    # Preflight the entire batch before any mutation.
    rows = list_policies(token, send)
    todo = []
    for doc in mapped['policies']:
        policy = doc['policy']; name = policy['name']
        if policy['scope']['repositories'] != {'include': [mapped['repository'] + ':' + mapped['branch']], 'exclude': []}:
            raise ValueError('Policy scope does not exactly match the intended test repository')
        found = [r for r in rows if r.get('name') == name]
        if len(found) > 1: raise ValueError(f'Duplicate policy names: {name}; no automatic mutation')
        if found:
            if not equivalent(found[0], doc): raise ValueError(f'Existing policy differs or is inactive: {name}; no automatic mutation')
            results.append({'name':name,'policy_id':found[0]['policy_id'],'operation':'reused'})
        else: todo.append(doc)
    for doc in todo:
        import yaml
        name = doc['policy']['name']
        # Recheck immediately before POST; still not a transactional upsert.
        found = [r for r in list_policies(token, send) if r.get('name') == name]
        if found:
            if len(found)!=1 or not equivalent(found[0],doc): raise ValueError(f'Policy appeared concurrently: {name}; refusing overwrite')
            results.append({'name':name,'policy_id':found[0]['policy_id'],'operation':'reused'});continue
        reply = send('/policy/upload', {'name':name,'description':'Veracode compatibility PoC; exact scoped template',
            'tags':[],'policy_kind':'cicd-gate','policy_category':'cicd-security','policy_yaml':yaml.safe_dump(doc,sort_keys=False)}, token)
        policy_id = reply.get('policy_id') if isinstance(reply,dict) else None
        if not policy_id: raise ValueError(f'No policy ID returned for {name}; inspect list before retry')
        print(f'Created {name}: policy_id={policy_id}', flush=True)
        confirmed = False
        for attempt in range(5):
            found = [r for r in list_policies(token, send) if r.get('name') == name]
            if len(found)>1 or (found and found[0].get('policy_id') != policy_id):
                raise ValueError(f'Unexpected identity for {name}; stopping before scan')
            if found and equivalent(found[0],doc): confirmed=True;break
            if attempt < 4: time.sleep(2)
        if not confirmed: raise ValueError(f'Created ID {policy_id} but not confirmed active/equivalent; stopping before scan')
        results.append({'name':name,'policy_id':policy_id,'operation':'created'})
    return results


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('rego',type=Path);p.add_argument('--repository',required=True);p.add_argument('--branch',required=True);p.add_argument('--apply',action='store_true');a=p.parse_args()
    try:
        mapped=translate(a.rego.read_bytes(),a.repository,a.branch)
        if not a.apply:
            print(json.dumps({'tenant':TENANT,'base':BASE,'mode':'plan','manifest':mapped},indent=2)); return 0
        print(json.dumps(register(mapped,os.environ.get('ACCUKNOX_GATE_TOKEN','')),indent=2));return 0
    except (ValueError,OSError) as e:
        print(str(e));return 2

if __name__=='__main__':raise SystemExit(main())
