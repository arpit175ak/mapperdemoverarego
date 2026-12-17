#!/usr/bin/env python3
"""Local compatibility adapter PoC. Uses pre-registered scoped native policies.
Optional Veracode demo policy registration; no production deployment or Veracode binary changes.
"""
import argparse
import json
import os
import re
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import uuid

from mapper import translate

POLICY_FAILED = 3
OPERATIONAL = 2  # PoC-specific, not a claim about all Veracode operational exit codes.


def mapped_verdict(gate, mapped, run_id=None):
    """Only translate a mapped-policy breach. Never claim a default-only block is parity."""
    response = gate.get('response') or {}
    expected = {p['policy']['name'] for p in mapped['policies']}
    if (gate.get('state') != 'resolved' or response.get('ready') is not True
            or response.get('repository') != mapped['repository'] or response.get('branch') != mapped['branch']
            or response.get('failures') or response.get('pending')
            or (run_id and response.get('cli_id') != run_id)):
        return OPERATIONAL, 'Gate unresolved, inconsistent run identity or evaluation error', []
    reasons = [r for row in (response.get('results') or {}).values() for r in (row.get('reasons') or [])
               if r.get('policy') in expected and r.get('action') == 'block' and r.get('found', 0) > r.get('threshold', 0)]
    if reasons and gate.get('exit_code') == 1 and response.get('blocking') is True:
        return POLICY_FAILED, 'Mapped policy blocked; native exit 1 translated to Veracode-style exit 3', reasons
    if gate.get('exit_code') == 0:
        return OPERATIONAL, 'Native gate allowed the run, but its response does not attest that each mapped policy evaluated and passed', reasons
    return OPERATIONAL, 'No mapped blocking reason proven; default-policy failure or other gate outcome', reasons


def cli():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('command', choices=['scan'])
    p.add_argument('--type', choices=['image','directory'], required=True)
    p.add_argument('--source', required=True)
    p.add_argument('--policy', required=True, type=Path)
    p.add_argument('--repository', required=True)
    p.add_argument('--branch', required=True)
    p.add_argument('--repo-url', help='Actual source repository URL, distinct from synthetic PoC policy scope')
    p.add_argument('--commit-sha', help='Verified source snapshot commit (40 hex characters)')
    p.add_argument('--output', type=Path, default=Path('compat-result.json'))
    p.add_argument('--gate-evidence', type=Path, help='Read existing gate JSON; no scan or upload')
    p.add_argument('--execute', action='store_true', help='Run scanners')
    p.add_argument('--register', action='store_true', help='Automatically register or reuse exact mapped policies in the demo tenant demo before executing')
    a=p.parse_args()
    try:
        mapped=translate(a.policy.read_bytes(),a.repository,a.branch)
        if a.commit_sha and not re.fullmatch(r'[0-9a-fA-F]{40}',a.commit_sha):
            raise ValueError('Commit SHA must be 40 hexadecimal characters')
        if a.repo_url and not re.fullmatch(r'https://github\.com/[\w.-]+/[\w.-]+(?:\.git)?',a.repo_url):
            raise ValueError('PoC repo URL must be a GitHub HTTPS repository URL without credentials or query')
        if a.execute and not a.gate_evidence and a.type=='directory' and not Path(a.source).is_dir():
            raise ValueError('Directory scan needs an existing local source directory')
        if a.gate_evidence:
            gate=json.loads(a.gate_evidence.read_text()); code, msg, reasons=mapped_verdict(gate,mapped)
        elif not a.execute:
            print(json.dumps({'mode':'plan','registration':'pre-register mapped policies in the demo tenant','type':a.type,'source':a.source,'manifest':mapped},indent=2));return 0
        else:
            if not all(os.environ.get(k) for k in ['ACCUKNOX_ENDPOINT','ACCUKNOX_LABEL','ACCUKNOX_TOKEN','ACCUKNOX_GATE_TOKEN']):
                raise ValueError('Set endpoint, label, upload token and user gate token in environment first')
            executable=shutil.which('accuknox-aspm-scanner')
            if not executable: raise ValueError('Activate the ASPM CLI v0.17.0 environment first')
            if a.register:
                from registrar import register
                print(json.dumps({'registered_policies':register(mapped,os.environ['ACCUKNOX_GATE_TOKEN'])},indent=2),flush=True)
            run_id=str(uuid.uuid4())
            print("Scan run ID:", run_id, flush=True)
            env={**os.environ,'ACCUKNOX_CLI_ID':run_id,'ACCUKNOX_REPOSITORY':a.repository,'ACCUKNOX_REPO_URL':a.repo_url or f'https://github.com/{a.repository}','ACCUKNOX_BRANCH':a.branch}
            if a.commit_sha: env['ACCUKNOX_COMMIT_SHA']=a.commit_sha
            with tempfile.TemporaryDirectory(prefix='veracode-compat-') as td:
                work=Path(td); evidence=work/'native-gate.json'
                if a.type=='image':
                    scan=[executable,'scan','--quality-gate','--gate-scanners','TR','--cli-id',run_id,'--repository',a.repository,'--keep-results','container','--command',shlex.join(['image','--timeout','15m',a.source])]
                    if subprocess.run(scan,env=env,cwd=work).returncode!=0: raise ValueError('Native scan/upload failed; no policy verdict')
                    gate_rc=subprocess.run([executable,'gate','--cli-id',run_id,'--gate-json-file',str(evidence)],env=env,cwd=work).returncode
                else:
                    source=Path(a.source).resolve()
                    if not source.is_dir(): raise ValueError('Directory scan needs an existing local source directory')
                    scan=[executable,'pipeline','--scans','iac,sca,secret','--secret-engine','gitleaks','--secret-command','detect --source . --no-git --report-format sarif --report-path results.json --no-banner','--quality-gate','--cli-id',run_id,'--repository',a.repository,'--gate-json-file',str(evidence)]
                    gate_rc=subprocess.run(scan,env=env,cwd=source).returncode
                if not evidence.exists(): raise ValueError('Native gate produced no evidence')
                shutil.copyfile(evidence, a.output.parent / 'native-gate.json')
                gate=json.loads(evidence.read_text())
                if gate.get('exit_code')!=gate_rc: raise ValueError('Native exit code mismatch')
                code,msg,reasons=mapped_verdict(gate,mapped,run_id)
        result={'compat_exit_code': code,'message':msg,'source_policy_id':mapped['source_policy_id'],'mapped_blocking_reasons':reasons,'native_gate':gate}
        a.output.write_text(json.dumps(result,indent=2)+'\n')
        print(msg); print(f'Compatibility exit code: {code}');print(f'Evidence: {a.output}')
        return code
    except (OSError,ValueError,subprocess.SubprocessError) as e:
        print(f'Compatibility operational error: {e}');return OPERATIONAL

if __name__=='__main__':raise SystemExit(cli())
