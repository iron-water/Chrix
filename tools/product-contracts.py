# SPDX-License-Identifier: GPL-2.0-or-later
"""Check all six product v1 contracts together, including the Windows pipe oracle.

--freeze is an explicit maintainer action after a coordinated contract change.
--pipe also runs the same client suite against an isolated, disposable daemon.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / 'api'
LOCK = API / 'product-v1.lock.json'
CHECKS = {
    'machine': ('build_openrpc.py', '--check'),
    'provider': ('check_contract.py', '--require-wire-readiness'),
    'docker': ('verify.py',),
    'live': ('check.py',),
    'wayland': ('check.py',),
    'events': ('verify.py',),
}


def fingerprint():
    # Normalize line endings and JSON whitespace, not array order or values.
    paths = [path for group in CHECKS for path in sorted((API / (group + '-v1')).glob('*.json'))]
    return {p.relative_to(API).as_posix(): hashlib.sha256(json.dumps(
        json.loads(p.read_text(encoding='utf-8')), sort_keys=True, ensure_ascii=False,
        separators=(',', ':'), allow_nan=False).encode()).hexdigest() for p in paths}


def check_pipe(pipe, report):
    cmd = [sys.executable, '-B', '-u', 'tests/machine-v1/contract_test.py', '--json']
    if pipe:
        cmd.extend(['--pipe', pipe])
    run = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, encoding='utf-8',
                         env={**os.environ, 'PYTHONIOENCODING': 'utf-8'})
    if report:
        report.mkdir(parents=True, exist_ok=True)
        (report / ('daemon.json' if pipe else 'fake.json')).write_text(run.stdout, encoding='utf-8')
    data = json.loads(run.stdout)
    digest = hashlib.sha256((API / 'machine-v1/openrpc.json').read_bytes()).hexdigest()
    if data['openrpcSha256'] != digest or data['mode'] != ('real' if pipe else 'fake'):
        raise SystemExit('Wrong target or contract revision')
    print(data['mode'], digest, {k: data[k] for k in ('passed', 'failed', 'skipped')})
    for r in data['results']:
        if r['status'] == 'fail' or (r['status'] == 'skip' and r['target'] == 'fake:all'):
            print(r['target'], r['name'], r['detail'][:1024])
    if (run.returncode or data['failed'] or not data['passed'] or not data['results']
            or any(r['target'] == 'fake:all' and r['status'] != 'pass' for r in data['results'])):
        raise SystemExit('Pipe contract gate failed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--freeze', action='store_true')
    parser.add_argument('--pipe', help='explicit disposable test pipe; may create/delete test machines')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if not __debug__ or args.pipe == 'default' or args.pipe == '':
        parser.error('Use non-optimized Python and an isolated test endpoint')
    before = fingerprint()
    if not args.freeze and json.loads(LOCK.read_text(encoding='utf-8')) != before:
        raise SystemExit('Contract drift; review the generator, fake and clients before re-freezing')
    for name, (check, *flags) in CHECKS.items():
        subprocess.run([sys.executable, '-B', '-u', API / (name + '-v1') / check, *flags], cwd=ROOT, check=True)
    check_pipe(None, args.report)
    if args.pipe:
        check_pipe(args.pipe, args.report)
    if before != fingerprint():
        raise SystemExit('Contracts changed during verification')
    if args.freeze:
        LOCK.write_text(json.dumps(before, indent=2) + '\n', encoding='utf-8', newline='\n')


if __name__ == '__main__':
    main()
