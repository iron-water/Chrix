#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Re-verify a saved tests/docker/g6/builder/smoke.py run without a guest.

All checks use files retained in --work: the command receipts, image archives,
OCI blob hashes, layer bytes, and the recorded stopped-machine receipts.
Optional --bundle and --cli-dir re-check their hashes against receipt.json.
"""
import argparse
import json
from pathlib import Path
import sys

import smoke


def verify_run(work, bundle=None, cli_dir=None):
    work = Path(work).resolve(strict=True)
    receipt = json.loads((work / 'receipt.json').read_text(encoding='utf-8'))
    if receipt.get('schema') != 1 or receipt.get('result') != 'PASS':
        raise AssertionError('receipt is not a PASS smoke report')
    if receipt.get('testedRoutes') != ['session', 'legacy']:
        raise AssertionError('receipt does not cover both Buildx and legacy routes')
    if receipt.get('daemonExit') != 0:
        raise AssertionError('daemon exit was not 0')

    evidence = receipt.get('evidenceSha256', {})
    required = {'session-build.log', 'session-inspect.json', 'session-saved.tar',
                'legacy-build.log', 'legacy-inspect.json', 'legacy-saved.tar',
                'cleanup.log', 'cleanup-state.json', 'verify.json', 'version.json',
                'builder.json', 'ping.txt', 'buildx-version.log'}
    if not required <= set(evidence):
        raise AssertionError('receipt evidence list is incomplete')
    for relative, expected in evidence.items():
        path = (work / relative).resolve()
        if not path.is_relative_to(work) or not path.is_file() or smoke.sha256(path) != expected:
            raise AssertionError(f'evidence hash mismatch: {relative}')

    marker = (work / 'context/marker').read_bytes()
    if marker != smoke.MARKER:
        raise AssertionError('build context marker changed')
    routes = receipt.get('routes', {})
    checked = {}
    for kind in ('session', 'legacy'):
        route = routes.get(kind)
        if not isinstance(route, dict):
            raise AssertionError(f'missing route receipt: {kind}')
        build_log = (work / (kind + '-build.log')).read_text(encoding='utf-8')
        if not build_log.rstrip().endswith('exit=0'):
            raise AssertionError(f'{kind} build did not exit 0')
        rows = smoke.read_receipt_json(work / (kind + '-inspect.json'))
        if len(rows) != 2 or rows[0]['Id'] != rows[1]['Id'] or not rows[0]['Id'].startswith('sha256:'):
            raise AssertionError(f'{kind} tag lookup mismatch')
        image = rows[0]
        tags = {'chrix-build-proof:' + kind, 'chrix-build-proof:' + kind + '-alias'}
        if not tags <= set(image['RepoTags']):
            raise AssertionError(f'{kind} tags missing')
        if image['Architecture'] != 'amd64' or image['Os'] != 'linux':
            raise AssertionError(f'{kind} image platform mismatch')
        if image['Config']['Labels'].get('chrix.fixture') != 'g6-builder':
            raise AssertionError(f'{kind} image label mismatch')
        if (work / (kind + '-digest.log')).read_text(encoding='utf-8').splitlines() != ['exit=0', image['Id']]:
            raise AssertionError(f'{kind} digest lookup mismatch')
        if (work / (kind + '-save.log')).read_text(encoding='utf-8').strip() != 'exit=0':
            raise AssertionError(f'{kind} image save failed')
        info = smoke.validate_image_archive(work / (kind + '-saved.tar'), {'payload': marker})
        if info['configDigest'] != image['Id'] or info['configDigest'] != route.get('configDigest'):
            raise AssertionError(f'{kind} config digest mismatch')
        manifest = image['RepoDigests'][0].split('@', 1)[1]
        if info['manifestDigest'] != manifest or info['manifestDigest'] != route.get('manifestDigest'):
            raise AssertionError(f'{kind} manifest digest mismatch')
        if info['archiveSha256'] != route.get('archiveSha256'):
            raise AssertionError(f'{kind} archive hash mismatch')
        if route.get('repoTags') != image['RepoTags']:
            raise AssertionError(f'{kind} tag receipt mismatch')
        checked[kind] = info
    if checked['session']['configDigest'] != checked['legacy']['configDigest'] or \
            checked['session']['manifestDigest'] != checked['legacy']['manifestDigest']:
        raise AssertionError('Buildx and legacy image identities differ')

    runtime = receipt.get('runtime', {})
    if runtime.get('ApiVersion') != '1.48' or runtime.get('Platform', {}).get('Name') != 'Chrix isolated':
        raise AssertionError('unexpected server version receipt')
    worker = receipt.get('worker', {})
    if not all(isinstance(worker.get(k), str) and worker[k] for k in ('version', 'revision', 'worker')):
        raise AssertionError('incomplete BuildKit worker receipt')
    ping = (work / 'ping.txt').read_bytes()
    if b'Builder-Version: 2\r\n' not in ping or b'API-Version: 1.48' not in ping:
        raise AssertionError('Docker ping receipt is incomplete')
    cleanup = receipt.get('cleanup', {})
    states = cleanup.get('states', {})
    if not states or cleanup.get('errors') or not isinstance(cleanup.get('disksReclaimed'), bool):
        raise AssertionError('guest cleanup was not recorded')
    if any(state.get('backend') != 'stopped' or state.get('running') for state in states.values()):
        raise AssertionError('an owned guest machine is still running')
    if 'exit=0' not in (work / 'cleanup.log').read_text(encoding='utf-8'):
        raise AssertionError('cleanup receipt did not confirm a stopped machine')

    inputs = receipt.get('inputs', {})
    if bundle is not None:
        bundle = Path(bundle).resolve(strict=True)
        for relative, expected in inputs.get('bundleAssets', {}).items():
            if smoke.sha256(bundle / relative) != expected:
                raise AssertionError(f'bundle asset changed: {relative}')
    if cli_dir is not None:
        cli_dir = Path(cli_dir).resolve(strict=True)
        for relative, expected in inputs.get('cliAssets', {}).items():
            if smoke.sha256(cli_dir / relative) != expected:
                raise AssertionError(f'client asset changed: {relative}')
    return checked['session']['configDigest'], checked['session']['manifestDigest'], states


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True, help='smoke.py work directory containing receipt.json')
    parser.add_argument('--bundle', type=Path, help='optional bundle to re-hash against receipt.json')
    parser.add_argument('--cli-dir', type=Path, help='optional client directory to re-hash against receipt.json')
    args = parser.parse_args(argv)
    try:
        config, manifest, states = verify_run(args.work, args.bundle, args.cli_dir)
    except Exception as exc:
        print(f'FAIL: {type(exc).__name__}: {exc}', file=sys.stderr)
        return 1
    print(f'PASS {args.work}: session+legacy {config} {manifest}; stopped={len(states)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
