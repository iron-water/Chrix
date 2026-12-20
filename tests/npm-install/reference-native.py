# SPDX-License-Identifier: GPL-2.0-or-later
"""WSL peer for the native workbench. Run on ext4 with the same extracted fixture."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import time
from urllib.request import ProxyHandler, build_opener


LOCK = '0a03f43c7a0864fe60346fe435038dd729ba84295462531678bdbfb842354d28'


def run(qual, node, output, project_out=None):
    if project_out is not None and project_out.exists():
        raise FileExistsError(project_out)
    with tempfile.TemporaryDirectory(prefix='chrix-npm-') as td:
        base = Path(td)
        project = base / 'project'
        shutil.copytree(qual / 'project', project)
        cache = base / 'cache'
        cache.mkdir()
        lock = project / 'package-lock.json'
        if hashlib.sha256(lock.read_bytes()).hexdigest() != LOCK or (project / 'node_modules').exists():
            raise ValueError('expected a clean, pinned guest project')
        env = dict(PATH=str(node.parent)+':/usr/bin:/bin', HOME=str(base), npm_config_cache=str(cache),
                   npm_config_registry='http://127.0.0.1:18219', npm_config_replace_registry_host='always',
                   npm_config_audit='false', npm_config_fund='false', npm_config_update_notifier='false',
                   npm_config_progress='false')
        npm = [node, qual / 'npm/bin/npm-cli.js']
        def command(*args):
            return sp.check_output(args, cwd=project, env=env, timeout=420)
        if command(node, '--version').strip()!=b'v26.14.0' or command(*npm, '--version').strip()!=b'12.2.3':
            raise ValueError('workbench Node/npm version mismatch')
        # Version probes can create npm log files. Start install with an empty cache.
        shutil.rmtree(cache)
        cache.mkdir()
        server = sp.Popen([sys.executable, str(Path(__file__).with_name('guest-registry.py')),
                           str(qual)], cwd=base, env=env)
        try:
            client = build_opener(ProxyHandler({}))
            for _ in range(80):
                if server.poll() is not None:
                    raise RuntimeError('registry did not start')
                try:
                    with client.open(env['npm_config_registry']+'/ready', timeout=2) as response:
                        if response.read(12)==b'ready\n':
                            break
                except OSError:
                    pass
                time.sleep(.1)
            else:
                raise TimeoutError('offline registry')
            if server.poll() is not None or any(cache.iterdir()):
                raise RuntimeError('unclean workbench')
            start = time.monotonic_ns()
            command(*npm, 'install')
            elapsed = (time.monotonic_ns() - start) / 1e9
            if hashlib.sha256(lock.read_bytes()).hexdigest()!=LOCK:
                raise RuntimeError('lockfile changed')
            json.loads(command(*npm, 'ls', '--all', '--json'))
            smoke = command(*npm, 'run', 'smoke')
            if b'CHRIX-REGISTRY-SMOKE=42' not in smoke.splitlines():
                raise RuntimeError('missing smoke marker')
        finally:
            server.terminate()
            server.wait(timeout=10)
        if project_out:
            shutil.copytree(project, project_out, symlinks=True)
        result = dict(backend='wsl2', lockSha256=LOCK, node='26.14.0', npm='12.2.3',
                      installSeconds=elapsed, passed=True)
        with output.open('x', encoding='utf-8') as f:
            json.dump(result, f, indent=2)
        print('PASS WSL npm install', elapsed)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--fixture', type=Path, required=True)
    ap.add_argument('--node', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--project-out', type=Path)
    a = ap.parse_args()
    run(a.fixture.resolve(strict=True), a.node.resolve(strict=True), a.out, a.project_out)
