#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Opt-in, real guest smoke using only an explicitly selected P4 endpoint and preloaded OCI images.

This is not the stock Testcontainers, Buildx, or Postgres-template acceptance suite.
Exit 77 means no suitable test inputs or no verified daemon; no host Docker fallback.
"""
import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--docker', type=pathlib.Path, required=True)
    ap.add_argument('--endpoint', required=True, help='explicit disposable chrix-docker SID + fixture suffix')
    ap.add_argument('--image', required=True, help='preseeded BusyBox with busybox sh, httpd, wget and nslookup, named by platform manifest digest')
    ap.add_argument('--scratch', type=pathlib.Path, required=True)
    ap.add_argument('--skip-build', action='store_true', help='run only the runtime portion')
    args = ap.parse_args()
    if not re.fullmatch(r'npipe:////\./pipe/chrix-docker-S-1-[0-9-]+-[A-Za-z0-9]{8,32}', args.endpoint) or \
            not re.fullmatch(r'[A-Za-z0-9._/:\-]+@sha256:[a-f0-9]{64}', args.image) or \
            not args.docker.is_absolute() or not args.docker.is_file() or os.name != 'nt':
        print('BLOCKED: supply an explicit disposable P4 Windows pipe, a Docker CLI, and an independently pinned offline BusyBox image')
        return 77
    scratch = args.scratch.resolve(strict=True)
    temp = 'p4test-' + uuid.uuid4().hex[:12]
    started, nets, built = [], [], []
    with tempfile.TemporaryDirectory(prefix=temp, dir=scratch) as directory:
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('DOCKER_', 'BUILDKIT_'))}
        env.update(DOCKER_HOST=args.endpoint, DOCKER_API_VERSION='1.48', DOCKER_CONFIG=directory, DOCKER_BUILDKIT='0')

        def docker(*argv, check=True, timeout=180):
            result = subprocess.run([str(args.docker), '--host', args.endpoint, *argv], cwd=directory,
                                    capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout,
                                    env=env)
            if check and result.returncode:
                raise RuntimeError(f'docker {argv[0]} failed ({result.returncode}): {result.stderr.strip()}')
            return result

        info = docker('info', '--format', '{{json .}}', check=False)
        if info.returncode:
            print('BLOCKED: selected isolated endpoint is unavailable')
            return 77
        server = json.loads(info.stdout)
        if server.get('Name') != 'chrix' or server.get('OperatingSystem') != 'Chrix isolated Linux' or server.get('Driver') != 'erofs':
            print('BLOCKED: selected endpoint does not identify the isolated guest backend')
            return 77
        receipt = docker('image', 'inspect', args.image, '--format', '{{json .}}', check=False)
        if receipt.returncode or not any(x.endswith(args.image.split('@')[1]) for x in json.loads(receipt.stdout).get('RepoDigests', [])):
            print('BLOCKED: independently pinned fixture image is not preseeded')
            return 77
        try:
            project, other = temp + '-a', temp + '-b'
            for name in (project, other):
                network = name + '_default'
                _ = docker('network', 'create', '--label', 'com.docker.compose.project=' + name, network)
                nets.append(network)
            server_name = temp + '-server'
            started.append(server_name)
            _ = docker('run', '--pull=never', '-d', '--name', server_name, '--label', 'com.docker.compose.project=' + project,
                       '--network', nets[0], '--network-alias', 'p4service', '-p', '127.0.0.1::8080', args.image,
                       'sh', '-c', 'mkdir -p /www && printf P4-BODY >/www/index.html && exec httpd -f -p 8080 -h /www')
            server_status = json.loads(docker('inspect', '--format', '{{json .}}', server_name).stdout)
            assert server_status['State']['Running'] and server_status['Chrix']['Placement'] == 'project'
            published = server_status['NetworkSettings']['Ports']['8080/tcp'][0]
            assert published['HostIp'] == '127.0.0.1' and int(published['HostPort']) >= 1024
            url = 'http://127.0.0.1:' + published['HostPort'] + '/'
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            for i in range(35):
                try:
                    with opener.open(url, timeout=1) as response:
                        assert response.read(32) == b'P4-BODY'
                    break
                except OSError:
                    if i == 34:
                        raise
                    time.sleep(0.1)
            client = temp + '-client'
            result = docker('run', '--pull=never', '--name', client, '--label', 'com.docker.compose.project=' + project,
                            '--network', nets[0], args.image, 'wget', '-qO-', 'http://p4service:8080/')
            started.append(client)
            assert result.stdout == 'P4-BODY'
            excluded = temp + '-excluded'
            denied = docker('create', '--pull=never', '--name', excluded, '--label', 'com.docker.compose.project=' + other,
                            '--network', nets[0], args.image, 'true', check=False)
            if not denied.returncode:
                started.append(excluded)
                raise AssertionError('cross-project join succeeded')
            per_con = temp + '-private'
            _ = docker('create', '--pull=never', '--name', per_con, '--label', 'com.docker.compose.project=' + project,
                       '--label', 'chrix.placement=container', args.image, 'true')
            started.append(per_con)
            assert json.loads(docker('inspect', '--format', '{{json .Chrix}}', per_con).stdout)['Placement'] == 'container'
            executed = docker('exec', server_name, 'sh', '-c', 'printf stdout; printf stderr >&2; exit 37', check=False)
            assert (executed.returncode, executed.stdout, executed.stderr) == (37, 'stdout', 'stderr')
            if not args.skip_build:
                context = pathlib.Path(directory) / 'context'
                context.mkdir()
                (context / 'Dockerfile').write_text('FROM scratch\nCOPY marker /marker\n', encoding='ascii')
                (context / 'marker').write_text('P4-BUILDKIT\n', encoding='ascii')
                tag = temp + ':built'
                _ = docker('build', '-t', tag, str(context))
                built.append(tag)
                assert json.loads(docker('image', 'inspect', '--format', '{{json .}}', tag).stdout)['Id'].startswith('sha256:')
            _ = docker('stop', '-t', '2', server_name)
            try:
                with opener.open(url, timeout=1):
                    raise AssertionError('publication still serving after stop')
            except OSError:
                pass
        finally:
            failures = []
            for command, names in ((['rm', '-f', '-v'], started), (['network', 'rm'], nets), (['image', 'rm'], built)):
                for resource in reversed(names):
                    cleanup = docker(*command, resource, check=False)
                    if cleanup.returncode and not any(text in cleanup.stderr.lower() for text in ('no such', 'not found')):
                        failures.append(resource)
            if failures:
                raise RuntimeError('isolated fixture cleanup failed: ' + ', '.join(failures))
    result = 'PASS explicit isolated endpoint: guest run/exec, publication/revoke, project DNS/denial, placement'
    print(result if args.skip_build else result + ', local BuildKit export')
    return 0


if __name__ == '__main__':
    sys.exit(main())
