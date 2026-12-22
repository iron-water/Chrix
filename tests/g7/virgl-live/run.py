# SPDX-License-Identifier: GPL-2.0-or-later
"""Run a private Windows broker, Linux relay and physical renderer. No TCP listeners."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'sdk/python'))
from chrix import MachineClient

FILES = ('chrix-virgl-vtest.exe', 'chrix-virgl-wgl.dll', 'libvirglrenderer-1.dll',
         'libepoxy-0.dll', 'libwinpthread-1.dll')


def digest(file):
    with file.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def require(test, error):
    if not test:
        raise AssertionError(error)


@contextmanager
def daemon(bundle, out, tag, grant=None):
    pipe = 'chrix-virgl-' + uuid.uuid4().hex
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith('CHRIX_')}
    for name, directory in [('CHRIX_HOME', 'home'), ('CHRIX_STAGE_ROOT', 'stage'), ('TEMP', 'tmp'), ('TMP', 'tmp'),
                            ('CHRIX_SHARED_CACHE', 'cache'), ('CHRIX_MOUNT_ROOT', 'mount')]:
        (out / directory).mkdir(exist_ok=True)
        env[name] = str(out / directory)
    env.update(CHRIX_ASSETS=str(out / 'manifest.json'), CHRIX_RUNTIME=str(bundle / 'worker'),
               CHRIX_PIPE=pipe, CHRIX_NO_WARM_POOL='1', CHRIX_NO_AUTO_DEVDRIVE='1')
    if grant:
        env['CHRIX_VIRGL_GRANT'] = grant
    with (out / (tag+'.log')).open('xb') as log:
        process = subprocess.Popen([bundle/'chrix.exe', 'daemon', '--pipe', pipe, '--idle-seconds', '3'],
                                   cwd=out, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        try:
            with MachineClient.connect(pipe, timeout=180, connect_timeout=20) as client:
                require('wayland' in client.capabilities, 'Wayland relay missing')
                yield client
        finally:
            try:
                process.wait(15)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(10)
                raise
            require(process.returncode == 0, 'private daemon failed')


def scenario(bundle, relay, pin, out, mesa_demo=None):
    folder = bundle/'virgl'
    hashes = {name: digest(folder/name) for name in FILES}
    expected = hashlib.sha256(b''.join(bytes.fromhex(h) for h in hashes.values())).hexdigest()
    require(expected == pin, 'renderer pin mismatch')
    base = bundle/'assets/amd64'
    manifest = json.loads((base/('manifest-gui.json' if mesa_demo else 'manifest.json')).read_bytes())
    require(manifest['WaylandRelay'] and manifest['Architecture'] == 'amd64', 'wrong test assets')
    require(manifest.get('VirglRelay') is True, 'bundle lacks the packaged GPU relay')
    for key in ('Root', 'Initrd', 'Blank'):
        path = base/manifest[key]
        require(digest(path) == manifest[key+'Sha'], 'asset changed: '+key)
        manifest[key] = str(path)
    out.mkdir(parents=True, exist_ok=False)
    # Archive the package inventory separately. The runtime consumes a bounded
    # asset record containing the independently checked root, disk and initrd.
    packages = manifest.pop('OverlayDebs', None)
    if packages is not None:
        (out/'overlay-debs.json').write_text(json.dumps(packages, indent=2), encoding='utf-8')
    (out/'manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    report = dict(files=hashes, helperPin=pin, relay=digest(relay), cli=digest(bundle/'chrix.dll'),
                  worker=digest(bundle/'worker/Chrix.Worker.dll'), checks=[], passed=False)
    name = 'virgl-test'
    with daemon(bundle, out, 'create') as client:
        machine = client.machine_create(name, arch='amd64', cpus=1, ram_mib=512, live=True)
        instance = machine['instanceId']
        bound = dict(name=name, expectedId=instance)
        client.call('wayland.configure', dict(**bound, enabled=True, clipboardText=False))
    report['instance'] = instance
    try:
        with daemon(bundle, out, 'gpu', instance+':'+pin) as client:
            def shell(command):
                rc, stdout, stderr = client.exec_run(name, ['/bin/sh', '-ec', command], expected_id=instance,
                    timeout_ms=90000, capture_stdout=True, capture_stderr=True)
                message = (stdout+stderr).decode(errors='replace').strip()
                print(message, flush=True)
                require(rc == 0, f'guest exit {rc} {message[-500:]}')
                if message:
                    report['checks'].append(message)
                return message
            try:
                client.machine_start(name, expected_id=instance)
                shell('grep -qw chrix.virgl=1 /proc/cmdline && test ! -e /sys/class/net/eth0 && mkdir -m 0700 /tmp/chrix-gpu')
                shell(f"echo '{digest(relay)}  /usr/local/lib/chrix/chrix-virgl-relay' | sha256sum -c -")
                for file, leaf in [(HERE/'guest.py', 'guest.py'), (HERE.parent/'virgl/vtest_smoke.py', 'vtest_smoke.py')]:
                    data = file.read_bytes()
                    result = client.fs_write(name, '/tmp/chrix-gpu/'+leaf, data, expected_id=instance, expected_bytes=len(data))
                    require(result['bytesWritten'] == len(data), 'incomplete upload')
                run = 'cd /tmp/chrix-gpu; python3 -I -B guest.py '
                witness = shell('''cd /tmp/chrix-gpu
/usr/local/lib/chrix/chrix-virgl-relay --enable --socket /tmp/chrix-gpu/vtest --once 2>relay.log & pid=$!
trap 'kill "$pid" 2>/dev/null || true; cat relay.log' EXIT
i=0; while ! test -S vtest; do i=$((i+1)); test "$i" -lt 100; sleep .03; done
python3 -I -B guest.py /tmp/chrix-gpu/vtest
''')
                require(witness.count('81920 pixels') == 2 and '327680 bytes' in witness, 'missing GPU witness')
                if mesa_demo:
                    demo = mesa_demo.read_bytes()
                    report['eglDemo'] = digest(mesa_demo)
                    client.fs_write(name, '/tmp/chrix-gpu/demo', demo, expected_id=instance, expected_bytes=len(demo))
                    observed = shell('''cd /tmp/chrix-gpu
chmod 0700 demo
/usr/local/lib/chrix/chrix-virgl-relay --enable --socket /tmp/chrix-gpu/mesa --once 2>mesa.log & pid=$!
trap 'kill "$pid" 2>/dev/null || true; cat mesa.log' EXIT
i=0; while ! test -S mesa; do i=$((i+1)); test "$i" -lt 100; sleep .03; done
export EGL_PLATFORM=surfaceless MESA_SHADER_CACHE_DISABLE=true GALLIUM_DRIVER=virpipe VTEST_SOCKET_NAME=$PWD/mesa
./demo --expect-renderer virgl
wait "$pid"
''')
                    require('GL_RENDERER: virgl' in observed and 'mismatches=0' in observed and 'PASS egl-gles2-demo' in observed, 'EGL readback failed')
                client.call('wayland.configure', dict(**bound, enabled=False, clipboardText=False))
                require('PASS 4047 refused' in shell(run+'denied'), 'GPU remained after revoke')
            finally:
                if client.machine_get(name, expected_id=instance)['state'] != 'stopped':
                    client.machine_stop(name, expected_id=instance)
                client.machine_delete(name, expected_id=instance)
                require(not client.machine_list()['machines'], 'private machine still registered')
        report['passed'] = True
    finally:
        (out/'receipt.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('bundle', 'relay', 'out'):
        parser.add_argument('--'+key, type=Path, required=True)
    parser.add_argument('--pin', required=True)
    parser.add_argument('--mesa-demo', type=Path, help='Linux EGL demo, with a GUI manifest containing the Mesa runtime')
    args = parser.parse_args()
    scenario(args.bundle.resolve(strict=True), args.relay.resolve(strict=True), args.pin, args.out.resolve(), args.mesa_demo)
