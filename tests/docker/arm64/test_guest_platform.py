#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise guest architecture decisions without booting or executing foreign ELF."""
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import struct
import sys
import tarfile
import tempfile
from types import SimpleNamespace
from unittest import TestCase, main
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
GUEST = REPO / 'product/Docker/Isolated/guest'
sys.path.insert(0, str(REPO / 'tests/oci/arm64'))
from ubuntu_inputs import selected_tar  # noqa: E402
from witness_archive import package  # noqa: E402

runtime = runpy.run_path(str(GUEST / 'isolated-runtime.py'))
preparer = runpy.run_path(str(GUEST / 'prepare-overlay.py'))


class Architecture(TestCase):
    def test_load_wire(self):
        for machine, request, expected in [('x86_64', [], 'linux/amd64'), ('aarch64', ['arm64'], 'linux/arm64')]:
            with self.subTest(machine=machine), patch('os.uname', return_value=SimpleNamespace(machine=machine), create=True):
                argv = runtime['import_command'](request, Path('/image.tar'))
                self.assertEqual(argv[-4:], ['erofs', '--platform', expected, '/image.tar'])
        for machine, request in [('aarch64', []), ('aarch64', ['amd64']), ('x86_64', ['arm64']), ('riscv64', [])]:
            with self.subTest(machine=machine, request=request), patch('os.uname', return_value=SimpleNamespace(machine=machine), create=True):
                with self.assertRaises(ValueError):
                    runtime['import_command'](request, Path('/image.tar'))

    def test_build_foreign_platform_is_refused_before_handshake(self):
        with patch('os.uname', return_value=SimpleNamespace(machine='aarch64'), create=True):
            with self.assertRaisesRegex(ValueError, 'build platform'):
                runtime['builder'](None, ['Dockerfile', 'platform=linux/amd64'])

    def test_elf_gate(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'native'
            data = bytearray(64)
            data[:6] = b'\x7fELF\x02\x01'
            struct.pack_into('<H', data, 18, 183)
            path.write_bytes(data)
            preparer['elf'](path, 'arm64')
            program = io.BytesIO(data)
            runtime['native_header'](program)
            self.assertEqual(program.tell(), 0)
            with self.assertRaisesRegex(ValueError, 'amd64 ELF'):
                preparer['elf'](path)
            struct.pack_into('<H', data, 18, 62)
            path.write_bytes(data)
            preparer['elf'](path)
            with self.assertRaisesRegex(ValueError, 'arm64 ELF'):
                preparer['elf'](path, 'arm64')
            with self.assertRaisesRegex(ValueError, 'native ARM64'):
                runtime['native_header'](io.BytesIO(data))

    def test_runtime_probe_acknowledges_before_hashing_and_reports_mismatch(self):
        pins = ['a' * 64] * 4 + ['', '']
        frames = [struct.pack('!BI', 4, 0)]

        class Peer:
            def sendall(self, message):
                frames.append(message)

        def verify(arch, paths, received):
            self.assertEqual((arch, received), ('arm64', pins))
            self.assertEqual(frames, [struct.pack('!BI', 4, 0)])
            raise ValueError('runtime asset digest mismatch')

        probe = runtime['probe']
        with patch.dict(probe.__globals__, guest_arch=lambda: 'arm64', probe_runtime=verify):
            probe(Peer(), pins, transport_ready=True)
        self.assertEqual(frames[-1], struct.pack('!BIi', 3, 4, 2))
        self.assertEqual(len(frames), 2)

    def test_private_request_nonce_is_required_before_dispatch(self):
        request = json.dumps({'nonce': 'a' * 64, 'op': 'probe', 'args': []}).encode()

        class Peer(io.BytesIO):
            def settimeout(self, _):
                pass

            def recv(self, size):
                return self.read(size)

        wire = struct.pack('!I', len(request)) + request
        verify = runtime['authenticate']
        self.assertEqual(verify(Peer(wire), 'a' * 64)['op'], 'probe')
        with self.assertRaisesRegex(ValueError, 'invalid private request nonce'):
            verify(Peer(wire), 'b' * 64)

    def test_runtime_probe_requires_healthy_erofs_and_real_server(self):
        expected = ['/usr/local/lib/chrix/isolated-runtime.py', '/usr/bin/containerd', '/usr/bin/runc', '/usr/bin/nerdctl']
        data = bytearray(64)
        data[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<H', data, 18, 183)
        digest = sha256(data).hexdigest()
        probe = runtime['probe_runtime']
        for plugin, version, code in [
            (b'io.containerd.snapshotter.v1 erofs linux/arm64/v8 ok\n', b'Server:\n  Version: 2.2.2\n', 0),
            (b'io.containerd.snapshotter.v1 erofs linux/arm64/v8 error\n', b'Server:\n  Version: 2.2.2\n', 1),
            (b'io.containerd.snapshotter.v1 erofs linux/arm64/v8 ok\n', b'Client:\n  Version: 2.2.2\n', 1),
        ]:
            commands = iter([plugin, version])
            with self.subTest(plugin=plugin, version=version), patch.dict(probe.__globals__,
                    open=lambda *_: io.BytesIO(data), run=lambda *a, **k: SimpleNamespace(returncode=0, stdout=next(commands))):
                observed, output = probe('arm64', expected, [digest] * 4 + ['', ''])
                self.assertEqual(observed, code)
                if code == 0:
                    result = json.loads(output)
                    self.assertEqual((result['arch'], result['erofs'], result['containerd']), ('arm64', True, '2.2.2'))

    def test_package_links_cannot_supply_payload(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'members.tar'
            with tarfile.open(path, 'w') as archive:
                item = tarfile.TarInfo('good')
                item.size = 3
                archive.addfile(item, io.BytesIO(b'abc'))
                item = tarfile.TarInfo('bad')
                item.type = tarfile.SYMTYPE
                item.linkname = 'good'
                archive.addfile(item)
            self.assertEqual(selected_tar(path, False, {'good'}), {'good': b'abc'})
            with self.assertRaisesRegex(ValueError, 'invalid payload member'):
                selected_tar(path, False, {'bad'})

    def test_witness_has_one_native_platform_and_legacy_tag(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            fake = path / 'witness.elf'
            fake.write_bytes(b'archive serialization witness')
            archive_path = path / 'witness.tar'
            pins = package(fake, archive_path)
            with tarfile.open(archive_path) as archive:
                descriptor, = json.load(archive.extractfile('index.json'))['manifests']
                self.assertEqual(descriptor['platform'], dict(os='linux', architecture='arm64', variant='v8'))
                self.assertEqual(descriptor['digest'], pins['manifestDigest'])
                legacy, = json.load(archive.extractfile('manifest.json'))
                config = json.load(archive.extractfile(legacy['Config']))
                self.assertEqual(legacy['RepoTags'], [pins['tag']])
                self.assertEqual(config['config']['Entrypoint'], ['/witness'])


if __name__ == '__main__':
    main()
