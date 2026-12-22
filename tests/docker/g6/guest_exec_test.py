# SPDX-License-Identifier: GPL-2.0-or-later
"""Linux-only offline checks for isolated guest exec and the Docker wire status."""
import json
import os
from pathlib import Path
import runpy
import struct
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch


@unittest.skipUnless(hasattr(os, 'O_PATH'), 'requires Linux directory descriptors')
class ExecTests(unittest.TestCase):
    def setUp(self):
        self.api = runpy.run_path(str(Path(__file__).resolve().parents[3] /
                                      'product/Docker/Isolated/guest/isolated-runtime.py'))
        self.files = tempfile.TemporaryDirectory()
        self.addCleanup(self.files.cleanup)
        self.root = Path(self.files.name)
        (self.root / 'exec').mkdir()
        (self.root / 'bin').mkdir()
        (self.root / 'bin/ok').touch()

    def test_only_proven_missing(self):
        absent = self.api['absent_executable']
        (self.root / 'link').symlink_to('bin', target_is_directory=True)
        (self.root / 'bin/indirect').symlink_to('/elsewhere')
        for command in ('/bin/ok', '/link/missing', '/bin/indirect', 'sh', '/foo/../bar', '/', '/bin//sh'):
            self.assertFalse(absent(self.root, command), command)
        self.assertTrue(absent(self.root, '/bin/sh'))
        self.assertTrue(absent(self.root, '/absent/sh'))
        self.assertFalse(absent(self.root / 'retired', '/bin/sh'))

    def test_exit_and_owner(self):
        dispatch = self.api['dispatch']
        owner, session, actual = '1' * 64, '2' * 64, '3' * 64
        doc = {'Name': '/cxi-' + owner, 'Config': {'Labels': {'chrix-isolated.owner': owner}},
               'State': {'Running': True, 'Pid': 123}, 'Id': actual}
        flags = ['exec', '--env', 'LANG=C', '--', 'cxi-' + owner, '/bin/sh']
        data = bytearray()
        def fake_run(*args, **kwargs):
            return SimpleNamespace(returncode=0, stdout=json.dumps([doc]))
        def missing(root, command):
            self.assertEqual(root, '/proc/123/root')
            return self.api['absent_executable'](self.root, command)
        original = dispatch.__globals__['absent_executable']
        self.api = dict(self.api, absent_executable=original)
        with patch.dict(dispatch.__globals__, run=fake_run, ROOT=self.root, absent_executable=missing):
            dispatch(SimpleNamespace(sendall=data.extend), {'op': 'exec', 'args': ['mux', session, *flags]})
            self.assertTrue(data.startswith(struct.pack('!BI', 4, 0)))
            self.assertTrue(data.endswith(struct.pack('!BIi', 3, 4, 127)))
            self.assertEqual((self.root / 'exec' / session).read_bytes(), b'127')
            cmd = self.api['exec_command'](session, ['exec', '--', 'cxi-' + owner, '/bin/ok', 'exit 7'])
            self.assertEqual(cmd[-3:], [actual, '/bin/ok', 'exit 7'])
            doc['Config']['Labels'].clear()
            with self.assertRaisesRegex(ValueError, 'identity mismatch'):
                self.api['exec_command'](session, flags)


if __name__ == '__main__':
    unittest.main()
