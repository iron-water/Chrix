# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the real ext4 handoff for the case-sensitive xtables pair."""
from pathlib import Path
import shutil
import subprocess
import tempfile
from unittest import TestCase, main, skipUnless

from ext4_tree import MARK_STAGED, MARK_TARGET, populate_ext4, staging_name
from prepare import ISOLATED_BACKGROUND_UNITS, populate_isolated


class Ext4Tree(TestCase):
    def test_ambiguous_staging_name_is_rejected(self):
        other = MARK_TARGET.replace('MARK', 'mark')
        self.assertEqual(MARK_TARGET.casefold(), other.casefold())
        self.assertNotEqual(staging_name(MARK_TARGET).casefold(), staging_name(other).casefold())
        with self.assertRaisesRegex(ValueError, 'reserved xtables staging name'):
            staging_name(MARK_STAGED.lower())

    @skipUnless(shutil.which('mke2fs') and shutil.which('debugfs'), 'requires mke2fs and debugfs')
    def test_isolated_appliance_preserves_network_and_containerd(self):
        with tempfile.TemporaryDirectory() as work:
            parent = Path(work)
            tree = parent / 'tree'
            units = tree / 'upper/etc/systemd/system'
            wants = units / 'multi-user.target.wants'
            wants.mkdir(parents=True)
            (tree / 'isolated-data').mkdir()
            service = 'isolated-runtime.service'
            (units / service).write_bytes(b'[Unit]\n')
            (wants / service).symlink_to('../' + service)
            disk = parent / 'appliance.ext4'
            with disk.open('xb') as stream:
                stream.truncate(16 << 20)
            populate_isolated(tree, disk, set(), private_dirs={'isolated-data'})

            def check(command, name):
                path = '/upper/etc/systemd/system/' + name
                return subprocess.check_output(['debugfs', '-R', command + ' ' + path, str(disk)], stderr=subprocess.DEVNULL)

            self.assertTrue({'chrony.service', 'apt-daily.timer', 'snapd.socket'} <= set(ISOLATED_BACKGROUND_UNITS))
            for name in ISOLATED_BACKGROUND_UNITS:
                self.assertIn(b'/dev/null', check('stat', name), name)
            for name in ('systemd-networkd.service', 'systemd-networkd.socket', 'systemd-resolved.service',
                         'chrix-agent.service', 'chrix-probe-offline.service'):
                self.assertEqual(check('stat', name), b'', name)
            self.assertEqual(check('cat', service), b'[Unit]\n')
            self.assertIn(b'../isolated-runtime.service', check('stat', 'multi-user.target.wants/' + service))

    @skipUnless(shutil.which('mke2fs') and shutil.which('debugfs'), 'requires mke2fs and debugfs')
    def test_distinct_ext4_names_bytes_and_permissions(self):
        with tempfile.TemporaryDirectory() as work:
            parent = Path(work)
            tree = parent / 'tree'
            upper = tree / 'upper'
            data = tree / 'isolated-data'
            data.mkdir(parents=True)
            pair = {MARK_TARGET: b'target', MARK_TARGET.replace('MARK', 'mark'): b'match'}
            for name, content in pair.items():
                staged = upper / staging_name(name)
                staged.parent.mkdir(parents=True, exist_ok=True)
                staged.write_bytes(content)
            program = upper / 'usr/bin/probe'
            program.parent.mkdir(parents=True)
            program.write_bytes(b'#!/bin/sh\n')
            units = upper / 'etc/systemd/system'
            wants = units / 'multi-user.target.wants'
            wants.mkdir(parents=True)
            (units / 'probe.service').write_bytes(b'[Unit]\n')
            (wants / 'probe.service').symlink_to('../probe.service')
            disk = parent / 'case.ext4'
            with disk.open('xb') as stream:
                stream.truncate(16 << 20)

            populate_ext4(tree, disk, {'upper/usr/bin/probe'}, private_dirs={'isolated-data'})

            def debug(command):
                return subprocess.check_output(['debugfs', '-R', command, str(disk)], stderr=subprocess.DEVNULL)

            for name, content in pair.items():
                self.assertEqual(debug(f'cat /upper/{name}'), content)
                metadata = debug(f'stat /upper/{name}')
                self.assertRegex(metadata, rb'Type:\s+regular\s+Mode:\s+0644')
                self.assertRegex(metadata, rb'User:\s+0\s+Group:\s+0\b')
            self.assertEqual(debug(f'stat /upper/{MARK_STAGED}'), b'')
            self.assertRegex(debug('stat /upper/usr/bin/probe'), rb'Type:\s+regular\s+Mode:\s+0755')
            self.assertRegex(debug('stat /isolated-data'), rb'Type:\s+directory\s+Mode:\s+0700')
            self.assertIn(b'../probe.service', debug('stat /upper/etc/systemd/system/multi-user.target.wants/probe.service'))


if __name__ == '__main__':
    main()
