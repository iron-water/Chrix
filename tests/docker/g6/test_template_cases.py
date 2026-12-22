# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline assertions for the G6 driver. No live runtime evidence is generated."""
import hashlib
import json
import unittest
from unittest.mock import patch
import uuid

import template_cases as cases


class Controls(unittest.TestCase):
    def test_volume_is_specific_to_its_unstarted_owner(self):
        cid = 'c' * 64
        source = hashlib.sha256((cid + '\0' + cases.VOLUME).encode()).hexdigest()
        machine = {'InstanceId': 'b' * 32}
        mount = dict(Type='anonymous', Target=cases.VOLUME, Source=source)
        row = dict(Id=cid, Placement='container:' + cid, GuestId=cid, State='created', Mounts=[mount], Machine=machine)
        volume = dict(Name=source, Anonymous=True, Placement=row['Placement'], Machine=machine)
        path = cases.volume_path(row, {source: volume})
        self.assertEqual(path, '/var/lib/chrix-isolated/volumes/' + hashlib.sha256(source.encode()).hexdigest())
        for change in ({'Generation': 1}, {'GuestId': 'd' * 64}, {'State': 'running'}, {'Intent': 'start'},
                       {'Mounts': [dict(mount, GuestSource='old')]}, {'Mounts': [dict(mount, Type='bind')]}):
            with self.assertRaises(RuntimeError):
                cases.volume_path({**row, **change}, {source: volume})
        with self.assertRaises(RuntimeError):
            cases.volume_path(row, {source: dict(volume, Machine=None)})

    def test_contract_key_and_anonymous_name(self):
        base = cases.CONTRACT['read']('vectors.json')['templateBase']
        row = dict(ImageDigest=base['imageDigest'], Env=[k + '=' + v for k, v in base['env'].items()],
                   Entrypoint=base['entrypoint'], Cmd=base['cmd'],
                   Mounts=[dict(Type='tmpfs', Target='/tmp'), dict(Type='anonymous', Target=cases.VOLUME, Source='a')])
        key = cases.template_key(row)
        self.assertEqual(key, cases.CONTRACT['template_digest'](cases.POLICY, base))
        row['Mounts'][1]['Source'] = 'b'
        self.assertEqual(key, cases.template_key(row))
        self.assertNotEqual(key, cases.template_key(dict(row, Env=['TZ=UTC', 'POSTGRES_DB=other'])))

    def test_existing_rejects_missing_data_and_misleading_cold(self):
        source = dict(key='A', machine='source', postmaster='1|10')
        target = dict(key='A', machine='prior', restored=False, seedPostmaster='1|20', postmaster='2|20')
        token = 'f' * 32
        cases.check_existing(target, source, 'prior', token, token)
        for delta in ({'restored': True}, {'machine': 'foreign'}, {'key': 'B'}, {'postmaster': '1|10'},
                      {'postmaster': '1|20'}, {'postmaster': '2|30'}, {'seedPostmaster': '1|10', 'postmaster': '2|10'}):
            with self.assertRaises(RuntimeError):
                cases.check_existing({**target, **delta}, source, 'prior', token, token)
        with self.assertRaises(RuntimeError):
            cases.check_existing(target, source, 'prior', token, '')

    def test_sql_witness_requires_real_data_directory_and_unseeded_controls(self):
        token = 'b' * 32
        prefix = '1.55|123|' + cases.VOLUME
        for seeded, marker in ((True, token), (False, 't')):
            self.assertEqual(cases.pg_witness(lambda *args: prefix + '|' + marker, seeded), ('1.55|123', marker))
        for seeded, row in ((True, prefix + '/cluster|' + token), (True, prefix + '|'), (False, prefix + '|f'),
                            (True, prefix + '|t'), (True, prefix + '|' + token + '\n' + prefix + '|' + token)):
            with self.assertRaises(RuntimeError):
                cases.pg_witness(lambda *args: row, seeded)

    def test_offline_helper_uses_pinned_image_and_retires_on_failure(self):
        path = '/var/lib/chrix-isolated/volumes/' + 'a' * 64
        token = 'f' * 32
        with patch.object(cases.uuid, 'uuid4', return_value=uuid.UUID(hex=token)):
            for result in ('ok', 'sql', 'shutdown'):
                calls = []

                def nerd(*argv):
                    calls.append(argv)
                    if argv[0] == 'inspect':
                        state = dict(Status='exited', Running=False, ExitCode=int(result == 'shutdown'))
                        return json.dumps([dict(Name='/' + argv[1], State=state)])
                    if argv[0] == 'exec':
                        if argv[3] == '/bin/sh':
                            return 'ready'
                        if argv[-1].startswith('SELECT'):
                            return '1|42|' + cases.VOLUME + '|' + (token if result != 'sql' else 'e' * 32)
                    return ''

                if result == 'ok':
                    self.assertEqual(cases.initialize_volume(nerd, path), ('1|42', token))
                    self.assertEqual([a[0] for a in calls], ['create', 'start', 'exec', 'exec', 'exec', 'kill', 'inspect', 'rm'])
                else:
                    with self.assertRaises(RuntimeError):
                        cases.initialize_volume(nerd, path)
                create = calls[0]
                self.assertIn('--network=none', create)
                self.assertIn('--pull=never', create)
                self.assertIn(f'type=bind,src={path},dst={cases.VOLUME}', create)
                self.assertIn('chrix.local/isolated/' + cases.IMAGES['postgres']['manifestDigest'][7:] + ':verified', create)
                self.assertFalse(any(a.startswith('PGDATA=') for a in create))
                self.assertEqual(calls[-1], ('rm', create[2]) if result == 'ok' else ('rm', '-f', create[2]))
        with self.assertRaises(RuntimeError):
            cases.initialize_volume(lambda *args: self.fail('unexpected command'), '/other')

    def test_key_miss_requires_matching_runtime_and_scope(self):
        source = dict(key='A', machine='source', postmaster='1|10')
        target = dict(key='B', machine='other', restored=False, postmaster='2|20')
        templates = {s['key']: dict(Scope='same', RuntimeFingerprint='same', Source={'InstanceId': s['machine']})
                     for s in (target, source)}
        cases.check_different(target, source, templates)
        for key in ('Scope', 'RuntimeFingerprint'):
            with self.assertRaises(RuntimeError):
                cases.check_different(target, source, {**templates, 'A': {**templates['A'], key: 'changed'}})
        with self.assertRaises(RuntimeError):
            cases.check_different(dict(target, restored=True), source, templates)

    def test_request_marker_and_generation(self):
        boot = str(uuid.uuid4())
        self.assertEqual(cases.check_visit(f'{boot} empty first', 'first'), boot)
        self.assertEqual(cases.check_visit(f'{boot} first second', 'second', 'first', boot), boot)
        for wrong in (f'{boot} first second', f'{boot} empty stale', f'{uuid.uuid4()} empty second'):
            with self.assertRaises(RuntimeError):
                cases.check_visit(wrong, 'second', boot=boot)

    def test_no_nonprivate_pipe_or_untrusted_port(self):
        with patch('http.client.HTTPConnection') as conn:
            for bad in (0, 1023, 65536):
                with self.assertRaises(RuntimeError):
                    cases.visit(bad, 'probe')
            conn.assert_not_called()
        with self.assertRaises(RuntimeError):
            cases.mark_ready('chrix', 'a' * 64)
        with self.assertRaises(RuntimeError):
            cases.mark_ready('chrix-g6-G6aaaaaaaaaa', 'bad')


if __name__ == '__main__':
    unittest.main()
