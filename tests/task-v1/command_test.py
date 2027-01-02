# SPDX-License-Identifier: GPL-2.0-or-later
"""Real task.exec through the packaged CLI, with an isolated daemon and disposable Linux guests."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
ENTRY = ROOT / 'native/whp/worker/bin/Release/net11.0/chrix-tasks.dll'
AUTH = json.loads((ROOT / 'api/task-v1/contract.json').read_text(encoding='utf8'))['transport']['authEnv']


class Command(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory(prefix='task-exec-')
        self.addCleanup(self.home.cleanup)
        self.env = dict(os.environ, CHRIX_HOME=self.home.name, CHRIX_DAEMON_IDLE_SECONDS='1')
        self.env[AUTH] = secrets.token_hex(32)
        self.cmd = (['dotnet', str(ENTRY)] if ENTRY.suffix == '.dll' else [str(ENTRY)]) + ['task']
        self.id = 'exec-' + secrets.token_hex(6)
        self.server = subprocess.Popen([*self.cmd,'serve','--idle-seconds','60'],env=self.env,
                                       stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.addCleanup(self.stop)
        time.sleep(.65)
        self.assertIsNone(self.server.poll())

    def stop(self):
        if self.server.poll() is None:
            self.server.kill()
        self.server.wait(10)

    def guard(self, view, key):
        return dict(requestId=key, expectedRevision=view['revision'], leaseEpoch=view['leaseEpoch'])

    def rpc(self, method, error=None, background=False, other=False, **params):
        env = dict(self.env)
        if other:
            env[AUTH] = secrets.token_hex(32)
        data = json.dumps({'method':method, 'params':dict(taskId=self.id, **params)}).encode()
        cmd = [*self.cmd,'rpc']
        if background:
            p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            p.stdin.write(data)
            p.stdin.close()
            p.stdin = None
            self.addCleanup(p.__exit__,None,None,None)
            return p
        p = subprocess.run(cmd, input=data, capture_output=True, timeout=100, env=env)
        self.assertNotIn(env[AUTH].encode(), p.stdout+p.stderr)
        resp = json.loads(p.stdout)
        if error:
            self.assertEqual(resp.get('error',{}).get('code'), error, str(resp)[:450])
            return
        self.assertTrue(resp.get('ok'),str(resp)[:450])
        return resp['result']

    def request(self, *args, **options):
        return dict(runtime='chrix-linux', requestId='submit', argv=list(args), **options)

    def poll(self, expected):
        end = time.monotonic() + 30
        while time.monotonic() < end:
            try:
                v = self.rpc('task.observe')
            except AssertionError as e:
                if 'accessDenied' not in str(e):
                    raise
                time.sleep(.1)
                continue
            if v['status'] == expected:
                return v
            if v['status'] != 'running':
                self.fail(str(v)[:550])
            time.sleep(.12)
        self.fail('execution did not reach ' + expected)

    def test_runtime(self):
        script = 'set -eu; test "$(id -u)" = 65534; test "$PWD" = /work; test -z "${' + AUTH + '-}"; test ! -e /work/not-selected; test ! -w /task/exec; test ! -e /mnt/c; printf x >> src/a; cat src/a; uname -s; python3 -c "print(6*7)"; node -p "6*7"; dotnet --list-runtimes; echo CHRIX_EXIT=0; exit 13'
        script = 'python3 -c "import time; print(int(time.time()))"; ' + script
        started = time.time()
        p = self.request('bash','-c',script,files={'src/a':'b2s='})
        result = self.rpc('task.exec', **p)
        self.assertEqual(result['status'],'completed',result)
        self.assertEqual(result['exitCode'],13,result)
        clock, body = result['output'].split('\n', 1)
        self.assertTrue(started - 5 <= int(clock) <= time.time() + 5, 'guest RTC diverged from host UTC')
        self.assertTrue(body.startswith('okxLinux\n42\n42\nMicrosoft.NETCore.App 11.'),result)
        self.assertTrue(result['output'].endswith('CHRIX_EXIT=0\n'))
        self.assertEqual(result['cpus'],2)
        self.assertFalse(result['advance'] or result['readSetComplete'])
        self.assertEqual(self.rpc('task.exec', **p),result)
        self.rpc('task.exec', error='requestConflict', **dict(p,argv=['true']))
        self.rpc('task.observe', other=True,error='accessDenied')
        self.rpc('case.capture',error='missingBaseline',executionId=result['executionId'],caseId='no-case',**self.guard(result,'capture'))

    def test_terminal_output(self):
        text = b'xy\n'*20000
        p = self.request('python3','-c',"print('xy\\n'*20000,end='')",maxOutputBytes=11)
        r = self.rpc('task.exec', **p)
        self.assertEqual(r['status'],'completed',str(r)[:550])
        self.assertEqual((r['totalBytes'],r['lines'],r['retainedBytes']),(len(text),20000,len(text)))
        self.assertEqual(r['output'], text[:11].decode())
        self.assertTrue(r['truncated'])
        self.assertEqual(r['retainedDigest'],hashlib.sha256(text).hexdigest())
        data = bytearray()
        while True:
            page = self.rpc('task.output', executionId=r['executionId'],offset=len(data),length=24000)
            data.extend(base64.b64decode(page['data'],validate=True))
            self.assertEqual(page['nextOffset'],len(data))
            if page['eof']:
                break
        self.assertEqual(bytes(data),text)
        self.rpc('task.output', other=True, error='accessDenied',executionId=r['executionId'])
        self.rpc('task.release', **self.guard(r,'release'))
        self.rpc('task.output',error='outputUnavailable',executionId=r['executionId'])

    def test_bad_input(self):
        for code, patch in [('unsupportedRuntime',dict(runtime='host-fixture')),('invalidPath',dict(files={'../x':'eA=='})),
                            ('sensitiveInput',dict(files={'.env':'eA=='})),('pathConflict',dict(files={'a':'','a/b':''})),
                            ('invalidRequest',dict(argv=['echo','a\0b'])),('invalidRequest',dict(files={'a':'!!!'})),
                            ('invalidRequest',dict(workingDirectory='C:/')),('invalidRequest',dict(timeoutSeconds=241))]:
            self.rpc('task.exec',error=code,**dict(self.request('true'),**patch))
        self.rpc('task.observe', error='accessDenied')

    def test_disconnect_and_cancel(self):
        params = self.request('sleep','35',timeoutSeconds=60)
        cli = self.rpc('task.exec',background=True,**params)
        view = self.poll('running')
        cli.kill()
        cli.communicate(timeout=8)
        self.assertEqual(self.rpc('task.exec',**params)['executionId'],view['executionId'])
        self.rpc('task.cancel',**self.guard(view,'cancel'),executionId=view['executionId'])
        final = self.poll('cancelled')
        self.assertEqual(final['remainingChecks'],0)
        self.assertEqual(self.rpc('task.exec',**params)['status'],'cancelled')

    def test_daemon_restart(self):
        params = self.request('sleep','30',timeoutSeconds=55)
        cli = self.rpc('task.exec',background=True,**params)
        view = self.poll('running')
        time.sleep(2)
        self.stop()
        cli.communicate(timeout=10)
        new = self.poll('executionUnknown')
        self.assertEqual(view['executionId'],new['executionId'])
        retried = self.rpc('task.exec',**params)
        self.assertEqual((retried['status'],retried['executionId']),('executionUnknown',view['executionId']))
        self.assertEqual(new['remainingChecks'],0)
        self.assertFalse(list((Path(self.home.name)/'task-scratch').glob('*/run.cpio')))

    def service(self, actual, expected, script):
        return self.request('bash', '-c', script, files={'version':base64.b64encode(actual).decode()},
            service=dict(argv=['python3','-I','-m','http.server','19080','--bind','127.0.0.1'],
                         port=19080,path='/version',expectedSha256=hashlib.sha256(expected).hexdigest(),readySeconds=3))

    def test_live_service_handover(self):
        params = self.service(b'build-14',b'build-14','echo step-one; sleep 9; printf step-two')
        cli = self.rpc('task.exec',background=True,**params)
        view = self.poll('running')
        execution = view['executionId']
        end = time.monotonic() + 27
        while time.monotonic() < end:
            view = self.rpc('task.observe')
            self.assertEqual(view['status'],'running',str(view)[:600])
            if view.get('progress',{}).get('retainedBytes'):
                break
            time.sleep(.25)
        progress = view['progress']
        self.assertEqual(progress['service']['state'],'ready',progress)
        self.assertEqual(base64.b64decode(progress['service']['preview']),b'build-14')
        token = secrets.token_hex(32)
        transferred = self.rpc('task.handover',**self.guard(view,'transfer'),nextTokenHash=hashlib.sha256(token.encode()).hexdigest())
        self.rpc('task.output',executionId=execution,error='accessDenied')
        self.env[AUTH] = token
        partial = self.rpc('task.output',executionId=execution)
        self.assertEqual(partial['leaseEpoch'],transferred['leaseEpoch'])
        self.assertEqual(base64.b64decode(partial['data']),b'step-one\n')
        self.assertTrue(partial['provisional'])
        self.assertFalse(partial['eof'])
        result = self.poll('completed')
        self.assertEqual(result['executionId'],execution)
        self.assertEqual(result['remainingChecks'],0)
        tail = self.rpc('task.output',executionId=execution,offset=partial['nextOffset'])
        self.assertEqual(base64.b64decode(tail['data']),b'step-two')
        self.assertTrue(tail['eof'])
        stdout, _ = cli.communicate(timeout=10)
        self.assertEqual(json.loads(stdout)['error']['code'],'accessDenied')
        self.assertNotIn(b'step-two',stdout)

    def test_service_version_blocks_check(self):
        params = self.service(b'stale',b'approved','echo should-not-start')
        result = self.rpc('task.exec',**params)
        self.assertEqual(result['status'],'blocked',result)
        self.assertEqual(result['reason'],'versionMismatch')
        self.assertFalse(result['service']['dependentStarted'])
        self.assertNotIn('exitCode',result)
        self.assertEqual(result['output'],'')

    def test_timeout(self):
        r = self.rpc('task.exec',**self.request('sleep','8',timeoutSeconds=1))
        self.assertEqual(r['status'],'timeout',r)
        self.assertNotIn('exitCode',r)


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--cli',type=Path,default=ENTRY)
    args, remaining = parser.parse_known_args()
    ENTRY = args.cli.resolve(strict=True)
    unittest.main(argv=['command_test.py',*remaining],verbosity=2)
