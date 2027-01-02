# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise a real CLI, separate process per RPC. Never use an existing home or credentials."""
import argparse
import concurrent.futures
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
ENTRY = ROOT / 'product/bin/Release/net11.0/chrix.dll'
RUNTIME = 'host-fixture'
WIRE = json.loads((ROOT / 'api/task-v1/contract.json').read_text(encoding='utf8'))
SOURCES = {'S0': 'SELECT subtotal - discount FROM orders ORDER BY id',
           'S1': 'SELECT subtotal - COALESCE(discount, 0) FROM orders ORDER BY id',
           'S2': 'SELECT CAST(subtotal - discount AS INTEGER) FROM orders ORDER BY id'}


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


class Product(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.TemporaryDirectory(prefix='chrix-task-test-')
        cls.env = dict(os.environ, CHRIX_HOME=cls.home.name, CHRIX_DAEMON_IDLE_SECONDS='3')
        cls.argv = (['dotnet', str(ENTRY)] if ENTRY.suffix == '.dll' else [str(ENTRY)]) + ['task', 'rpc']

    @classmethod
    def tearDownClass(cls):
        cls.home.cleanup()

    def setUp(self):
        self.token = secrets.token_hex(32)
        self.id = 'orders-' + secrets.token_hex(7)

    def rpc(self, method, params, error=None, token=None):
        packet = json.dumps({'method': method, 'params': params}, separators=(',', ':'))
        env = dict(self.env, CHRIX_TASK_TOKEN=token if token is not None else self.token)
        p = subprocess.run(self.argv, input=packet, text=True, capture_output=True, env=env, timeout=330)
        self.assertNotIn(self.token, p.stdout + p.stderr)
        self.assertTrue(p.stdout, f'{p.returncode}: {p.stderr[:256]}')
        response = json.loads(p.stdout)
        self.assertEqual(response.get('ok'), error is None, response)
        if error:
            self.assertNotEqual(p.returncode, 0)
            self.assertEqual(response['error']['code'], error, response)
            return None
        self.assertEqual(p.returncode, 0)
        result = response['result']
        method_spec = WIRE['methods'][method]
        required = set(method_spec['required'] + WIRE['guards'][method_spec['guard']])
        self.assertLessEqual(required, set(params))
        self.assertLessEqual(set(params), required | set(method_spec['optional']))
        if result.get('status') in WIRE['retry']['pending'] and method != 'task.observe':
            self.assertLessEqual(set(WIRE['retry']['pendingFields']), set(result))
        else:
            self.assertLessEqual(set(WIRE['stamp'] + method_spec['result']), set(result))
        return result

    def view(self, **kw):
        return self.rpc('task.observe', dict(taskId=self.id, **kw))

    def request(self, **kw):
        return dict(dict(taskId=self.id, requestId='start', maxExecutions=4, runtime=RUNTIME,
                         dataBaseline='D0', checkRef='prices-v1'), **kw)

    def write(self, view, key, **kw):
        return dict(taskId=self.id, leaseEpoch=view['leaseEpoch'], expectedRevision=view['revision'], requestId=key, **kw)

    def capture(self, **kw):
        first = self.rpc('task.run', self.request(**kw))
        self.assertEqual(first['baseline'].get('observed'), [None, 75], first)
        self.assertEqual(first['baseline']['result'], 'reproduced')
        return self.rpc('case.capture', self.write(first, 'capture', caseId='orders-null', executionId=first['executionId']))

    def compare(self, view, key='verify', **kw):
        return self.write(view, key, **dict(dict(caseId='orders-null', vary=['source'], dataBaseline='D0',
                                                  checkRef='prices-v1', candidates=['S1', 'S2'], maxExecutions=3), **kw))

    def test_handover_without_conversation(self):
        view = self.capture()
        new = secrets.token_hex(32)
        self.rpc('task.handover', self.write(view, 'handover', nextTokenHash=digest(new)))
        self.rpc('task.observe', {'taskId': self.id}, error='accessDenied')
        self.token = new
        info = self.view()
        self.assertEqual(info['leaseEpoch'], 2)
        self.assertEqual(info['original']['result'], 'reproduced')
        self.assertEqual(info['remainingChecks'], 3)
        self.rpc('case.compare', self.compare(view), error='leaseChanged')
        cmd = self.compare(info, candidates=info['candidates'], caseId=info['caseId'], checkRef=info['checkRef'])
        result = self.rpc('case.compare', cmd)
        self.assertEqual(result['eligible'], ['S1'], result)
        self.assertFalse(result['advance'])
        self.assertEqual(result['remainingChecks'], 0)
        self.assertEqual(self.rpc('case.compare', dict(reversed(cmd.items()))), result)
        self.rpc('case.compare', dict(cmd, dataBaseline='D1'), error='requestConflict')
        self.rpc('case.compare', self.compare(result, 'third'), error='budgetExhausted')
        good, bad = result['trials']
        self.assertEqual(len({sample['executionId'] for sample in [result['baseline'], good, bad]}), 3)
        self.assertEqual(good['observed'], [100, 75])
        self.assertEqual(bad['result'], 'failed')
        self.assertNotIn('artifactId', bad)
        self.rpc('task.release', self.write(result, 'clean-good', trialId=good['trialId']))
        after = self.view()
        self.assertEqual(after['trialIds'], [bad['trialId']])
        take = self.rpc('artifact.take', self.write(after, 'take', artifactId=good['artifactId']))
        self.assertEqual(take['artifact']['sha256'], digest(SOURCES['S1']))
        self.assertEqual(take['artifact']['baseSha256'], digest(SOURCES['S0']))
        self.assertEqual(take['artifact']['content'], SOURCES['S1'])
        end = self.rpc('task.release', self.write(take, 'close'))
        self.assertEqual(self.rpc('artifact.take', self.write(end, 'again', artifactId=good['artifactId']))['artifact'], take['artifact'])
        self.assertEqual(self.view()['status'], 'released')
        content = (Path(self.home.name) / '.tasks-v1' / self.id / 'journal.json').read_text(encoding='utf8')
        self.assertNotIn(new, content)

    def test_swapped_and_backfilled(self):
        capture = self.capture(sources=dict(SOURCES, S1=SOURCES['S2'], S2=SOURCES['S1']), maxExecutions=5)
        wrong_seed = self.rpc('case.compare', self.compare(capture, dataBaseline='D1'))
        self.assertEqual(wrong_seed['status'], 'notReproduced')
        self.assertEqual(wrong_seed['checksUsed'], 1)
        self.assertEqual(wrong_seed['eligible'], [])
        self.assertEqual([x['result'] for x in wrong_seed['trials']], ['notRun', 'notRun'])
        real = self.rpc('case.compare', self.compare(wrong_seed, 'correct', candidates=['S2', 'S1']))
        self.assertEqual(real['eligible'], ['S2'])
        self.assertNotEqual(real['baseline']['environmentDigest'], wrong_seed['baseline']['environmentDigest'])
        self.assertEqual(real['trials'][0]['sourceDigest'], digest(SOURCES['S1']))

    def test_try_and_partial_budget(self):
        cap = self.capture()
        trial = self.write(cap, 'preview', caseId='orders-null', candidate='S1')
        self.rpc('case.try', dict(trial, requireLive=True), 'liveForkUnavailable')
        result = self.rpc('case.try', trial)
        self.assertEqual(result['eligible'], [])
        self.assertEqual(result['trials'][0]['result'], 'passed')
        self.rpc('case.compare', self.compare(cap), 'changed')
        partial = self.rpc('case.compare', self.compare(result))
        self.assertEqual(partial['status'], 'incomplete')
        self.assertEqual(partial['trials'][1]['result'], 'notRun')
        self.assertEqual(partial['eligible'], [])
        self.assertNotIn('artifactId', partial['trials'][0])
        self.assertEqual(partial['remainingChecks'], 0)
        bounded = self.view(maxBytes=1024)
        self.assertTrue(bounded['truncated'])
        self.assertLessEqual(len(json.dumps(bounded, separators=(',', ':')).encode()), 1024)
        self.assertEqual(self.view(since=bounded['nextCursor'], waitMs=50)['events'], [])

    def test_reject_before_dispatch(self):
        self.rpc('task.run', self.request(checkRef='candidate-supplied'), 'untrustedCheck')
        self.rpc('task.run', self.request(runtime='auto'), 'unsupportedRuntime')
        self.rpc('task.run', self.request(command='something'), 'invalidRequest')
        self.rpc('task.run', self.request(taskId='../escape'), 'invalidRequest')
        self.rpc('task.run', self.request(), 'accessDenied', token='short')
        self.assertFalse((Path(self.home.name) / '.tasks-v1' / self.id / 'journal.json').exists())

    def test_real_mcp_observation(self):
        started = self.rpc('task.run', self.request())
        env = dict(self.env, CHRIX_TASK_MCP_WRITE='1')
        env[WIRE['transport']['authEnv']] = self.token
        with subprocess.Popen([*self.argv[:-1], 'mcp'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, encoding='utf8', env=env) as proc:
            def exchange(index, method, params):
                req = {'jsonrpc': '2.0', 'id': index, 'method': method, 'params': params}
                proc.stdin.write(json.dumps(req) + '\n')
                proc.stdin.flush()
                line = proc.stdout.readline()
                self.assertNotIn(self.token, line)
                response = json.loads(line)
                self.assertEqual(response['id'], index)
                self.assertNotIn('error', response)
                return response['result']
            exchange(1, 'initialize', {'protocolVersion':'2025-06-18', 'capabilities':{}, 'clientInfo':{'name':'test','version':'1'}})
            proc.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
            tools = {t['name']: t['inputSchema'] for t in exchange(2, 'tools/list', {})['tools']}
            for spec in WIRE['methods'].values():
                if 'mcp' not in spec:
                    continue
                schema = tools.pop(spec['mcp'])
                keys = set(WIRE['guards'][spec['guard']] + spec['required'])
                self.assertEqual(set(schema['required']), keys)
                self.assertEqual(set(schema['properties']), keys | set(spec['optional']))
            self.assertFalse(tools)
            val = exchange(3, 'tools/call', {'name': 'task_observe', 'arguments': {'taskId':self.id}})
            self.assertFalse(val['isError'], val)
            self.assertEqual(json.loads(val['content'][0]['text'])['executionId'], started['executionId'])
            proc.stdin.close()
            self.assertEqual(proc.wait(timeout=10), 0)

    def test_environment_required(self):
        # Even a packaged CLI must fail closed if its explicitly selected asset root is empty.
        with tempfile.TemporaryDirectory(prefix='chrix-missing-') as isolated:
            self.env = dict(self.env, CHRIX_HOME=isolated, CHRIX_TASK_ASSETS=str(Path(isolated)/'empty'))
            self.rpc('task.run', self.request(runtime='chrix-linux'), 'guestUnavailable')
            self.rpc('task.exec', dict(taskId=self.id, requestId='command', runtime='chrix-linux', argv=['sh']), 'guestUnavailable')

    def test_disconnect_and_concurrent_retry(self):
        request = self.request()
        packet = json.dumps({'method': 'task.run', 'params': request}).encode()
        with subprocess.Popen(self.argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              env=dict(self.env, CHRIX_TASK_TOKEN=self.token)) as p:
            p.stdin.write(packet)
            p.stdin.close()
            path = Path(self.home.name) / '.tasks-v1' / self.id / 'journal.json'
            end = time.monotonic() + 15
            while not path.exists() and time.monotonic() < end:
                time.sleep(.005)
            self.assertTrue(path.exists())
            if p.poll() is None:
                p.kill()
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            receipts = list(pool.map(lambda _: self.rpc('task.run', request), range(4)))
        self.assertEqual(len({r['executionId'] for r in receipts}), 1)
        end = time.monotonic() + 80
        view = self.view()
        while view['status'] == 'running' and time.monotonic() < end:
            view = self.view(since=view['nextCursor'], waitMs=1000)
        self.assertEqual(view['status'], 'completed', view)
        self.assertEqual(view['original']['executionId'], receipts[0]['executionId'])
        self.assertEqual(view['remainingChecks'], 3)
        self.assertEqual(view['revision'], 2)

    def test_bad_sql_cannot_pass(self):
        if RUNTIME != 'host-fixture':
            self.skipTest('Windows fixture authorizer')
        cap = self.capture(sources=dict(SOURCES, S1="ATTACH DATABASE ':memory:' AS other", S2=SOURCES['S1'] + '; SELECT 1'))
        result = self.rpc('case.compare', self.compare(cap))
        self.assertEqual(result['eligible'], [])
        self.assertTrue(all(t['result'] == 'unknown' for t in result['trials']))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--cli', type=Path, default=ENTRY)
    parser.add_argument('--linux', action='store_true')
    args, remaining = parser.parse_known_args()
    ENTRY = args.cli.resolve(strict=True)
    if args.linux:
        RUNTIME = 'chrix-linux'
    unittest.main(argv=[__file__, *remaining], verbosity=2)
