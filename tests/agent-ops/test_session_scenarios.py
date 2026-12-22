# SPDX-License-Identifier: GPL-2.0-or-later
"""Fast checks for the persistent-session split, phase/failure records and local scenarios.

No guest, WSL distribution, npm, TypeScript or FUI binary is started here.
"""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE=Path(__file__).resolve().parent
SPEC=importlib.util.spec_from_file_location('agent_ops_run_session',HERE/'run.py')
run=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(run)


class TimingAndFailureTests(unittest.TestCase):
    def test_cold_and_session_timing_fields(self):
        cold=run.cold_timing(12.3456)
        self.assertEqual(cold['hostToGuestMs'],12.346)
        self.assertIsNone(cold['createMs'])
        self.assertIsNone(cold['guestMs'])
        self.assertIsNone(cold['returnMs'])
        self.assertEqual(cold['unavailable'],['create','guest','return'])
        sess=run.session_timing(20.0,elapsed_ms=7.5,create_ms=33.3333)
        self.assertEqual(sess['hostToGuestMs'],20.0)
        self.assertEqual(sess['createMs'],33.333)
        self.assertEqual(sess['guestMs'],7.5)
        self.assertEqual(sess['returnMs'],12.5)
        self.assertEqual(sess['unavailable'],[])
        no_elapsed=run.session_timing(20.0,None,None,source='wsl-persistent-shell')
        self.assertIsNone(no_elapsed['guestMs'])
        self.assertIsNone(no_elapsed['returnMs'])
        self.assertEqual(no_elapsed['unavailable'],['createMs','guestMs','returnMs'])

    def test_failure_classes_are_explicit(self):
        cf=run.classify_failure
        self.assertEqual(cf({'valid':True}),'ok')
        self.assertEqual(cf({'valid':False,'timedOut':True}),'timeout')
        self.assertEqual(cf({'valid':False,'exception':'OSError'}),'host_exception')
        self.assertEqual(cf({'valid':False,'sessionError':True}),'session_error')
        self.assertEqual(cf({'valid':False,'exit':2,'sha256':'x'},0),'guest_exit')
        self.assertEqual(cf({'valid':False,'exit':0,'sha256':'x'},0),'oracle_mismatch')
        self.assertEqual(cf({'valid':False,'blocked':True}),'blocked')
        self.assertEqual(cf({'valid':False,'error':'boom'}),'failure')

    def test_measure_rows_carry_timing_and_failure_class(self):
        op={'name':'x','timeout':1}
        good=b'good'
        expect={'exit':0,'sha256':run.sha(good),'bytes':len(good)}
        with mock.patch.object(run,'invoke',return_value=(0,good,b'',3.0)):
            row=run.measure('chrix',['x'],None,op,expect)
        self.assertTrue(row['valid'])
        self.assertEqual(row['failureClass'],'ok')
        self.assertEqual(row['timing']['hostToGuestMs'],3.0)
        with mock.patch.object(run,'invoke',return_value=(7,b'bad',b'err',4.0)):
            row=run.measure('chrix',['x'],None,op,expect)
        self.assertFalse(row['valid'])
        self.assertEqual(row['failureClass'],'guest_exit')
        self.assertEqual(row['timing']['hostToGuestMs'],4.0)

    def test_session_rows_expose_create_guest_return_timing(self):
        op={'name':'x','timeout':1}
        expect={'exit':0,'sha256':run.sha(b'ok\n'),'bytes':3}
        row=run.session_exec_row('chrix',op,expect,
                                 {'exit':0,'output':'ok\n','elapsedMs':4.0},10.0,22.0)
        self.assertTrue(row['valid'])
        self.assertEqual(row['failureClass'],'ok')
        self.assertEqual(row['timing']['createMs'],22.0)
        self.assertEqual(row['timing']['guestMs'],4.0)
        self.assertEqual(row['timing']['returnMs'],6.0)
        err=run.session_exec_row('chrix',op,expect,{'error':'bad op'},5.0,22.0)
        self.assertFalse(err['valid'])
        self.assertEqual(err['failureClass'],'session_error')
        wsl=run.session_shell_row('wsl2',op,expect,0,b'ok\n',9.0,11.0,source='wsl-persistent-shell')
        self.assertTrue(wsl['valid'])
        self.assertEqual(wsl['timing']['createMs'],11.0)
        self.assertIsNone(wsl['timing']['guestMs'])
        self.assertEqual(wsl['timing']['source'],'wsl-persistent-shell')

    def test_persistent_rows_are_separate_from_cold_rows(self):
        ops=[{'name':'a'}]
        measured=['chrix','wsl2']
        report={'rows':[]}
        def run_one(n,index,op,backend,position,order):
            return {'backend':backend,'op':op['name'],'valid':True,'ms':2.0}
        run.run_measurements(report,ops,measured,1,run_one,lambda rep:None,log=lambda *a:None,
                             measurement=run.SESSION_MEASUREMENT,persistent=True)
        self.assertEqual(len(report['rows']),4)
        self.assertTrue(all(r['measurement']==run.SESSION_MEASUREMENT and r['persistent'] is True for r in report['rows']))
        self.assertEqual([r['warmup'] for r in report['rows']],[True,True,False,False])

    def test_shell_command_keeps_shell_scripts_and_quotes_argv(self):
        self.assertEqual(run.shell_command_for_op({'argv':['/bin/sh','-c','echo $HOME']}),'echo $HOME')
        cmd=run.shell_command_for_op({'argv':['/usr/bin/awk','-f','tools/tally.awk','src/index.txt']})
        self.assertEqual(cmd,"/usr/bin/awk -f tools/tally.awk src/index.txt")
        quoted=run.shell_command_for_op({'argv':['/usr/bin/python3','-c','print("a b")']})
        self.assertIn('print("a b")',quoted)


class ScenarioTests(unittest.TestCase):
    def test_g5_ladder_and_geomean_evidence_fields(self):
        self.assertEqual(run.G5_LADDER,
                         {'tier1': 29.0, 'tier2': 10.0, 'tier3': 5.0, 'target': 2.0})
        evidence = run.g5_evidence(2.5)
        self.assertIs(evidence['verified'], False)
        self.assertEqual(evidence['status'], 'unverified')
        self.assertEqual(evidence['ladder'], run.G5_LADDER)
        self.assertEqual(evidence['agentGeomeanP50Ratio'], 2.5)
        base = run.g5_evidence()
        self.assertIsNone(base['agentGeomeanP50Ratio'])

    def test_result_summary_geomean_p50_ratio(self):
        summary = {
            'a': {'valid': True, 'p50Ratio': 2.0},
            'b': {'valid': True, 'p50Ratio': 8.0},
            'c': {'valid': False},
        }
        result = run.result_summary(summary)
        self.assertEqual(result['measuredOps'], 2)
        self.assertAlmostEqual(result['geomeanP50Ratio'], 4.0, places=9)
        self.assertIsNone(run.result_summary({})['geomeanP50Ratio'])

    def test_missing_paths_are_explicitly_blocked(self):
        state=run.resolve_scenarios({'typescript':None,'npm':None,'fui':None})
        for name,entry in state.items():
            self.assertEqual(entry['status'],'blocked')
            self.assertFalse(entry['requested'])
            self.assertIn('--',entry['reason'])
        missing=run.resolve_scenarios({'typescript':'Z:/definitely/missing','npm':None,'fui':None})
        self.assertEqual(missing['typescript']['status'],'blocked')
        self.assertIn('local path not found',missing['typescript']['reason'])

    def test_local_path_validation_and_staging_paths(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            ts=root/'ts';ts.mkdir()
            npm=root/'npm';npm.mkdir();(npm/'package.json').write_text('{}',encoding='utf-8')
            self.assertEqual(run.validate_scenario_path('npm',npm)[0],False)
            (npm/'node_modules').mkdir()
            fui=root/'fui';(fui/'versions'/'1.2.3').mkdir(parents=True)
            for name in ('fui','fui.dll','FumoHost','FumoHost.dll'):
                (fui/'versions'/'1.2.3'/name).write_text('x',encoding='utf-8')
            (fui/'current.txt').write_text('1.2.3\n',encoding='utf-8')
            state=run.resolve_scenarios({'typescript':ts,'npm':npm,'fui':fui})
            self.assertTrue(all(e['status']=='ready' for e in state.values()))
            self.assertEqual(Path(state['fui']['stagingPath']).name,'1.2.3')
            ops=run.scenario_ops(state)
            self.assertEqual([o['name'] for o in ops],['scenario-typescript','scenario-npm','scenario-fui'])
            marker=run.SCENARIOS['typescript']['marker'].encode()
            self.assertEqual(ops[0]['expect'],{'exit':0,'bytes':len(marker),'sha256':run.sha(marker)})

    def test_fui_runtime_has_entrypoint_permissions_after_windows_staging(self):
        import tarfile
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / 'source'
            (source / '.dotnet').mkdir(parents=True)
            files = ['.dotnet/dotnet', 'FumoHost', 'fui', 'FumoHost.dll']
            for name in files:
                (source / name).write_bytes(b'fixture')
                (source / name).chmod(0o644)
            archive = run.create_scenario_archive(source, Path(td) / 'stage.tar.gz')
            with tarfile.open(archive) as tar:
                for name in files[:3]:
                    self.assertEqual(tar.getmember('./'+name).mode, 0o755)
                self.assertEqual(tar.getmember('./FumoHost.dll').mode & 0o111, 0)

    def test_scenario_archive_and_scripts_exist(self):
        with tempfile.TemporaryDirectory() as td:
            src=Path(td)/'src';src.mkdir();(src/'a.txt').write_text('hello',encoding='utf-8')
            tar=run.create_scenario_archive(src,Path(td)/'out'/'s.tar.gz')
            self.assertTrue(tar.is_file())
            self.assertGreater(tar.stat().st_size,0)
        for name,spec in run.SCENARIOS.items():
            script=HERE/spec['script']
            self.assertTrue(script.is_file(),script)
            self.assertIn(spec['marker'].strip(),script.read_text(encoding='utf-8'))


class NdjsonSessionTests(unittest.TestCase):
    def test_real_ndjson_process_reuse_and_close(self):
        code=("import sys,json\n"
              "for line in sys.stdin:\n"
              " r=json.loads(line)\n"
              " if r.get('op')=='close':\n"
              "  print(json.dumps({'ok':True,'closed':True}),flush=True);break\n"
              " print(json.dumps({'id':r.get('id'),'ok':True,'persistentShell':True,'elapsedMs':1.25}),flush=True)\n")
        session=run.NdjsonSession([sys.executable,'-u','-c',code],None,None)
        try:
            first,ms=session.request({'id':1,'op':'ping'},timeout=5)
            second,_=session.request({'id':2,'op':'ping'},timeout=5)
            self.assertTrue(first['ok'] and first['persistentShell'])
            self.assertEqual(second['id'],2)
            self.assertGreaterEqual(ms,0.0)
            self.assertEqual(session.proc.poll(),None)
        finally:
            session.close(timeout=5)
        self.assertIsNotNone(session.proc.poll())

    def test_request_timeout_kills_session(self):
        code="import time\ntime.sleep(30)\n"
        session=run.NdjsonSession([sys.executable,'-u','-c',code],None,None)
        try:
            with self.assertRaises(run.SessionError):
                session.request({'id':1,'op':'ping'},timeout=0.2)
            self.assertIsNotNone(session.proc.poll())
        finally:
            session.close(timeout=2)


if __name__=='__main__':
    unittest.main()
