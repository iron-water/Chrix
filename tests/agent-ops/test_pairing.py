# SPDX-License-Identifier: GPL-2.0-or-later
"""Fast unit checks for agent-ops pairing profiles, interleaving and failure records.

These tests never build, start a guest or touch WSL: they exercise the pure pairing
helpers and the measurement loop with injected callables.
"""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE=Path(__file__).resolve().parent
SPEC=importlib.util.spec_from_file_location('agent_ops_run',HERE/'run.py')
run=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(run)


class ProfileTests(unittest.TestCase):
    def test_profile_defaults_and_minimums(self):
        rp=run.resolve_pairs
        self.assertEqual([rp(p,None) for p in ('diagnostic','candidate','release')],[8,10,20])
        self.assertEqual(rp('diagnostic',1),1)
        self.assertEqual(rp('diagnostic',5),5)
        self.assertEqual(rp('candidate',10),10)
        self.assertEqual(rp('candidate',12),12)
        self.assertEqual(rp('release',20),20)
        self.assertEqual(rp('release',25),25)
        for profile,pairs in (('candidate',9),('release',19),('diagnostic',0),('diagnostic',51),('release',0)):
            with self.assertRaises(ValueError):
                rp(profile,pairs)
        with self.assertRaises(ValueError):
            rp('unknown',None)

    def test_cli_rejects_explicit_insufficient_pairs_before_any_guest_work(self):
        for args in (['--profile','candidate','--pairs','9'],['--profile','release','--pairs','19']):
            p=subprocess.run([sys.executable,'-B',str(HERE/'run.py'),*args],capture_output=True,text=True,timeout=10)
            self.assertEqual(p.returncode,2,p.stderr)
            self.assertIn('requires at least',p.stderr)


class PairingTests(unittest.TestCase):
    def test_round_plan_alternates_backends_across_rounds_and_ops(self):
        ops=[{'name':'a'},{'name':'b'}]
        measured=['chrix','wsl2']
        r0=list(run.round_plan(0,ops,measured))
        self.assertEqual([(i,op['name'],pos,backend,order) for i,op,pos,backend,order in r0],
                         [(0,'a',0,'chrix',('chrix','wsl2')),(0,'a',1,'wsl2',('chrix','wsl2')),
                          (1,'b',0,'wsl2',('wsl2','chrix')),(1,'b',1,'chrix',('wsl2','chrix'))])
        r1=list(run.round_plan(1,ops,measured))
        self.assertEqual([(i,backend) for i,op,pos,backend,order in r1],
                         [(0,'wsl2'),(0,'chrix'),(1,'chrix'),(1,'wsl2')])

    def test_run_measurements_records_sequence_warmup_and_booted_guest_kind(self):
        ops=[{'name':'a'},{'name':'b'}]
        measured=['chrix','wsl2']
        report={'rows':[]}
        calls=[]
        def run_one(n,index,op,backend,position,order):
            calls.append((n,index,op['name'],backend,position,order))
            return {'backend':backend,'op':op['name'],'valid':True,'ms':1.25}
        saves=[]
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'report.json'
            def save_report(rep):
                saves.append(len(rep['rows']))
                run.save(path,rep)
            run.run_measurements(report,ops,measured,2,run_one,save_report,log=lambda *a:None)
            data=json.loads(path.read_text(encoding='utf-8'))
        rows=data['rows']
        self.assertEqual(len(rows),12)
        self.assertEqual([r['sequence'] for r in rows],list(range(1,13)))
        self.assertEqual([r['round'] for r in rows],[0]*4+[1]*4+[2]*4)
        self.assertEqual([r['warmup'] for r in rows],[True]*4+[False]*8)
        self.assertEqual([r['pairPosition'] for r in rows],[0,1,0,1]*3)
        self.assertTrue(all(r['measurement']=='booted-guest-command' and r['persistent'] is False for r in rows))
        self.assertEqual(rows[0]['pairOrder'],['chrix','wsl2'])
        self.assertEqual(rows[2]['pairOrder'],['wsl2','chrix'])
        self.assertEqual(saves,list(range(1,13)))
        self.assertEqual([(c[0],c[1],c[3],c[4]) for c in calls[:4]],
                         [(0,0,'chrix',0),(0,0,'wsl2',1),(0,1,'wsl2',0),(0,1,'chrix',1)])

    def test_failing_round_is_saved_in_report_json_and_not_retried(self):
        ops=[{'name':'a'},{'name':'b'}]
        measured=['chrix','wsl2']
        report={'rows':[]}
        calls=[]
        def run_one(n,index,op,backend,position,order):
            calls.append((n,index,backend))
            if n==1 and index==1 and backend=='chrix':
                return run.failure_row(backend,op['name'],'boom',exception='RuntimeError')
            return {'backend':backend,'op':op['name'],'valid':True,'ms':2.0}
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'report.json'
            run.run_measurements(report,ops,measured,5,run_one,lambda rep:run.save(path,rep),log=lambda *a:None)
            data=json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual(len(calls),8)
        self.assertEqual([c[0] for c in calls],[0]*4+[1]*4)
        self.assertEqual(len(data['rows']),8)
        bad=[r for r in data['rows'] if not r['valid']]
        self.assertEqual(len(bad),1)
        self.assertEqual(bad[0]['sequence'],7)
        self.assertEqual(bad[0]['round'],1)
        self.assertFalse(bad[0]['warmup'])
        self.assertEqual(bad[0]['error'],'boom')
        self.assertEqual(data['error'],'boom')
        self.assertEqual(data['rows'][-1]['sequence'],8)

    def test_exception_in_measurement_is_recorded_and_stops_after_round(self):
        ops=[{'name':'a'}]
        measured=['chrix','wsl2']
        report={'rows':[]}
        calls=[]
        def run_one(n,index,op,backend,position,order):
            calls.append((n,backend))
            raise RuntimeError('kaboom')
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'report.json'
            run.run_measurements(report,ops,measured,3,run_one,lambda rep:run.save(path,rep),log=lambda *a:None)
            data=json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual(calls,[(0,'chrix'),(0,'wsl2')])
        self.assertEqual(len(data['rows']),2)
        for row in data['rows']:
            self.assertFalse(row['valid'])
            self.assertEqual(row['exception'],'RuntimeError')
            self.assertIn('RuntimeError: kaboom',row['error'])
            self.assertIn('traceback',row)
        self.assertEqual(data['error'],'RuntimeError: kaboom')

    def test_measure_records_timeout_exception_and_invalid_output(self):
        op={'name':'x','timeout':1}
        good=b'good'
        expect={'exit':0,'sha256':run.sha(good),'bytes':len(good)}
        with mock.patch.object(run,'invoke',side_effect=subprocess.TimeoutExpired(cmd='x',timeout=2)):
            row=run.measure('chrix',['x'],None,op,expect)
        self.assertFalse(row['valid'])
        self.assertEqual(row['error'],'host timeout')
        self.assertTrue(row['timedOut'])
        self.assertEqual(row['timeoutSeconds'],181)
        self.assertIsInstance(row['ms'],float)
        self.assertEqual((row['backend'],row['op']),('chrix','x'))
        with mock.patch.object(run,'invoke',side_effect=OSError('boom')):
            row=run.measure('wsl2',['x'],None,op,expect)
        self.assertFalse(row['valid'])
        self.assertIn('OSError: boom',row['error'])
        self.assertEqual(row['exception'],'OSError')
        self.assertIn('traceback',row)
        self.assertIsInstance(row['ms'],float)
        with mock.patch.object(run,'invoke',return_value=(0,b'bad',b'err',12.5)):
            row=run.measure('chrix',['x'],None,op,expect)
        self.assertFalse(row['valid'])
        self.assertEqual(row['exit'],0)
        self.assertEqual(row['ms'],12.5)
        self.assertEqual(row['bytes'],3)
        self.assertIn('error',row)
        self.assertEqual(row['stderr'],'err')
        with mock.patch.object(run,'invoke',return_value=(0,good,b'',3.0)):
            row=run.measure('chrix',['x'],None,op,expect)
        self.assertTrue(row['valid'])
        self.assertEqual(row['ms'],3.0)
        self.assertEqual(row['sha256'],run.sha(good))

    def test_timeout_row_is_saved_in_report_json_without_retry(self):
        ops=[{'name':'x'}]
        measured=['chrix','wsl2']
        report={'rows':[]}
        op={'name':'x','timeout':1}
        expect={'exit':0,'sha256':'0'*64,'bytes':0}
        def run_one(n,index,op_,backend,position,order):
            return run.measure(backend,['x'],None,op,expect)
        with mock.patch.object(run,'invoke',side_effect=subprocess.TimeoutExpired(cmd='x',timeout=2)):
            with tempfile.TemporaryDirectory() as d:
                path=Path(d)/'report.json'
                run.run_measurements(report,ops,measured,4,run_one,lambda rep:run.save(path,rep),log=lambda *a:None)
                data=json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual(len(data['rows']),2)
        self.assertEqual([r['sequence'] for r in data['rows']],[1,2])
        self.assertTrue(all(r['valid'] is False and r['error']=='host timeout' and r['timedOut'] for r in data['rows']))
        self.assertTrue(all(r['warmup'] for r in data['rows']))
        self.assertEqual(data['error'],'host timeout')


DIGEST='a'*64


class PairedStatisticsTests(unittest.TestCase):
    """The real interleaved exam report must be backed by perf-matrix pair_stats."""

    def _report(self,ops,pairs,ms,digest=DIGEST,failed=None):
        measured=['chrix','wsl2']
        report={'rows':[]}
        def run_one(n,index,op,backend,position,order):
            if failed and failed(n,index,backend):
                return run.failure_row(backend,op['name'],'boom',exception='RuntimeError')
            return {'backend':backend,'op':op['name'],'valid':True,'ms':ms(backend,n,index),'sha256':digest}
        run.run_measurements(report,ops,measured,pairs,run_one,lambda rep:None,log=lambda *a:None)
        return report

    def _rows(self,rounds,ms,digest=DIGEST,drop=None):
        """Raw rows for one workload: round 0 is warm-up, 1..rounds are pairs."""
        rows=[]
        for n in range(0,rounds+1):
            order=['chrix','wsl2'] if n%2==0 else ['wsl2','chrix']
            for backend in order:
                if drop and drop(n,backend):continue
                rows.append({'op':'a','backend':backend,'round':n,'warmup':n==0,'valid':True,
                             'ms':ms(backend,n),'sha256':digest,'pairOrder':order})
        return rows

    def test_paired_statistics_reuses_the_perf_matrix_pair_summary(self):
        self.assertEqual(Path(run.pair_stats.__file__).resolve(),(HERE.parent/'perf-matrix/pair_stats.py').resolve())
        self.assertEqual(run.pair_stats.MIN_VALID_PAIRS,10)
        rows=self._rows(3,lambda backend,n:10.0 if backend=='wsl2' else 20.0)
        with mock.patch.object(run.pair_stats,'paired_summary',wraps=run.pair_stats.paired_summary) as spy:
            out=run.paired_statistics(rows,[{'name':'a'}],3)
        self.assertEqual(spy.call_count,1)
        self.assertEqual(spy.call_args[0][0],run.pair_rounds(rows,'a',3))
        self.assertEqual(out,{'a':run.pair_stats.paired_summary(run.pair_rounds(rows,'a',3))})

    def test_eligible_workloads_get_formal_ratios_and_warmup_stays_out_of_pairs(self):
        ops=[{'name':'a'}]
        report=self._report(ops,10,lambda backend,n,index:10.0 if backend=='wsl2' else 20.0)
        self.assertEqual(len(report['rows']),22)
        self.assertEqual([r['round'] for r in report['rows'][:2]],[0,0])
        self.assertTrue(all(r['warmup'] for r in report['rows'][:2]))
        entry=run.paired_statistics(report['rows'],ops,10)['a']
        self.assertEqual(entry['totalRounds'],10)
        self.assertEqual(entry['validPairs'],10)
        self.assertEqual(entry['invalidRounds'],[])
        self.assertTrue(entry['eligible'])
        self.assertTrue(entry['alternating'])
        self.assertEqual(entry['orders'],['chrix->wsl2','wsl2->chrix'])
        self.assertEqual(entry['digest'],DIGEST)
        self.assertEqual(entry['ratioMedian'],2.0)
        self.assertEqual(entry['ratioP95'],2.0)
        self.assertEqual(entry['ratioCI95'],[2.0,2.0])
        self.assertEqual(entry['bootstrap'],{'seed':run.pair_stats.BOOTSTRAP_SEED,'resamples':run.pair_stats.BOOTSTRAP_RESAMPLES})

    def test_each_workload_is_paired_on_its_own_rows(self):
        ops=[{'name':'a'},{'name':'b'}]
        report=self._report(ops,10,lambda backend,n,index:10.0 if backend=='wsl2' else (20.0 if index==0 else 30.0))
        paired=run.paired_statistics(report['rows'],ops,10)
        self.assertEqual(sorted(paired),['a','b'])
        self.assertEqual(paired['a']['ratioMedian'],2.0)
        self.assertEqual(paired['b']['ratioMedian'],3.0)
        for entry in paired.values():
            self.assertEqual(entry['totalRounds'],10)
            self.assertEqual(entry['validPairs'],10)
            self.assertTrue(entry['eligible'])

    def test_sample_below_the_minimum_pairs_gets_no_formal_ratio(self):
        ops=[{'name':'a'}]
        pairs=run.PROFILES['diagnostic']
        report=self._report(ops,pairs,lambda backend,n,index:10.0 if backend=='wsl2' else 20.0)
        entry=run.paired_statistics(report['rows'],ops,pairs)['a']
        self.assertEqual(entry['totalRounds'],pairs)
        self.assertEqual(entry['validPairs'],pairs)
        self.assertEqual(entry['invalidRounds'],[])
        self.assertFalse(entry['eligible'])
        self.assertIsNone(entry['ratioMedian'])
        self.assertIsNone(entry['ratioP95'])
        self.assertIsNone(entry['ratioCI95'])

    def test_missing_side_and_unrun_round_are_kept_as_invalid_evidence(self):
        ops=[{'name':'a'}]
        rows=self._rows(5,lambda backend,n:10.0 if backend=='wsl2' else 25.0,
                        drop=lambda n,backend: (n==4 and backend=='wsl2') or n==5)
        records=run.pair_rounds(rows,'a',5)
        self.assertEqual([r['round'] for r in records],[1,2,3,4,5])
        self.assertEqual(records[3],{'round':4,'order':['chrix','wsl2'],
                                     'wsl2':None,'chrix':{'ok':True,'ms':25.0,'digest':DIGEST}})
        self.assertEqual(records[4],{'round':5,'order':None,'wsl2':None,'chrix':None})
        entry=run.paired_statistics(rows,ops,5)['a']
        self.assertEqual(entry['totalRounds'],5)
        self.assertEqual(entry['validPairs'],3)
        self.assertFalse(entry['eligible'])
        self.assertIsNone(entry['ratioMedian'])
        self.assertIsNone(entry['ratioP95'])
        self.assertIsNone(entry['ratioCI95'])
        reasons={r['round']:r['reasons'] for r in entry['invalidRounds']}
        self.assertEqual(reasons[4],['wsl2_missing'])
        self.assertEqual(reasons[5],['order_invalid','wsl2_missing','chrix_missing'])
        self.assertEqual(entry['invalidRounds'][0]['observed']['chrix']['ms'],25.0)
        self.assertEqual(entry['invalidRounds'][0]['observed']['wsl2'],None)
        self.assertEqual(entry['invalidRounds'][1]['observed'],{'order':None,'wsl2':None,'chrix':None})

    def test_failed_side_keeps_its_raw_row_and_blocks_the_formal_ratio(self):
        ops=[{'name':'a'}]
        report=self._report(ops,10,lambda backend,n,index:10.0 if backend=='wsl2' else 20.0,
                            failed=lambda n,index,backend: n==1 and backend=='chrix')
        self.assertEqual([r['round'] for r in report['rows']],[0,0,1,1])
        bad=[r for r in report['rows'] if not r['valid']]
        self.assertEqual(len(bad),1)
        self.assertEqual((bad[0]['round'],bad[0]['op'],bad[0]['error']),(1,'a','boom'))
        entry=run.paired_statistics(report['rows'],ops,10)['a']
        self.assertEqual(entry['totalRounds'],10)
        self.assertEqual(entry['validPairs'],0)
        self.assertFalse(entry['eligible'])
        self.assertIsNone(entry['ratioMedian'])
        self.assertIsNone(entry['ratioP95'])
        self.assertIsNone(entry['ratioCI95'])
        self.assertEqual([r['round'] for r in entry['invalidRounds']],[1]+list(range(2,11)))
        first=entry['invalidRounds'][0]
        self.assertEqual(first['reasons'],['chrix_not_ok'])
        self.assertEqual(first['observed']['chrix'],{'ok':False,'error':'boom'})
        self.assertEqual(first['observed']['wsl2'],{'ok':True,'ms':10.0,'digest':DIGEST})
        self.assertEqual(entry['invalidRounds'][1]['reasons'],['order_invalid','wsl2_missing','chrix_missing'])

    def test_digest_mismatch_and_drift_invalidate_the_round_without_repair(self):
        rows=[]
        for n in range(1,11):
            order=['chrix','wsl2'] if n%2==0 else ['wsl2','chrix']
            drift='c'*64 if n==7 else DIGEST
            rows.append({'op':'a','backend':'wsl2','round':n,'valid':True,'ms':10.0,'sha256':drift,'pairOrder':order})
            rows.append({'op':'a','backend':'chrix','round':n,'valid':True,'ms':20.0,
                         'sha256':'b'*64 if n==4 else drift,'pairOrder':order})
        entry=run.paired_statistics(rows,[{'name':'a'}],10)['a']
        self.assertEqual(entry['validPairs'],8)
        self.assertFalse(entry['eligible'])
        self.assertIsNone(entry['ratioMedian'])
        self.assertEqual([(r['round'],r['reasons']) for r in entry['invalidRounds']],
                         [(4,['digest_mismatch']),(7,['digest_drift'])])
        self.assertEqual(entry['invalidRounds'][0]['observed']['chrix']['digest'],'b'*64)
        self.assertEqual(entry['invalidRounds'][0]['observed']['wsl2']['digest'],DIGEST)
        self.assertEqual(entry['digest'],DIGEST)


if __name__=='__main__':
    unittest.main()
