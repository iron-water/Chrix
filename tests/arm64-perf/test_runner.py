import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
perf=runpy.run_path(str(HERE.parents[1]/'tools/chrix-arm64-perf.py'))


class Measurement(unittest.TestCase):
    def test_paired_stats_do_not_use_warmup_or_hide_failure(self):
        labels=['r1','candidate'];rows=[dict(pair=n,backend=k,valid=True,ms={'work':v})
             for n,values in enumerate(((3,2000),(20,10),(40,20))) for k,v in zip(labels,values)]
        s=perf['summary'](rows,labels)['work'];self.assertEqual(s['r1'],{'p50':30,'p95':40})
        self.assertEqual(s['candidate/r1']['pairedMedianRatioCI95'],[.5,.5]);rows[-1]['valid']=False
        self.assertEqual(perf['summary'](rows,labels),{})

    def test_broker_receipt_accepts_legacy_and_current_isolated_workers(self):
        check = perf['broker_ok']
        old = b'[broker] appContainer=true capabilities=0 jobLimit=1 calls=7 exit=0'
        current = old.replace(b'jobLimit=', b'workerElevated=False jobLimit=') + b' ioPrio=0 wsBoost=True'
        for raw in (old, current):
            self.assertTrue(check(b'other output\r\n' + raw + b'\r\n'))
            self.assertFalse(check(raw + b'\n' + raw))
            self.assertFalse(check(raw + b' exit=9'))
            for key in (b'jobLimit=1', b'appContainer=true', b'capabilities=0', b'exit=0'):
                self.assertFalse(check(raw.replace(key,b'')))
                self.assertFalse(check(raw.replace(key,key+b'1')))
        self.assertFalse(check(current.replace(b'workerElevated=False',b'workerElevated=True')))

    def test_console_order_and_halt_are_required(self):
        marks=['PAIR-READY','PAIR-WORK=100'];halt='[host] kernel exited: halt (code 0)'
        with tempfile.TemporaryDirectory() as d:
            def check(i,lines):
                code='print('+repr('\n'.join(lines))+')';return perf['trial']([sys.executable,'-c',code],os.environ,Path(d)/str(i),marks,False,'jit')['valid']
            self.assertTrue(check(1,[*marks,halt]));self.assertFalse(check(2,[*marks,marks[-1],halt]));self.assertFalse(check(3,marks))

    def test_open_go_phase_is_not_a_completed_compiler_measurement(self):
        analyze=runpy.run_path(str(HERE/'go_package.py'))['phases']
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'trace').write_text('[\n{"ph":"B","name":"load.PackagesAndErrors","tid":1,"ts":10}\n'
                ',{"ph":"E","name":"load.PackagesAndErrors","tid":1,"ts":1000010}\n'
                ',{"ph":"B","name":"Executing action (build internal/abi)","tid":1,"ts":2000010}\n,{')
            r=analyze(Path(d));self.assertEqual(r['completedSeconds'],{'load.PackagesAndErrors':1});self.assertIsNone(r['compilerMs']);self.assertEqual(list(r['stillOpenAtEnd'].values()),[2])


if __name__=='__main__':unittest.main()
