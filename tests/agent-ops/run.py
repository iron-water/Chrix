# SPDX-License-Identifier: GPL-2.0-or-later
"""Measure the frozen agent CLI exam end to end in a booted guest and in an already
running WSL2 reference. One operation is one host->guest invocation, timed on the
same host monotonic clock; boot, fixture preparation and tool installation are not
measured. The fixture and every expected output are pinned by inputs.json, so a
changed workload or a drifted oracle is a hard failure, not a new baseline.

Freeze the oracle once from the reference, then review the inputs.json diff:

    python -B tests/agent-ops/run.py --freeze inputs.json --distro Ubuntu-26.04

Collect an interleaved A/B sample with an independently pinned package:

    python -B tests/agent-ops/run.py --bundle $bundle --bundle-pin $pin `
      --input-pin $inputPin --distro Ubuntu-26.04 --pairs 8

Every attempt stays in ``rows``. ``summary`` is this collector's diagnostic
p50/p95 view; ``paired`` is the per-workload statistics of
``tests/perf-matrix/pair_stats.py`` over the measured rounds only (round 0 is
warm-up), which emits ratios only for an eligible sample.
"""
import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import queue
import random
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'tests/storage-refs'))
import guest_session as gs

HERE=Path(__file__).resolve().parent
FIXTURE='agent-ops'
SCHEMA=1
# Each entry is a workload an agent runs many times a day. argv is executed
# directly (no host shell); sh -c appears only where a pipeline is the workload.
OPS=[
    {'name':'grep-tree','timeout':60,
     'argv':['/bin/sh','-c',"LC_ALL=C grep -rn --include='*.c' chrix_needle src | LC_ALL=C sort"]},
    {'name':'find-count','timeout':60,
     'argv':['/bin/sh','-c',"find src -type f -name '*.c' | wc -l"]},
    {'name':'awk-tally','timeout':60,
     'argv':['/usr/bin/awk','-f','tools/tally.awk','src/index.txt']},
    {'name':'shell-loop','timeout':60,
     'argv':['/bin/sh','-c','i=0; s=0; while [ $i -lt 2000 ]; do s=$((s+i)); i=$((i+1)); done; printf \'%s\\n\' "$s"']},
    {'name':'python-scan','timeout':90,
     'argv':['/usr/bin/python3','-c','import hashlib,pathlib;d=[hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(pathlib.Path("src").rglob("*.c"))];print(len(d),sum(map(len,d)))']},
    {'name':'git-status','timeout':60,'requires':'/usr/bin/git',
     'argv':['/usr/bin/git','status','--porcelain']},
    {'name':'git-log','timeout':60,'requires':'/usr/bin/git',
     'argv':['/usr/bin/git','log','--format=%H %s']},
    {'name':'git-diff','timeout':60,'requires':'/usr/bin/git',
     'argv':['/usr/bin/git','diff']},
]
PROBES=[['/usr/bin/uname','-r'],['/usr/bin/grep','--version'],['/usr/bin/python3','--version']]
PROFILES={'diagnostic':8,'candidate':10,'release':20}
MIN_PAIRS={'diagnostic':1,'candidate':10,'release':20}
MAX_PAIRS=50
MEASUREMENT_KIND='booted-guest-command'
SESSION_MEASUREMENT='persistent-session'
G5_TARGET='T_chrix / T_wsl2 <= 2.0'
G5_LADDER={'tier1':29.0,'tier2':10.0,'tier3':5.0,'target':2.0}
PAIR_STATS=ROOT/'tests/perf-matrix/pair_stats.py'
TELEMETRY_MODULE=ROOT/'tests/perf-matrix/telemetry.py'
X64_STATS_FLAG='chrix.x64-stats=1'
TELEMETRY_SCHEMA=1
SCENARIOS={
    'typescript':{'arg':'typescript_root','flag':'--typescript-root','script':'scenario_typescript.sh',
                  'marker':'agent-ops scenario typescript ok\n','timeout':120},
    'npm':{'arg':'npm_root','flag':'--npm-root','script':'scenario_npm.sh',
           'marker':'agent-ops scenario npm ok\n','timeout':120},
    'fui':{'arg':'fui_root','flag':'--fui-root','script':'scenario_fui.sh',
           'marker':'agent-ops scenario fui ok\n','timeout':120},
}


def load_pair_stats(path):
    """Load the perf-matrix paired statistics by file so the exam reuses it verbatim."""
    spec=importlib.util.spec_from_file_location('agent_ops_pair_stats',path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_execution_telemetry(path):
    """Load the perf-matrix W0 execution telemetry parser by file (single source)."""
    spec=importlib.util.spec_from_file_location('agent_ops_telemetry',path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pair_stats=load_pair_stats(PAIR_STATS)
telemetry=load_execution_telemetry(TELEMETRY_MODULE)
parse_chrix_telemetry=telemetry.parse_chrix_telemetry
validate_execution_telemetry=telemetry.validate_telemetry


def resolve_pairs(profile,pairs):
    if profile not in PROFILES:raise ValueError(f'unknown profile: {profile}')
    if pairs is None:return PROFILES[profile]
    if not 1<=pairs<=MAX_PAIRS:raise ValueError(f'--pairs must be between 1 and {MAX_PAIRS}')
    minimum=MIN_PAIRS[profile]
    if pairs<minimum:raise ValueError(f'--profile {profile} requires at least {minimum} pairs (got {pairs})')
    return pairs


def classify_failure(row,expected_exit=None):
    if row.get('blocked'):return 'blocked'
    if row.get('valid'):return 'ok'
    if row.get('timedOut'):return 'timeout'
    if row.get('exception'):return 'host_exception'
    if row.get('sessionError') or row.get('protocolError'):return 'session_error'
    if 'exit' in row:
        code=row.get('exit')
        if expected_exit is not None:return 'guest_exit' if code!=expected_exit else 'oracle_mismatch'
        return 'guest_exit' if code not in (0,None) else 'oracle_mismatch'
    if row.get('error'):return 'failure'
    return 'unknown'


def cold_timing(ms):
    return {'hostToGuestMs':round(ms,3),'createMs':None,'guestMs':None,'returnMs':None,
            'source':'cold-cli-wall-clock','unavailable':['create','guest','return']}


def session_timing(host_ms,elapsed_ms=None,create_ms=None,source='session-ndjson'):
    timing={'hostToGuestMs':round(host_ms,3),
            'createMs':round(create_ms,3) if isinstance(create_ms,(int,float)) and not isinstance(create_ms,bool) else None,
            'guestMs':None,'returnMs':None,'source':source}
    if isinstance(elapsed_ms,(int,float)) and not isinstance(elapsed_ms,bool):
        guest=float(elapsed_ms)
        timing['guestMs']=round(guest,3)
        timing['returnMs']=round(max(host_ms-guest,0.0),3)
    timing['unavailable']=[key for key in ('createMs','guestMs','returnMs') if timing[key] is None]
    return timing


def shell_command_for_op(op):
    argv=op['argv']
    if len(argv)==3 and argv[0]=='/bin/sh' and argv[1]=='-c':return argv[2]
    return ' '.join(shlex.quote(str(arg)) for arg in argv)


def validate_scenario_path(name,path):
    spec=SCENARIOS[name]
    if path is None or str(path)=='':return False,None,f'missing explicit local path ({spec["flag"]})'
    p=Path(path)
    if not p.exists():return False,None,f'local path not found: {p}'
    if name=='typescript':
        if not p.is_dir():return False,None,f'typescript scenario path must be a directory: {p}'
        return True,p,None
    if name=='npm':
        if not p.is_dir():return False,None,f'npm scenario path must be a directory: {p}'
        if not (p/'package.json').is_file():return False,None,f'npm scenario path has no package.json: {p}'
        if not (p/'node_modules').is_dir():return False,None,f'npm scenario path has no node_modules (offline only): {p}'
        return True,p,None
    if name=='fui':
        if not p.is_dir():return False,None,f'fui scenario path must be a directory: {p}'
        root=p
        if (p/'current.txt').is_file():
            version=(p/'current.txt').read_text(encoding='utf-8',errors='replace').strip()
            root=p/'versions'/version
        missing=[item for item in ('fui','fui.dll','FumoHost','FumoHost.dll') if not (root/item).is_file()]
        if missing:return False,None,f'fui scenario root missing {", ".join(missing)}: {root}'
        return True,root,None
    return False,None,f'unknown scenario: {name}'


def resolve_scenarios(selected):
    out={}
    for name in SCENARIOS:
        raw=selected.get(name)
        requested=raw is not None and str(raw)!=''
        ok,staging,reason=validate_scenario_path(name,raw)
        entry={'name':name,'requested':requested,'status':'ready' if ok else 'blocked',
               'sourcePath':None if raw is None else str(raw),
               'stagingPath':None if staging is None else str(staging)}
        if reason:entry['reason']=reason
        out[name]=entry
    return out


def scenario_ops(scenarios):
    ops=[]
    for name,spec in SCENARIOS.items():
        if scenarios.get(name,{}).get('status')!='ready':continue
        marker=spec['marker'].encode('utf-8')
        ops.append({'name':f'scenario-{name}','scenario':name,'timeout':spec['timeout'],
                    'argv':['/bin/sh',f'scenario_{name}.sh',name],
                    'expect':{'exit':0,'bytes':len(marker),'sha256':sha(marker)}})
    return ops


def create_scenario_archive(source,target):
    target=Path(target);target.parent.mkdir(parents=True,exist_ok=True)
    def archive_mode(info):
        # Windows staging loses Unix execute bits on extensionless binaries.
        name=info.name.removeprefix('./')
        if info.isfile() and name in ('node','npm','node_modules/@typescript/typescript-linux-x64/lib/tsc',
                                    '.dotnet/dotnet','FumoHost','fui'):
            info.mode=0o755
        return info
    with tarfile.open(target,'w:gz') as tf:tf.add(source,arcname='.',recursive=True,filter=archive_mode)
    return target


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path,obj):
    Path(path).write_text(json.dumps(obj,indent=2)+'\n',encoding='utf-8')


def p95(values):
    return sorted(values)[math.ceil(.95*len(values))-1]


def bootstrap_median_ci(values,seed):
    rng=random.Random(seed);samples=sorted(statistics.median(rng.choices(values,k=len(values))) for _ in range(10001))
    return [samples[250],samples[9750]]


def wsl_path(path):
    out=subprocess.run(['wsl','-d',DISTRO,'--exec','wslpath','-a',str(path)],capture_output=True,text=True,timeout=60)
    gs.need(out.returncode==0,'wslpath failed: '+out.stderr[-200:])
    return out.stdout.strip()


def wsl(*argv,timeout=180):
    return subprocess.run(['wsl','-d',DISTRO,*argv],capture_output=True,timeout=timeout,
                          creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))


def prepare_in_reference(script,directory):
    return wsl('--exec','/bin/sh',wsl_path(script),directory)


def require_running_wsl():
    gs.need(shutil.which('wsl'),'wsl.exe is required for the reference and must not be started by this collector')
    listing=subprocess.run(['wsl','--list','--running','--quiet'],capture_output=True,timeout=60).stdout
    running={x.strip() for x in listing.decode('utf-16-le').replace('\x00','').lstrip('\ufeff').splitlines() if x.strip()}
    gs.need(DISTRO in running,f'start {DISTRO} separately; this collector never changes its lifecycle')
    verbose=subprocess.run(['wsl','--list','--verbose'],capture_output=True,timeout=60).stdout.decode('utf-16-le').replace('\x00','')
    gs.need(re.search(r'^\s*\*?\s*'+re.escape(DISTRO)+r'\s+\S+\s+2\s*$',verbose,re.M),'the reference must be a WSL2 distribution')
    probe=wsl('--exec','uname','-mr')
    gs.need(probe.returncode==0,'reference probe failed')
    version=probe.stdout.decode().strip()
    gs.need('WSL2' in version.upper() and version.endswith('x86_64'),'expected a native x86-64 WSL2 kernel: '+version)


def prepare_summary(stdout):
    return [line for line in stdout.decode(errors='replace').splitlines() if line.startswith(('git=','files='))]


def freeze(a):
    require_running_wsl()
    script=(HERE/'prepare.sh').resolve(strict=True)
    directory=f'/tmp/{FIXTURE}-freeze-{os.getpid()}'
    out=prepare_in_reference(script,directory)
    gs.need(out.returncode==0,'prepare.sh failed in the reference: '+out.stderr.decode(errors='replace')[-400:])
    summary=prepare_summary(out.stdout)
    gs.need(summary and summary[-1].startswith('files='),'prepare.sh did not print its summary')
    ops=[]
    for op in OPS:
        r=wsl('--cd',directory,'--exec',*op['argv'],timeout=op['timeout']+30)
        gs.need(r.returncode==0,f'{op["name"]}: exit {r.returncode}: {r.stderr.decode(errors="replace")[-300:]}')
        gs.need(len(r.stdout)>0,f'{op["name"]}: empty output is not a usable oracle')
        ops.append({**op,'cwd':'.','expect':{'sha256':sha(r.stdout),'bytes':len(r.stdout),'exit':r.returncode}})
    probes=[{'argv':p,'stdout':wsl('--exec',*p).stdout.decode(errors='replace')} for p in PROBES]
    manifest={'version':SCHEMA,'fixture':FIXTURE,
              'prepare':{'file':'prepare.sh','sha256':sha(script.read_bytes()),'summary':summary},
              'ops':ops,'probes':probes,
              'classification':'development diagnostic; host->guest latency of agent CLI operations, not a whole-product certificate'}
    save(a.freeze,manifest)
    wsl('--exec','rm','-rf',directory)
    print('Frozen oracle:',a.freeze,'; inputs pin',sha(Path(a.freeze).read_bytes()),flush=True)
    return 0


def verified_inputs(path,pin):
    raw=Path(path).read_bytes()
    gs.need(sha(raw)==pin,'inputs.json digest does not match --input-pin')
    m=json.loads(raw)
    gs.need(m.get('version')==SCHEMA and m.get('fixture')==FIXTURE,'unexpected fixture manifest')
    gs.need(m['prepare']['sha256']==sha((HERE/'prepare.sh').read_bytes()),'prepare.sh changed since the oracle was frozen')
    gs.need([{k:o[k] for k in ('name','argv','timeout')} for o in m['ops']]==
            [{k:o[k] for k in ('name','argv','timeout')} for o in OPS],'the workload table changed since the oracle was frozen')
    return m


def tools(a):
    out=[]
    for spec in a.tool or ():
        name,_,path=spec.partition('=')
        p=Path(path).resolve(strict=True)
        out.append({'name':name,'path':p,'sha256':gs.sha(p)})
    return out


def chrix_command(exe,name,argv,timeout,cwd=None):
    return [str(exe),'run',name,'--cwd',cwd or f'/{FIXTURE}','--timeout',str(timeout),'--',*argv]


def invoke(cmd,cwd,timeout,env=None):
    start=time.perf_counter_ns()
    p=subprocess.run(cmd,cwd=cwd,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout)
    return p.returncode,p.stdout,p.stderr,(time.perf_counter_ns()-start)/1e6


def failure_row(backend,op_name,error,**extra):
    row={'backend':backend,'op':op_name,'valid':False,'error':error}
    row.update(extra)
    if 'failureClass' not in row:
        row['failureClass']=('timeout' if row.get('timedOut') else
                             'host_exception' if row.get('exception') else
                             'session_error' if row.get('sessionError') or row.get('protocolError') else 'failure')
    return row


def measure(backend,cmd,cwd,op,expect,env=None):
    started=time.perf_counter_ns()
    try:
        code,out,err,ms=invoke(cmd,cwd,op['timeout']+180,env)
    except subprocess.TimeoutExpired as e:
        elapsed=round((time.perf_counter_ns()-started)/1e6,3)
        extra={'ms':elapsed,'timedOut':True,'timeoutSeconds':op['timeout']+180,
               'timing':cold_timing(elapsed)}
        if getattr(e,'stderr',None):
            raw=e.stderr
            extra['stderr']=(raw[:300].decode(errors='replace') if isinstance(raw,(bytes,bytearray)) else str(raw)[:300])
        return failure_row(backend,op['name'],'host timeout',**extra)
    except Exception as e:
        elapsed=round((time.perf_counter_ns()-started)/1e6,3)
        return failure_row(backend,op['name'],f'{type(e).__name__}: {e}',
                           ms=elapsed,exception=type(e).__name__,timing=cold_timing(elapsed),
                           traceback=traceback.format_exc(limit=8))
    row={'backend':backend,'op':op['name'],'exit':code,'ms':round(ms,3),'bytes':len(out),'sha256':sha(out),
         'stderrSha256':sha(err),'timing':cold_timing(ms)}
    row['valid']=code==expect['exit'] and row['sha256']==expect['sha256'] and row['bytes']==expect['bytes']
    row['failureClass']='ok' if row['valid'] else classify_failure(row,expect['exit'])
    if not row['valid']:
        row['error']=f"exit {code}, {len(out)} bytes, sha256 {row['sha256']}"
        row['stderr']=err[:300].decode(errors='replace')
    return row


def round_plan(round_index,ops,measured):
    for index,op in enumerate(ops):
        order=measured if (round_index+index)%2==0 else measured[::-1]
        for position,backend in enumerate(order):
            yield index,op,position,backend,tuple(order)


def annotate_row(row,sequence,round_index,position,order,measurement=MEASUREMENT_KIND,persistent=False):
    row['sequence']=sequence
    row['round']=round_index
    row['warmup']=round_index==0
    row['pairPosition']=position
    row['pairOrder']=list(order)
    row['measurement']=measurement
    row['persistent']=persistent
    row.setdefault('failureClass','ok' if row.get('valid') else classify_failure(row))
    return row


def run_measurements(report,ops,measured,pairs,run_one,save_report,log=None,measurement=MEASUREMENT_KIND,persistent=False):
    def emit(*args):
        if log is None:print(*args,flush=True)
        else:log(*args)
    for n in range(pairs+1):
        for index,op,position,backend,order in round_plan(n,ops,measured):
            sequence=len(report['rows'])+1
            try:
                row=run_one(n,index,op,backend,position,order)
            except Exception as e:
                row=failure_row(backend,op['name'],f'{type(e).__name__}: {e}',
                                exception=type(e).__name__,traceback=traceback.format_exc(limit=8))
            annotate_row(row,sequence,n,position,order,measurement,persistent)
            report['rows'].append(row)
            if not row.get('valid') and (row.get('exception') or row.get('timedOut')):
                report.setdefault('error',row.get('error','measurement failed'))
            save_report(report)
            emit(n,op['name'],backend,row.get('valid'),row.get('ms'))
        if any(not r.get('valid') for r in report['rows']):break  # keep the whole failing round, never retry quietly


def classify(rows,ops,measured):
    summary={}
    for op in ops:
        name=op['name']
        pair=[r for r in rows if r['op']==name and r['round']>0 and r['backend'] in measured]
        if set(r['backend'] for r in pair)!=set(measured):continue
        if not all(r['valid'] for r in pair):summary[name]={'valid':False};continue
        times={b:[r['ms'] for r in pair if r['backend']==b] for b in measured}
        ratios=[l/r for l,r in zip(times['chrix'],times['wsl2'])]
        summary[name]={'valid':True,
                       'samples':len(times['chrix']),
                       'chrix':{'p50Ms':statistics.median(times['chrix']),'p95Ms':p95(times['chrix'])},
                       'wsl2':{'p50Ms':statistics.median(times['wsl2']),'p95Ms':p95(times['wsl2'])},
                       'p50Ratio':statistics.median(times['chrix'])/statistics.median(times['wsl2']),
                       'p95Ratio':p95(times['chrix'])/p95(times['wsl2']),
                       'pairedMedian95':bootstrap_median_ci(ratios,20261210)}
    return summary


def result_summary(summary):
    oks=[v['p50Ratio'] for v in summary.values() if v.get('valid')]
    return {'measuredOps':len(oks),'geomeanP50Ratio':math.exp(sum(map(math.log,oks))/len(oks)) if oks else None}


def g5_evidence(geomean_p50_ratio=None):
    """G5 stays explicitly unverified; ladder + Agent geomean are evidence fields."""
    return {'verified':False,'status':'unverified','target':G5_TARGET,
            'ladder':dict(G5_LADDER),
            'agentGeomeanP50Ratio':geomean_p50_ratio,
            'note':'not verified by this development diagnostic; requires measurement on the complete fixed project'}


def pair_side(row):
    """One side of a pair_stats round record; a row that never ran stays missing."""
    if not isinstance(row,dict):return None
    side={'ok':row.get('valid') is True}
    ms=row.get('ms')
    if isinstance(ms,(int,float)) and not isinstance(ms,bool):side['ms']=ms
    if isinstance(row.get('sha256'),str):side['digest']=row['sha256']
    if row.get('error'):side['error']=str(row['error'])
    return side


def pair_rounds(rows,op_name,rounds):
    """Rebuild the executed Chrix/WSL2 pairs of one workload from the raw rows.

    Round 0 is the warm-up round and is never a pair; its rows stay in the report
    but are excluded here. Every planned round is kept, so a round that lost a
    side or never ran is reported as missing evidence, never dropped.
    """
    by_round={}
    for row in rows:
        if not isinstance(row,dict) or row.get('op')!=op_name:continue
        number=row.get('round')
        if isinstance(number,bool) or not isinstance(number,int) or number<1:continue
        by_round.setdefault(number,{})[row.get('backend')]=row
    records=[]
    for number in sorted(set(by_round)|set(range(1,rounds+1))):
        sides=by_round.get(number,{})
        order=next((list(row['pairOrder']) for row in sides.values()
                    if isinstance(row.get('pairOrder'),list)),None)
        records.append({'round':number,'order':order,
                        'wsl2':pair_side(sides.get('wsl2')),'chrix':pair_side(sides.get('chrix'))})
    return records


def paired_statistics(rows,ops,rounds):
    """Formal per-workload statistics from the retained raw rows (pair_stats).

    The raw rows are the source of truth and are never edited: warm-up rows are
    skipped when pairing, failed sides keep their error text, and pair_stats
    returns ratios only for an eligible workload (>=10 valid pairs, both orders,
    alternating, one digest). An ineligible workload gets None, never a number.
    """
    return {op['name']:pair_stats.paired_summary(pair_rounds(rows,op['name'],rounds)) for op in ops}


EXECUTION_KEYS=('instructionCounts','exitReasonCounts','aotSyncContext','smcByPage')


def guest_env(base=None,home=None,stats_flag=X64_STATS_FLAG):
    """Environment for every Chrix process in the exam.

    Inherited CHRIX_* variables are dropped for determinism, then execution
    statistics are actively requested through CHRIX_DEV_CMDLINE (Workspace's
    DevCmdline forwards only allow-listed chrix.x64-* tokens to the boot cmdline).
    """
    source=os.environ if base is None else base
    env={k:v for k,v in source.items() if not k.upper().startswith(('CHRIX_','KW_','UNKERNEL_','DOTNET_'))}
    if home is not None:env['CHRIX_HOME']=str(home)
    if stats_flag:env['CHRIX_DEV_CMDLINE']=stats_flag
    return env


@contextmanager
def measurement_daemon(bundle, directory, client_env, record):
    """Give this exam a dedicated service with the fixed diagnostic flag."""
    # The on-demand CLI deliberately filters developer flags. Set the single
    # diagnostic on the private owner, without inheriting the caller's env.
    sys.path.insert(0, str(ROOT / 'tests/machine-v1'))
    try:
        import pipewin
        import run_real
    finally:
        sys.path.pop(0)
    run_real.assert_isolated_root(directory)
    token = os.urandom(12).hex()
    pipe = 'chrix-ops-' + token
    for part in ('home', 'tmp', 'mnt', 'stage', 'cache'):
        (directory / part).mkdir()
    env = run_real.build_daemon_env(directory / 'home', pipe, bundle / 'assets/amd64/manifest.json',
                                    bundle, directory, directory / 'tmp', directory / 'mnt',
                                    directory / 'stage', directory / 'cache', token)
    env['CHRIX_DEV_CMDLINE'] = X64_STATS_FLAG
    job = run_real.KillOnCloseJob(run_real._load_kernel32())
    proc = None
    try:
        with (directory / 'daemon.log').open('xb') as log:
            proc = subprocess.Popen([str(bundle / 'chrix.exe'), 'daemon', '--pipe', pipe, '--idle-seconds', '3'],
                                    env=env, cwd=directory, stdin=subprocess.DEVNULL, stdout=log,
                                    stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
        gs.need(job.assign(proc.pid), 'could not isolate measurement daemon')
        # Hold a connection even while WSL prepares its fixtures. The daemon
        # should reach its idle timeout only after the final guest stop.
        hold = pipewin.connect_pipe(pipe, 12)
        try:
            record['major'] = run_real.probe_endpoint(pipewin, pipe)['major']
            client_env['CHRIX_PIPE'] = pipe
            yield
            gs.need(proc.poll() is None, 'measurement daemon exited before guest cleanup')
        finally:
            hold.close()
        record['exit'] = proc.wait(timeout=18)
        gs.need(record['exit'] == 0, 'measurement daemon failed to retire cleanly')
    finally:
        job.close()
        if proc is not None and proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=10)


def check_measurement_owner(report):
    if 'privateDaemon' not in report:
        return
    owner = report['privateDaemon']
    if owner.get('major') != 1 or owner.get('exit') != 0 or not report['telemetry'].get('ok'):
        report.update(passed=False, status='fail', error=report.get('error') or owner.get('error')
                      or report['telemetry'].get('reason') or 'private daemon or telemetry check failed')


def execution_sample(log_text,source='1-start.log'):
    """Parse one guest log into a validated W0 execution telemetry sample.

    ``[x64-execution] {json}`` is the primary evidence. A legacy log carrying
    only ``[x64-stats]`` still derives the instruction-layer counts through
    tests/perf-matrix/telemetry.py and stays accepted. A log with neither is
    ``kind=missing`` and ``ok=False`` with an explicit reason -- absent
    evidence never becomes zero counts.
    """
    text=log_text or ''
    parsed=parse_chrix_telemetry(text)
    if not isinstance(parsed,dict):parsed={}
    errors=list(validate_execution_telemetry(parsed))
    execution=parsed.get('execution')
    structured=[key for key in EXECUTION_KEYS if isinstance(execution,dict) and key in execution]
    stats=parsed.get('x64Stats')
    has_stats=isinstance(stats,dict) and bool(stats)
    raw_lines=[match.group(1).strip() for match in re.finditer(r'\[x64-execution\][ \t]*([^\n]*)',text)]
    raw_errors=[]
    for raw in raw_lines:
        try:
            value=json.loads(raw)
        except json.JSONDecodeError:
            raw_errors.append('execution_line_bad_json')
            continue
        if not isinstance(value,dict):raw_errors.append('execution_line_not_object')
    if raw_errors:errors=list(dict.fromkeys(errors+raw_errors))
    sample={'source':source,'telemetry':parsed,'validation':errors}
    if raw_lines:sample['executionLines']=raw_lines
    if structured:
        sample['kind']='x64-execution' if raw_lines else 'x64-stats-derived'
    elif raw_lines:
        sample['kind']='x64-execution'
    elif has_stats:
        sample['kind']='x64-stats'
    else:
        sample['kind']='missing'
    if sample['kind']=='missing':
        sample['ok']=False
        sample['reason']='no [x64-execution] or [x64-stats] telemetry in log'
    elif errors:
        sample['ok']=False
        sample['reason']='execution telemetry invalid: '+','.join(errors[:4])
    elif not structured:
        sample['ok']=False
        sample['reason']=('x64-stats telemetry lacks derivable instruction layer counts'
                          if sample['kind']=='x64-stats' else 'telemetry has no recognized execution structures')
    else:
        sample['ok']=True
    return sample


def store_telemetry_sample(evidence_dir,name,sample):
    """Save one telemetry sample as its own JSON file and return its report entry."""
    if not re.fullmatch(r'[A-Za-z0-9._-]+',name):raise ValueError('invalid telemetry sample name: '+name)
    folder=Path(evidence_dir)/'telemetry';folder.mkdir(parents=True,exist_ok=True)
    record={'schema':TELEMETRY_SCHEMA,'name':name,**sample}
    payload=json.dumps(record,indent=2)+'\n'
    path=folder/f'{name}.json'
    path.write_bytes(payload.encode('utf-8'))
    entry=dict(record)
    entry['file']=f'telemetry/{name}.json'
    entry['sha256']=sha(payload.encode('utf-8'))
    return entry


def telemetry_report(samples,requested=True,flag=X64_STATS_FLAG):
    """Summarize saved telemetry samples without inventing missing evidence."""
    samples=list(samples or [])
    if not requested:status='not-requested'
    elif not samples:status='missing'
    elif all(sample.get('ok') is True for sample in samples):status='valid'
    elif all(sample.get('kind')=='missing' for sample in samples):status='missing'
    else:status='invalid'
    report={'requested':bool(requested),'flag':flag,'status':status,'ok':status=='valid','samples':samples}
    reasons=[]
    for sample in samples:
        if sample.get('ok') is True:continue
        label=sample.get('name') or sample.get('source') or 'sample'
        reason=sample.get('reason')
        if not reason and sample.get('validation'):
            reason='validation failed: '+','.join(str(item) for item in sample['validation'][:4])
        if reason:reasons.append(f'{label}: {reason}')
    if requested and not samples:reasons.append('no telemetry samples collected')
    if reasons:
        report['reasons']=reasons
        report['reason']=reasons[0]
    return report


class SessionError(RuntimeError):pass


class NdjsonSession:
    """Long-lived `chrix session` process driven by NDJSON requests on stdin/stdout."""
    def __init__(self,cmd,cwd,env):
        self.proc=subprocess.Popen(cmd,cwd=cwd,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        self._lines=queue.Queue()
        self._stderr=[]
        self._closed=False
        threading.Thread(target=self._pump_out,daemon=True).start()
        threading.Thread(target=self._pump_err,daemon=True).start()
    def _pump_out(self):
        try:
            for line in self.proc.stdout:self._lines.put(line)
        except Exception:pass
        finally:self._lines.put(None)
    def _pump_err(self):
        try:
            for line in self.proc.stderr:self._stderr.append(line.decode(errors='replace'))
        except Exception:pass
    def stderr_text(self):
        return ''.join(self._stderr)[-500:]
    def request(self,obj,timeout):
        if self._closed or self.proc.poll() is not None:
            raise SessionError('session is not running: '+self.stderr_text())
        payload=(json.dumps(obj,separators=(',',':'))+'\n').encode('utf-8')
        started=time.perf_counter_ns()
        try:
            self.proc.stdin.write(payload);self.proc.stdin.flush()
        except OSError as e:
            self.kill();raise SessionError(f'session write failed: {e}')
        try:
            line=self._lines.get(timeout=timeout)
        except queue.Empty:
            self.kill();raise SessionError(f'session timeout after {timeout:.1f}s')
        elapsed_ms=(time.perf_counter_ns()-started)/1e6
        if line is None:
            self.kill();raise SessionError('session EOF: '+self.stderr_text())
        try:
            response=json.loads(line.decode('utf-8'))
        except Exception as e:
            self.kill();raise SessionError(f'invalid session response: {e}')
        if not isinstance(response,dict):
            self.kill();raise SessionError('session response is not an object')
        return response,elapsed_ms
    def kill(self):
        self._closed=True
        try:
            if self.proc.poll() is None:
                self.proc.kill();self.proc.wait(timeout=5)
        except Exception:pass
        for stream in (self.proc.stdin,self.proc.stdout,self.proc.stderr):
            try:
                if stream is not None:stream.close()
            except Exception:pass
    def close(self,timeout=10):
        if self._closed:return
        try:
            if self.proc.poll() is None:
                self.proc.stdin.write(b'{"op":"close"}\n');self.proc.stdin.flush()
                self.proc.wait(timeout=timeout)
        except Exception:
            self.kill();return
        finally:
            self._closed=True
            if self.proc.poll() is None:
                try:self.proc.kill();self.proc.wait(timeout=5)
                except Exception:pass
            for stream in (self.proc.stdin,self.proc.stdout,self.proc.stderr):
                try:
                    if stream is not None:stream.close()
                except Exception:pass


class WslShellSession:
    """Long-lived reference /bin/sh process; each command is framed by random markers."""
    def __init__(self,cmd,cwd=None):
        self.proc=subprocess.Popen(cmd,cwd=cwd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                   creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        self._chunks=queue.Queue()
        self._stderr=[]
        self._buf=b''
        self._closed=False
        threading.Thread(target=self._pump_out,daemon=True).start()
        threading.Thread(target=self._pump_err,daemon=True).start()
    def _pump_out(self):
        try:
            while True:
                chunk=self.proc.stdout.read1(65536)
                if not chunk:break
                self._chunks.put(chunk)
        except Exception:pass
        finally:self._chunks.put(None)
    def _pump_err(self):
        try:
            for line in self.proc.stderr:self._stderr.append(line.decode(errors='replace'))
        except Exception:pass
    def stderr_text(self):
        return ''.join(self._stderr)[-500:]
    def _fill(self,deadline):
        remaining=deadline-time.monotonic()
        if remaining<=0:
            self.kill();raise SessionError('wsl persistent shell timeout')
        try:
            chunk=self._chunks.get(timeout=remaining)
        except queue.Empty:
            self.kill();raise SessionError('wsl persistent shell timeout')
        if chunk is None:
            self.kill();raise SessionError('wsl persistent shell EOF: '+self.stderr_text())
        self._buf+=chunk
    def run(self,command,timeout):
        if self._closed or self.proc.poll() is not None:
            raise SessionError('wsl persistent shell is not running: '+self.stderr_text())
        nonce=os.urandom(8).hex()
        start_marker=f'__AGENT_OPS_S_{nonce}__'.encode()
        end_marker=f'__AGENT_OPS_E_{nonce}__:'.encode()
        script=(f"printf '%s\\n' '{start_marker.decode()}'\n"
                f"{command}\n"
                f"__agent_ops_rc=$?; printf '%s%d\\n' '{end_marker.decode()}' \"$__agent_ops_rc\"\n")
        started=time.perf_counter_ns()
        try:
            self.proc.stdin.write(script.encode('utf-8'));self.proc.stdin.flush()
        except OSError as e:
            self.kill();raise SessionError(f'wsl shell write failed: {e}')
        deadline=time.monotonic()+timeout
        while True:
            pos=self._buf.find(start_marker+b'\n')
            if pos>=0:break
            self._fill(deadline)
        self._buf=self._buf[pos+len(start_marker)+1:]
        while True:
            pos=self._buf.find(end_marker)
            if pos>=0:
                nl=self._buf.find(b'\n',pos+len(end_marker))
                if nl>=0:
                    code_text=self._buf[pos+len(end_marker):nl].decode('ascii',errors='replace').strip()
                    try:exit_code=int(code_text)
                    except ValueError:exit_code=1
                    output=self._buf[:pos]
                    self._buf=self._buf[nl+1:]
                    break
            self._fill(deadline)
        elapsed_ms=(time.perf_counter_ns()-started)/1e6
        return exit_code,output,elapsed_ms
    def kill(self):
        self._closed=True
        try:
            if self.proc.poll() is None:
                self.proc.kill();self.proc.wait(timeout=5)
        except Exception:pass
        for stream in (self.proc.stdin,self.proc.stdout,self.proc.stderr):
            try:
                if stream is not None:stream.close()
            except Exception:pass
    def close(self,timeout=10):
        if self._closed:return
        try:
            if self.proc.poll() is None:
                self.proc.stdin.write(b'exit\n');self.proc.stdin.flush()
                self.proc.wait(timeout=timeout)
        except Exception:
            self.kill();return
        finally:
            self._closed=True
            if self.proc.poll() is None:
                try:self.proc.kill();self.proc.wait(timeout=5)
                except Exception:pass
            for stream in (self.proc.stdin,self.proc.stdout,self.proc.stderr):
                try:
                    if stream is not None:stream.close()
                except Exception:pass


def open_chrix_session(exe,name,env,cwd):
    started=time.perf_counter_ns()
    session=NdjsonSession([str(exe),'session',name,'--shell'],cwd,env)
    try:
        response,_=session.request({'id':0,'op':'ping'},timeout=120)
        create_ms=(time.perf_counter_ns()-started)/1e6
        if not response.get('ok') or not response.get('persistentShell'):
            raise SessionError('persistent shell was not opened: '+json.dumps(response)[:300])
    except Exception:
        session.kill();raise
    return session,round(create_ms,3)


def open_wsl_shell(reference_dir):
    started=time.perf_counter_ns()
    session=WslShellSession(['wsl','-d',DISTRO,'--cd',reference_dir,'--exec','/bin/sh'])
    try:
        code,out,_=session.run('printf ready',timeout=60)
        create_ms=(time.perf_counter_ns()-started)/1e6
        if code!=0 or out!=b'ready':raise SessionError('reference persistent shell did not become ready')
    except Exception:
        session.kill();raise
    return session,round(create_ms,3)


def session_exec_row(backend,op,expect,response,host_ms,create_ms):
    if response.get('error'):
        return failure_row(backend,op['name'],f"session error: {response['error']}",ms=round(host_ms,3),
                           sessionError=True,timing=session_timing(host_ms,None,create_ms),failureClass='session_error')
    code=response.get('exit')
    output=response.get('output','')
    out=output.encode('utf-8') if isinstance(output,str) else bytes(output or b'')
    row={'backend':backend,'op':op['name'],'exit':code,'ms':round(host_ms,3),'bytes':len(out),'sha256':sha(out),
         'stderrSha256':sha(b''),'timing':session_timing(host_ms,response.get('elapsedMs'),create_ms)}
    row['valid']=code==expect['exit'] and row['sha256']==expect['sha256'] and row['bytes']==expect['bytes']
    row['failureClass']='ok' if row['valid'] else classify_failure(row,expect['exit'])
    if not row['valid']:
        row['error']=f"exit {code}, {len(out)} bytes, sha256 {row['sha256']}"
        row['stderr']=out[:300].decode(errors='replace')
    return row


def session_shell_row(backend,op,expect,code,out,host_ms,create_ms,elapsed_ms=None,source='wsl-persistent-shell'):
    row={'backend':backend,'op':op['name'],'exit':code,'ms':round(host_ms,3),'bytes':len(out),'sha256':sha(out),
         'stderrSha256':sha(b''),'timing':session_timing(host_ms,elapsed_ms,create_ms,source)}
    row['valid']=code==expect['exit'] and row['sha256']==expect['sha256'] and row['bytes']==expect['bytes']
    row['failureClass']='ok' if row['valid'] else classify_failure(row,expect['exit'])
    if not row['valid']:
        row['error']=f"exit {code}, {len(out)} bytes, sha256 {row['sha256']}"
        row['stderr']=out[:300].decode(errors='replace')
    return row


def run_persistent_suite(report,exe,name,ops,measured,pairs,d,env,reference_dir,save_report):
    persistent={'measurement':SESSION_MEASUREMENT,'persistent':True,'mode':'shell','status':'not-run',
                'rows':[],'summary':{},'paired':{},'result':{},'create':{}}
    report['persistent']=persistent
    if not ops:
        persistent.update(status='blocked',reason='no workloads available')
        save_report(report);return persistent
    chrix_session=wsl_session=None
    try:
        try:
            chrix_session,chrix_create=open_chrix_session(exe,name,env,d)
            wsl_session,wsl_create=open_wsl_shell(reference_dir)
        except Exception as e:
            persistent.update(status='fail',error=f'{type(e).__name__}: {e}',errorType=type(e).__name__)
            save_report(report);return persistent
        persistent['create']={'chrixMs':chrix_create,'wsl2Ms':wsl_create}
        ids=[0]
        def run_one(n,index,op,backend,position,order):
            command=shell_command_for_op(op)
            if op.get('requires')=='/usr/bin/git':
                # A PTY enables ANSI escapes. Ask Git for the same plain output as the CLI pipe.
                command='GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=color.ui GIT_CONFIG_VALUE_0=false '+command
            if backend=='chrix':
                started=time.perf_counter_ns()
                try:
                    ids[0]+=1
                    response,host_ms=chrix_session.request(
                        {'id':ids[0],'op':'exec','command':command,'cwd':f'/{FIXTURE}','shell':True,'timeout':op['timeout']},
                        timeout=op['timeout']+60)
                except Exception as e:
                    chrix_session.kill()
                    elapsed=round((time.perf_counter_ns()-started)/1e6,3)
                    return failure_row(backend,op['name'],f'{type(e).__name__}: {e}',ms=elapsed,
                                       exception=type(e).__name__,sessionError=True,
                                       timing=session_timing(elapsed,None,chrix_create),failureClass='session_error')
                row=session_exec_row(backend,op,op['expect'],response,host_ms,chrix_create)
                if row.get('sessionError'):chrix_session.kill()
                return row
            started=time.perf_counter_ns()
            try:
                code,out,host_ms=wsl_session.run(command,timeout=op['timeout']+180)
            except Exception as e:
                wsl_session.kill()
                elapsed=round((time.perf_counter_ns()-started)/1e6,3)
                return failure_row(backend,op['name'],f'{type(e).__name__}: {e}',ms=elapsed,
                                   exception=type(e).__name__,sessionError=True,
                                   timing=session_timing(elapsed,None,wsl_create,'wsl-persistent-shell'),failureClass='session_error')
            return session_shell_row(backend,op,op['expect'],code,out,host_ms,wsl_create)
        run_measurements(persistent,ops,measured,pairs,run_one,lambda _rep:save_report(report),
                         measurement=SESSION_MEASUREMENT,persistent=True)
        persistent['completeRounds']=len(persistent['rows'])//(len(ops)*len(measured))
        persistent['paired']=paired_statistics(persistent['rows'],ops,pairs)
        persistent['summary']=classify(persistent['rows'],ops,measured) if persistent['completeRounds']==pairs+1 else {}
        persistent['result']=result_summary(persistent['summary'])
        persistent['passed']=bool(persistent['summary']) and all(v.get('valid') for v in persistent['summary'].values())
        persistent['status']='pass' if persistent['passed'] else 'fail'
    except Exception as e:
        persistent.update(status='fail',error=f'{type(e).__name__}: {e}',errorType=type(e).__name__)
    finally:
        if chrix_session is not None:chrix_session.close()
        if wsl_session is not None:wsl_session.close()
        report['persistent']=persistent
        save_report(report)
    return persistent


def collect(a):
    bundle=a.bundle.resolve(strict=True)
    pin=gs.verify_package(bundle,a.bundle_pin)
    inputs=verified_inputs(a.inputs,a.input_pin)
    selected_scenarios={name:getattr(a,spec['arg'],None) for name,spec in SCENARIOS.items()}
    scenario_state=resolve_scenarios(selected_scenarios)
    installs=tools(a)
    require_running_wsl()
    amd64=bundle/'assets/amd64/manifest.json'
    gs.need(amd64.is_file(),'this exam needs the native amd64 assets')
    output=(ROOT/'.work/agent-ops') if a.out_parent is None else a.out_parent.resolve()
    gs.need(not output.is_relative_to(bundle),'output must stay outside the package')
    output.mkdir(parents=True,exist_ok=True)
    d=Path(tempfile.mkdtemp(prefix='ops-',dir=output));print('Evidence:',d,flush=True)
    env=guest_env(os.environ,d/'home')
    exe=bundle/'chrix.exe'
    report={'schema':SCHEMA,'classification':inputs['classification'],'bundleSha256':pin,'inputSha256':a.input_pin,
            'profile':a.profile,'pairs':a.pairs,'g5Verified':False,
            'g5':g5_evidence(),
            'scenarios':scenario_state,
            'blocked':{name:entry.get('reason','blocked') for name,entry in scenario_state.items() if entry['status']=='blocked'},
            'persistent':{'measurement':SESSION_MEASUREMENT,'persistent':True,'mode':'shell','status':'not-run',
                          'rows':[],'summary':{},'paired':{},'result':{},'create':{}},
            'telemetry':{'requested':True,'flag':X64_STATS_FLAG,'status':'pending','ok':False,'samples':[]},
            'guest':{'x64StatsRequested':True,'x64StatsFlag':X64_STATS_FLAG},
            'rows':[],'summary':{},'paired':{},'skipped':{},'tools':[{'name':t['name'],'sha256':t['sha256']} for t in installs],
            'host':{'windowsBuild':sys.getwindowsversion().build,'logicalProcessors':os.cpu_count(),'exclusive':False}}
    def cli(*args,check=True,timeout=200):
        p=subprocess.run([str(exe),*args],cwd=d,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout,
                         creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        if check:gs.need(p.returncode==0,f'{args[0]}: exit {p.returncode}: {p.stderr[-400:]!r}')
        return p
    script=(HERE/'prepare.sh').resolve(strict=True)
    name='ops';guest_scenario_dir='/var/tmp/agent-ops-scenarios'
    # WSL can recycle /tmp between commands. Keep both directories private for the entire pair series.
    ref_root=wsl('--exec','mktemp','-d','/var/tmp/chrix-agent-XXXXXXXXXXXX').stdout.decode().strip()
    gs.need(re.fullmatch(r'/var/tmp/chrix-agent-[A-Za-z0-9]{12}',ref_root),'cannot allocate reference workspace')
    reference_dir=f'{ref_root}/fixture'
    ref_scenario_dir=f'{ref_root}/scenarios'
    log=(d/'1-start.log').open('xb');proc=None
    services = ExitStack()
    try:
        if getattr(a, 'private_daemon', False):
            report['privateDaemon'] = {}
            services.enter_context(measurement_daemon(bundle, d, env, report['privateDaemon']))
        t0=time.monotonic()
        cli('create',name,'restricted','--arch','amd64','--offline')
        proc=subprocess.Popen([str(exe),'start',name,'jit'],cwd=d,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,
                              creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        end=time.monotonic()+a.boot_seconds;ready=False
        while time.monotonic()<end and proc.poll() is None:
            r=cli('run',name,'--timeout','8','--','/usr/bin/readlink','/proc/1/exe',check=False,timeout=60)
            if r.returncode==0:ready=True;break
            time.sleep(1)
        gs.need(ready,'the amd64 guest did not become reachable')
        report['guest']['bootSeconds']=round(time.monotonic()-t0,2)
        gs.need(cli('run',name,'--','/usr/bin/uname','-m').stdout==b'x86_64\n','expected x86_64')
        for t in installs:
            gs.need(cli('pkg',name,'install-local',str(t['path']),timeout=300).returncode==0,f'installing pinned {t["name"]} failed')
        cli('upload',name,str(script),f'/{FIXTURE}-prepare.sh')
        prep=cli('run',name,'--timeout','120','--','/bin/sh',f'/{FIXTURE}-prepare.sh',f'/{FIXTURE}')
        report['guest']['prepare']=prepare_summary(prep.stdout)
        gs.need(any(x.startswith('files=') for x in report['guest']['prepare']),'guest fixture preparation failed')
        guest_git=[x for x in report['guest']['prepare'] if x.startswith('git=')]
        report['guest']['git']=guest_git[0][4:] if guest_git else 'absent'
        report['probes']={}
        for probe in inputs['probes']:
            r=cli('run',name,'--timeout','60','--',*probe['argv'],check=False)
            report['probes'][' '.join(probe['argv'])]=r.stdout.decode(errors='replace').strip().splitlines()[:1]
        out=prepare_in_reference(script,reference_dir)
        gs.need(out.returncode==0,'prepare.sh failed in the reference: '+out.stderr.decode(errors='replace')[-400:])
        report['reference']={'distro':DISTRO,'prepare':prepare_summary(out.stdout),
                             'kernel':wsl('--exec','uname','-mr').stdout.decode().strip()}
        gs.need(report['reference']['prepare'][-1].split('=')[1]==report['guest']['prepare'][-1].split('=')[1],
                'the two sides did not build the same number of fixture files')
        reference_git=[x for x in report['reference']['prepare'] if x.startswith('git=')]
        report['reference']['git']=reference_git[0][4:] if reference_git else 'absent'
        if report['guest']['git']!='absent' and report['reference']['git']!='absent':
            gs.need(report['guest']['git']==report['reference']['git'],'both sides must build the same fixture HEAD')
        measured=['chrix','wsl2']
        skipped={}
        for op in inputs['ops']:
            if op.get('requires') and report['guest']['git']=='absent':
                skipped[op['name']]='guest image has no '+op['requires']+'; supply --tool '+op['requires'].rsplit('/',1)[-1]+'=FILE.deb'
        report['skipped']=skipped
        active_scenarios=[]
        if any(entry['status']=='ready' for entry in scenario_state.values()):
            cli('run',name,'--timeout','60','--','/bin/sh','-c',f'rm -rf {guest_scenario_dir} && mkdir -p {guest_scenario_dir}')
            wsl('--exec','mkdir','-p',ref_scenario_dir)
        for scenario_name,spec in SCENARIOS.items():
            entry=scenario_state[scenario_name]
            if entry['status']!='ready':continue
            try:
                archive=create_scenario_archive(Path(entry['stagingPath']),d/'scenario-archives'/f'{scenario_name}.tar.gz')
                script_path=(HERE/spec['script']).resolve(strict=True)
                cli('upload',name,str(archive),f'{guest_scenario_dir}/{scenario_name}.tar.gz')
                cli('upload',name,str(script_path),f'{guest_scenario_dir}/scenario_{scenario_name}.sh')
                cli('run',name,'--timeout','120','--','/bin/sh','-c',
                    f'mkdir -p {guest_scenario_dir}/{scenario_name} && tar -xzf {guest_scenario_dir}/{scenario_name}.tar.gz -C {guest_scenario_dir}/{scenario_name}')
                wsl('--exec','cp',wsl_path(script_path),f'{ref_scenario_dir}/scenario_{scenario_name}.sh')
                wsl('--exec','cp',wsl_path(archive),f'{ref_scenario_dir}/{scenario_name}.tar.gz')
                wsl('--exec','mkdir','-p',f'{ref_scenario_dir}/{scenario_name}')
                extract=wsl('--exec','tar','-xzf',f'{ref_scenario_dir}/{scenario_name}.tar.gz','-C',f'{ref_scenario_dir}/{scenario_name}',timeout=180)
                if extract.returncode!=0:raise RuntimeError('reference tar extract failed: '+extract.stderr.decode(errors='replace')[-200:])
                marker=spec['marker']
                guest_check=cli('run',name,'--cwd',guest_scenario_dir,'--timeout','60','--','/bin/sh',f'scenario_{scenario_name}.sh',scenario_name,'check',check=False,timeout=120)
                if guest_check.returncode!=0 or marker not in guest_check.stdout.decode(errors='replace'):
                    detail=(guest_check.stderr.decode(errors='replace') or guest_check.stdout.decode(errors='replace'))[-300:]
                    raise RuntimeError(f'guest preflight exit {guest_check.returncode}: {detail}')
                ref_check=wsl('--cd',ref_scenario_dir,'--exec','/bin/sh',f'scenario_{scenario_name}.sh',scenario_name,'check',timeout=120)
                if ref_check.returncode!=0 or marker not in ref_check.stdout.decode(errors='replace'):
                    detail=(ref_check.stderr.decode(errors='replace') or ref_check.stdout.decode(errors='replace'))[-300:]
                    raise RuntimeError(f'reference preflight exit {ref_check.returncode}: {detail}')
                active_scenarios.append(scenario_name)
            except Exception as e:
                entry['status']='blocked'
                entry['reason']=f'scenario staging/preflight failed: {type(e).__name__}: {e}'
        report['blocked']={name_s:entry.get('reason','blocked') for name_s,entry in scenario_state.items() if entry['status']=='blocked'}
        report['scenarios']=scenario_state
        active_ops=scenario_ops(scenario_state)
        base_live=[op for op in inputs['ops'] if op['name'] not in skipped]
        live=base_live+active_ops
        def run_one(n,index,op,backend,position,order):
            if backend=='chrix':
                cwd=guest_scenario_dir if op.get('scenario') else None
                return measure(backend,chrix_command(exe,name,op['argv'],op['timeout'],cwd),d,op,op['expect'],env)
            wcwd=ref_scenario_dir if op.get('scenario') else reference_dir
            return measure(backend,['wsl','-d',DISTRO,'--cd',wcwd,'--exec',*op['argv']],None,op,op['expect'])
        run_measurements(report,live,measured,a.pairs,run_one,lambda rep:save(d/'report.json',rep))
        for scenario_name in active_scenarios:
            rows=[r for r in report['rows'] if r.get('op')==f'scenario-{scenario_name}']
            ok=bool(rows) and all(r.get('valid') for r in rows)
            scenario_state[scenario_name]['status']='passed' if ok else 'failed'
            if not ok:scenario_state[scenario_name]['reason']='scenario measurement did not match its marker'
        report['scenarios']=scenario_state
        report['completeRounds']=len(report['rows'])//(len(live)*len(measured))
        report['paired']=paired_statistics(report['rows'],live,a.pairs)
        report['summary']=classify(report['rows'],live,measured) if report['completeRounds']==a.pairs+1 else {}
        report['result']=result_summary(report['summary'])
        report['g5']=g5_evidence(report['result'].get('geomeanP50Ratio'))
        if getattr(a,'persistent',False):
            # The pinned guest starts CLI commands as root and its persistent shell as uid 1000.
            # Transfer just the fresh fixture after all CLI measurements, keeping Git ownership checks.
            if any(op.get('requires')=='/usr/bin/git' for op in base_live):
                cli('run',name,'--','/usr/bin/chown','-R','1000',f'/{FIXTURE}')
            run_persistent_suite(report,exe,name,base_live,measured,a.pairs,d,env,reference_dir,lambda rep:save(d/'report.json',rep))
        gs.verify_package(bundle,a.bundle_pin)
        requested_unpassed=any(entry.get('requested') and entry.get('status')!='passed' for entry in scenario_state.values())
        scenario_failed=any(entry.get('status')=='failed' for entry in scenario_state.values())
        report['complete']=not report['skipped'] and not requested_unpassed and not scenario_failed
        report['passed']=bool(report['summary']) and all(v.get('valid') for v in report['summary'].values())
        if getattr(a,'persistent',False):
            report['passed']=report['passed'] and report.get('persistent',{}).get('status')=='pass'
        report['status']='pass' if report['passed'] and report['complete'] else 'partial' if report['passed'] else 'fail'
    except Exception as e:
        report.update(passed=False,status='fail',error=str(e),errorType=type(e).__name__)
    finally:
        try:
            if proc is not None and proc.poll() is None:
                cli('stop',name,check=False,timeout=300);proc.wait(60)
        except (OSError,subprocess.SubprocessError,ValueError):pass
        finally:
            if proc is not None and proc.poll() is None:proc.terminate();proc.wait(20)
            log.close()
            try:
                services.close()
            except Exception as e:
                report['privateDaemon']['error'] = f'{type(e).__name__}: {e}'
            raw=(d/'1-start.log').read_bytes() if (d/'1-start.log').is_file() else b''
            report['guest']['logSha256']=sha(raw);report['guest']['workerExit']=None if proc is None else proc.returncode
            report['guest']['unhandledTrap']=b'unhandled trap' in raw
            try:
                sample=execution_sample(raw.decode('utf-8',errors='replace'),'1-start.log')
                sample['logSha256']=report['guest']['logSha256']
                entry=store_telemetry_sample(d,'guest-worker',sample)
                report['telemetry']=telemetry_report([entry])
            except Exception as e:
                report['telemetry']={'requested':True,'flag':X64_STATS_FLAG,'status':'error','ok':False,
                                     'samples':[],'reason':f'{type(e).__name__}: {e}'}
            if not report['guest']['unhandledTrap'] and report['guest']['workerExit'] is not None and report['guest']['workerExit']!=0:
                report.update(passed=False,status='fail',error=report.get('error') or 'guest worker did not exit cleanly')
            check_measurement_owner(report)
            wsl('--exec','rm','-rf','--',ref_root)
            save(d/'report.json',report)
    print(json.dumps({'status':report.get('status'),'passed':report.get('passed'),'complete':report.get('complete'),
                      'profile':report.get('profile'),'pairs':report.get('pairs'),'g5Verified':report.get('g5Verified',False),
                      'persistent':report.get('persistent',{}).get('status'),
                      'scenarios':{k:v.get('status') for k,v in report.get('scenarios',{}).items()},
                      'telemetry':{k:v for k,v in report.get('telemetry',{}).items() if k in ('status','ok','reason')},
                      'result':report.get('result'),'skipped':report.get('skipped'),'blocked':report.get('blocked'),
                      'error':report.get('error')},indent=2),flush=True)
    # 0 = a complete exam, 77 = everything measured passed but a workload stayed unsupported, 1 = failure.
    return {'pass':0,'partial':77}.get(report.get('status'),1)


if __name__=='__main__':
    global DISTRO
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--freeze',type=Path,help='write the reference oracle to this new file instead of measuring')
    p.add_argument('--bundle',type=Path);p.add_argument('--bundle-pin',type=gs.inventory_pin)
    p.add_argument('--inputs',type=Path,default=HERE/'inputs.json');p.add_argument('--input-pin',type=gs.inventory_pin)
    p.add_argument('--distro',default='Ubuntu-26.04')
    p.add_argument('--profile',choices=tuple(PROFILES),default='diagnostic',
                   help='pairing profile: diagnostic (8 pairs), candidate (>=10), release (>=20)')
    p.add_argument('--pairs',type=int,choices=range(1,MAX_PAIRS+1),default=None,
                   help='explicit pairs; defaults by profile: diagnostic 8, candidate 10, release 20')
    p.add_argument('--private-daemon',action='store_true',
                   help='start a dedicated Machine API v1 server and require valid x64 execution telemetry')
    p.add_argument('--persistent','--session',dest='persistent',action='store_true',
                   help='also measure the persistent chrix session separately from cold commands')
    p.add_argument('--typescript-root','--typescript',dest='typescript_root',type=Path,default=None,
                   help='explicit local TypeScript scenario directory; missing path is reported blocked')
    p.add_argument('--npm-root','--npm',dest='npm_root',type=Path,default=None,
                   help='explicit local offline npm project directory; missing path is reported blocked')
    p.add_argument('--fui-root','--fui',dest='fui_root',type=Path,default=None,
                   help='explicit local FuFuCode FUI Linux root; missing path is reported blocked')
    p.add_argument('--tool',action='append',help='NAME=local pinned .deb installed before measuring')
    p.add_argument('--boot-seconds',type=int,default=420);p.add_argument('--out-parent',type=Path)
    a=p.parse_args();DISTRO=a.distro
    try:a.pairs=resolve_pairs(a.profile,a.pairs)
    except ValueError as e:p.error(str(e))
    if a.freeze:
        if a.bundle:p.error('--freeze writes the oracle; drop --bundle')
        sys.exit(freeze(a))
    if not (a.bundle and a.bundle_pin and a.input_pin):p.error('measurement needs --bundle, --bundle-pin and --input-pin')
    sys.exit(collect(a))
