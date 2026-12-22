"""Matched, offline ARM64 runs. All trials/logs live in a new directory; never write to the reference."""
import argparse
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import shutil
import statistics
import subprocess
import tarfile
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = '8d080d9446794c444e5a86704781d23e7ce33638c795d2293338a728977a91c3'
RELEASE = 'v0.3.0-261202-b033dc7'
RELEASE_TREE = '9ca8d37170ef2e07d7636c336537f75bd3ab235b738e8d4e49d4a5a0df8e214e'
G1 = '7389e9b2f875cb982578573e0f59f07e4f7ad5d58c76d66899b7c489e0466d1d'
BUSY = '999cb969d09093a71716cfc747bb53cdada3f332c05eb5046c56e0f66a4d6d22'
FIX = {'commands': ('applet-commands/pair.cpio', 'ee9d6f787468bd233023f5489556ef31615d3cc53490a0033f177d43ad638b3b'),
       'hash': ('pair.cpio', '9ab84e7232d7a371c5e765da201d89ad34d813e63e44ea43753d0d3fb406747a')}
NOISE = .05  # fixed before collecting R1; development runs are never parity verdicts


def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()


def need(ok,msg):
    if not ok: raise ValueError(msg)


def save(p,data): p.write_text(json.dumps(data,indent=2)+'\n',encoding='utf8')


def headroom():
    import ctypes
    class Status(ctypes.Structure):
        _fields_=[('size',ctypes.c_uint32),('load',ctypes.c_uint32)]+[(s,ctypes.c_uint64) for s in ('ram','free','commit','available','va','freeVa','ext')]
    s=Status();s.size=ctypes.sizeof(s)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)):raise OSError('memory status unavailable')
    return {'availableCommit':s.available,'availablePhysical':s.free}


def host_ticks():
    import ctypes
    idle,kernel,user=[ctypes.c_uint64() for _ in range(3)]
    if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle),ctypes.byref(kernel),ctypes.byref(user)):raise OSError('system CPU counters unavailable')
    return idle.value,kernel.value+user.value


def append_init(cpio, path, init, content):
    extra=bytearray()
    for i,(name,mode,body) in enumerate([(init,0o100755,content),(b'TRAILER!!!',0,b'')],1):
        extra+=b'070701'+b''.join(f'{v:08x}'.encode() for v in (i,mode,0,0,1,0,len(body),0,0,0,0,len(name)+1,0))+name+b'\0'
        extra+=bytes(-len(extra)%4)+body;extra+=bytes(-len(extra)%4)
    path.write_bytes(cpio.read_bytes()+extra+bytes(-len(extra)%512))


def frozen_image(base, out, work):
    need(sha(base)==G1,'G1 base initramfs digest');header='''#!/bin/busybox sh
set -eu
BB=/bin/busybox
$BB mount -t devtmpfs devtmpfs /dev
exec </dev/hvc0 >/dev/hvc0 2>&1
printf 'PAIR-READY\\n'
i=0
'''
    body='''while [ "$i" -lt 100 ]; do
  /bin/busybox true || exit 34
  i=$((i+1))
done
printf 'PAIR-WORK=%s\\n' "$i"
''' if work=='commands' else f'''while [ "$i" -lt 4 ]; do
  s=$($BB sha256sum /bin/busybox)
  [ "${{s%% *}}" = "{BUSY}" ] || exit 33
  i=$((i+1))
done
printf 'PAIR-WORK=%s\\n' "${{s%% *}}"
'''
    append_init(base,out,b'pair-init',(header+body+'exec $BB poweroff -f\n').encode());need(sha(out)==FIX[work][1],'rebuilt workload digest')


def reference(archive,d):
    need(sha(archive)==ARCHIVE,'upstream release archive digest'); pkg=d/'package'
    with tarfile.open(archive,'r:gz') as t:
        for m in t:
            if not m.isfile() or not (m.name=='package/package.json' or m.name.startswith('package/dist/')):continue
            p=(d/m.name).resolve();need(p.is_relative_to(pkg),'release member path');p.parent.mkdir(exist_ok=True,parents=True)
            with p.open('xb') as f,t.extractfile(m) as src:shutil.copyfileobj(src,f)
    return pkg/'dist/cli.mjs'


def tree_digest(pkg):
    headers=[(p.relative_to(pkg).as_posix(),sha(p)) for p in pkg.rglob('*') if p.is_file()]
    return hashlib.sha256(json.dumps(sorted(headers),separators=(',',':')).encode()).hexdigest()


def broker_ok(raw):
    # The current broker reports elevation and post-exit scheduling fields.
    # Legacy receipts omit elevation. Never accept conflicting duplicate fields.
    lines = [line for line in raw.splitlines() if line.startswith(b'[broker] ')]
    if len(lines) != 1:
        return False
    fields = {}
    for token in lines[0].split()[1:]:
        key, sep, value = token.partition(b'=')
        if sep:
            if key in fields:
                return False
            fields[key] = value
    return (fields.get(b'appContainer') == b'true' and fields.get(b'capabilities') == b'0'
            and fields.get(b'jobLimit') == b'1' and fields.get(b'exit') == b'0'
            and fields.get(b'workerElevated', b'False').lower() == b'false')


def trial(argv,env,log,markers,is_chrix,mode):
    stamps=[];startup={};start=time.perf_counter_ns()
    with log.open('xb') as f:
        p=subprocess.Popen(argv,cwd=log.parent,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                           creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        def read():
            for line in p.stdout:
                now=time.perf_counter_ns();s=line.strip()
                if s.startswith(b'[chrix] PE/AMD64; calling native entry;'):startup.setdefault('entry',now)
                if re.search(rb'Run /(?:pair-init|perf-stages) as init process$',s):startup.setdefault('init',now)
                if s.startswith((b'PAIR-',b'PERF-')):stamps.append((s.decode(errors='replace'),now))
                f.write(line)
        t=threading.Thread(target=read);t.start()
        try:rc=p.wait(60)
        except subprocess.TimeoutExpired:p.terminate();p.wait(15);rc=124
        end=time.perf_counter_ns();t.join(10);p.stdout.close();need(not t.is_alive(),'console did not close')
    raw=log.read_bytes();j={'exit':rc,'markers':[s for s,_ in stamps],'logSha256':sha(log),'log':log.name}
    valid=rc==0 and j['markers']==markers
    if is_chrix:
        reports=re.findall(rb'^\[devices\] (.+)$',raw,re.M);v=json.loads(reports[0]) if len(reports)==1 else {}
        valid=valid and v.get('rc')==0 and v.get('machine')==183 and v.get('mode')==mode and (mode!='jit' or v.get('compiled',0)>0) and broker_ok(raw) and [x['Id'] for x in v.get('devices',[])]==[3,19] and all(not x['Rejects'] for x in v['devices']);j['devices']=v
        diag=re.findall(rb'^\[perf\] (.*)$',raw,re.M)
        if diag:j['diagnostic']=json.loads(diag[-1])
    else:valid=valid and b'[host] kernel exited: halt (code 0)' in raw
    j['valid']=valid
    if valid:
        j['ms']={'launchToReady':(stamps[0][1]-start)/1e6,'work':(stamps[-1][1]-stamps[0][1])/1e6,'shutdown':(end-stamps[-1][1])/1e6}
        # Console timestamps, not CPU counters. The wasm release has no equivalent PE entry marker.
        j['startupMarkersMs']={k:(v-start)/1e6 for k,v in startup.items()}
        if 'init' in startup:j['startupMarkersMs']['initToReady']=(stamps[0][1]-startup['init'])/1e6
        for i,(s,ns) in enumerate(stamps[1:],1):
            if s.startswith('PERF-'):j['ms'][s[5:]]=(ns-stamps[i-1][1])/1e6
    return j


def summary(rows,labels):
    pairs=sorted({r['pair'] for r in rows if r['pair']>0}); fields={}
    if not pairs or not all(r['valid'] for r in rows):return fields
    for field in rows[0]['ms']:
        data={k:[next(r['ms'][field] for r in rows if r['pair']==p and r['backend']==k) for p in pairs] for k in labels}
        fields[field]=v={k:{'p50':statistics.median(a),'p95':sorted(a)[math.ceil(.95*len(a))-1]} for k,a in data.items()}
        for target,ref in [('r1','unkernel'),('candidate','r1'),('candidate','unkernel')]:
            if target not in data or ref not in data:continue
            ratios=[x/y for x,y in zip(data[target],data[ref])];rng=random.Random(20261207)
            ci=sorted(statistics.median(rng.choices(ratios,k=len(ratios))) for _ in range(10001))
            v[target+'/'+ref]={'ratioOfP50':v[target]['p50']/v[ref]['p50'],'pairedMedianRatio':statistics.median(ratios),'pairedMedianRatioCI95':[ci[250],ci[9750]]}
    return fields


def main(a):
    d=ROOT/'.work/arm64-perf'/(a.work+'-'+uuid.uuid4().hex[:10]);d.mkdir(parents=True);print('Evidence',d,flush=True)
    bundle=a.bundle.resolve();inventory=bundle/'inventory.json';need(sha(inventory)==a.inventory_sha256,'inventory digest');inv=json.loads(inventory.read_bytes())
    for k in ('chrix.exe','chrix-job.dll','worker/chrix-device-shim.dll','worker/chrix-kernel.dll','worker/Chrix.Worker.exe','worker/self-contained-v1','notices/components.json'):
        need(sha(bundle/k)==inv[k],k+' digest')
    runtimes={'r1':bundle/'worker'}
    if a.candidate_runtime:
        rt=a.candidate_runtime.resolve();need(a.candidate_id,'candidate ID required');runtimes['candidate']=rt
        for k in ('chrix-device-shim.dll','chrix-kernel.dll','self-contained-v1'):need(sha(rt/k)==inv['worker/'+k],k+' changed')
    if a.only_candidate:
        need(a.candidate_runtime and not a.idle_window,'only-candidate is diagnostic only');runtimes.pop('r1')
    workload='commands' if a.work=='stages' else a.work;name,digest=FIX[workload];ref=a.reference.resolve() if a.reference else None
    if ref:cpio=ref/name
    else:cpio=d/'pair.cpio';frozen_image(a.base_initrd.resolve(),cpio,workload)
    need(sha(cpio)==digest,'frozen workload digest')
    cmdline='console=hvc0 rdinit=/pair-init';expected='100' if a.work!='hash' else BUSY
    markers=['PAIR-READY','PAIR-WORK='+expected]
    if a.work=='stages':
        out=d/'stages.cpio';append_init(cpio,out,b'perf-stages',(ROOT/'tests/arm64-perf/stages.sh').read_bytes());cpio=out;cmdline='console=hvc0 rdinit=/perf-stages'
        markers=['PAIR-READY','PERF-builtins','PERF-subshells','PERF-execs','PERF-read','PAIR-WORK=100']
    ref_tree_hash=None
    if a.include_ref:
        if a.release_tree:
            pkg=a.release_tree.resolve();ref_tree_hash=tree_digest(pkg)
            need(not a.archive and ref_tree_hash==a.tree_sha256,'prepared release tree digest');cli=pkg/'dist/cli.mjs'
        else:
            need(a.archive or ref,'provide the pinned --archive or --release-tree')
            cli=reference(a.archive.resolve() if a.archive else ref.parent/'inputs/unkernel.tgz',d);ref_tree_hash=tree_digest(cli.parents[1])
        need(ref_tree_hash==RELEASE_TREE and json.loads((cli.parents[1]/'package.json').read_bytes())['version']==RELEASE[1:],'not the pinned reference release')
        need(sha(cli.parent/'unkernel.wasm')=='afc466ff6a95373c20806ca3f78def37481f80556c396cddfec0cf6cd9e80fae','reference WASM digest')
        node=shutil.which('node');need(node,'node missing')
    labels=list(runtimes)+(['unkernel'] if a.include_ref else []);h=sha(cpio)
    need(not a.idle_window or (a.pairs>=10 and a.include_ref and a.mode=='jit'),'formal window needs >=10 matched JIT pairs and reference')
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'HARDWARE\DESCRIPTION\System\CentralProcessor\0') as cpu:processor=winreg.QueryValueEx(cpu,'ProcessorNameString')[0]
    host={'windows':platform.version(),'cpu':processor,'logicalCPUs':os.cpu_count(),'dotnet':json.loads((bundle/'notices/components.json').read_bytes())['dotnetRuntime'],'power':subprocess.check_output(['powercfg','/getactivescheme'],encoding='utf8',errors='replace').strip(),
          'node':subprocess.check_output([node,'--version'],text=True).strip() if a.include_ref else None}
    report={'classification':'declared exclusive window' if a.idle_window else 'development comparison, not an exclusive window','window':a.idle_window,'noiseFraction':NOISE,
            'host':host,'workload':a.work,'workloadSha256':h,'busyboxSha256':BUSY,'upstreamRelease':RELEASE if a.include_ref else None,'upstreamReleaseArchiveSha256':ARCHIVE if a.include_ref and not a.release_tree else None,'upstreamTreeSha256':ref_tree_hash,
            'bundleSource':a.bundle_id,'inventorySha256':a.inventory_sha256,'kernelSha256':inv['worker/chrix-kernel.dll'],'cliSha256':inv['chrix.exe'],
            'workers':{k:sha(v/'Chrix.Worker.exe') for k,v in runtimes.items()},'candidateId':a.candidate_id,'chrixMode':a.mode,'pairs':a.pairs,
            'condition':'new processes, 1 vCPU, 256 MiB, offline/no disks, host caches not dropped; warmup round 0 excluded','rows':[]}
    if a.candidate_runtime and (rt.parent/'build.json').is_file():
        build=json.loads((rt.parent/'build.json').read_bytes());need(build['workerSha256']==report['workers']['candidate'] and build['base']==a.bundle_id,'build receipt mismatch');report['candidateBuild']=build
        need(not a.idle_window or not build['profile'],'instrumented worker not eligible for a formal comparison')
    elif a.candidate_runtime and a.idle_window:raise ValueError('candidate build receipt required for formal window')
    save(d/'report.json',report)
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(('CHRIX_','UNKERNEL_','KW_','COMPLUS_','DOTNET_','NODE_OPTIONS'))}
    env.update(CHRIX_HOME=str(d/'home'),UNKERNEL_CACHE_DIR=str(d/'reference-cache'),
               CHRIX_PIPE='chrix-arm-perf-'+uuid.uuid4().hex,CHRIX_DAEMON_IDLE_SECONDS='1')
    perms=list(itertools.permutations(labels));perms=perms[::2]+perms[1::2] if len(labels)==3 else perms
    for pair in range(a.pairs+1):
        for order,k in enumerate(perms[pair%len(perms)]):
            if k=='unkernel':argv=[node,cli,'--cpus','1','--mem','256','--no-net','--distro','none','--initrd',cpio,'--append',cmdline,'--timeout','45'];e=env
            else:argv=[bundle/'chrix.exe','boot',cpio,h,cmdline,'256',a.mode,'--arch','arm64','--offline','--timeout','45'];e={**env,'CHRIX_RUNTIME':str(runtimes[k])}
            prep=time.monotonic();memory=headroom()
            while k!='unkernel' and (memory['availableCommit']<1100*1024**2 or memory['availablePhysical']<300*1024**2) and time.monotonic()-prep<a.wait_free:
                time.sleep(4);memory=headroom()
            waited=round(time.monotonic()-prep,3)
            idle,total=host_ticks();log=d/f'{pair}-{k}.log'
            try:row=trial(argv,e,log,markers,k!='unkernel',a.mode)
            except (OSError,ValueError,subprocess.SubprocessError) as error:
                row={'valid':False,'exit':None,'error':str(error),'log':log.name,'logSha256':sha(log) if log.is_file() else None}
            end_idle,end_total=host_ticks()
            row.update(backend=k,pair=pair,order=order,admissionPreflight=memory,waitBeforeLaunchSec=waited,wholeHostBusyFraction=round(1-(end_idle-idle)/max(1,end_total-total),4))
            report['rows'].append(row);save(d/'report.json',report);print(pair,k,row['valid'],row.get('ms',row['exit']),flush=True)
    report['summary']=summary(report['rows'],labels);save(d/'report.json',report);return 0 if all(r['valid'] for r in report['rows']) else 1


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',required=True,type=Path);p.add_argument('--inventory-sha256',required=True);p.add_argument('--bundle-id',required=True)
    inputs=p.add_mutually_exclusive_group(required=True);inputs.add_argument('--reference',type=Path,help='directory with the two frozen pair.cpio fixtures');inputs.add_argument('--base-initrd',type=Path,help='regenerate the same frozen fixture from the verified G1 cpio')
    p.add_argument('--archive',type=Path);p.add_argument('--release-tree',type=Path,help='previously verified offline package tree instead of archive');p.add_argument('--tree-sha256',help='pinned tree_digest of that extraction');p.add_argument('--include-ref',action='store_true');p.add_argument('--candidate-runtime',type=Path);p.add_argument('--candidate-id')
    p.add_argument('--work',choices=(*FIX,'stages'),default='commands');p.add_argument('--pairs',type=int,choices=range(0,101),default=3,metavar='0..100');p.add_argument('--mode',choices=['jit','interp'],default='jit');p.add_argument('--idle-window',help='explicit operator-confirmed exclusive slot; omit for development');p.add_argument('--only-candidate',action='store_true');p.add_argument('--wait-free',type=int,default=0,metavar='SECONDS',help='wait outside timing for free memory; broker admission and trial deadlines unchanged')
    raise SystemExit(main(p.parse_args()))
