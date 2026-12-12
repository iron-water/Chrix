# SPDX-License-Identifier: GPL-2.0-or-later
"""Native Ubuntu 26.04 amd64 systemd PID 1 boot, service audit, persistence and clean second boot."""
import argparse,contextlib,json,os,re,subprocess,sys,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'tests/storage-refs'));import guest_session as gs

SERVICES=('multi-user.target','systemd-journald.service','dbus.service','systemd-udevd.service',
          'systemd-resolved.service','systemd-logind.service','chrony.service','e2scrub_reap.service',
          'systemd-tmpfiles-clean.service','snapd.service','chrix-agent.service','chrix-services.service')
# Cloud-VM-only units the guest bootstrap masks: no LVM ext4 to scrub, no CONFIG_COREDUMP, no snap seeding.
# Kept identical to the masked[] table in native/x64/ubuntu-boot.c so drift is a failure, not a new baseline.
MASKED=('e2scrub_reap.service','e2scrub_all.timer','e2scrub_all.service','apport.service','apport-autoreport.path',
        'apport-autoreport.service','apport-autoreport.timer','snapd.service','snapd.socket','snapd.seeded.service',
        'snapd.apparmor.service','snapd.autoimport.service','snapd.core-fixup.service',
        'snapd.recovery-chooser-trigger.service','snapd.snap-repair.service','snapd.snap-repair.timer',
        'snapd.system-shutdown.service','snapd.failure.service')

def main(a):
    b=a.bundle.resolve();pin=gs.verify_package(b,a.pin);a.out.mkdir(exist_ok=True,parents=True)
    d=Path(tempfile.mkdtemp(prefix='sys64-',dir=a.out.resolve()));home=d/'home';exe=b/'chrix.exe'
    env={**os.environ,'CHRIX_HOME':str(home)}
    for k in ('CHRIX_ASSETS','CHRIX_RUNTIME'):env.pop(k,None)
    report={'bundleSha256':pin,'cpus':a.cpus,'boots':[]};print('Evidence:',d,flush=True)
    def cli(*args,ok=True,deadline=60):
        p=subprocess.run([exe,*args],cwd=d,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=deadline,creationflags=subprocess.CREATE_NO_WINDOW)
        if ok:gs.need(p.returncode==0,f'{args[0]}={p.returncode}: {p.stderr[-300:]!r} {p.stdout[-300:]!r}')
        return p
    @contextlib.contextmanager
    def boot(n,index):
        log=d/f'{index}-{n}.log';entry={'boot':index};report['boots'].append(entry);t0=time.monotonic()
        cmd=[exe,'start',n,'jit','--init','systemd']
        if a.cpus>1:cmd.extend(['--cpus',str(a.cpus)])
        with log.open('xb') as f,subprocess.Popen(cmd,cwd=d,env=env,stdin=subprocess.PIPE,stdout=f,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW) as p:
            try:
                until=time.monotonic()+a.seconds
                while time.monotonic()<until and p.poll() is None:
                    r=cli('run',n,'--timeout','8','--','/usr/bin/readlink','/proc/1/exe',ok=False,deadline=15)
                    if r.returncode==0 and r.stdout.strip()==b'/usr/lib/systemd/systemd':break
                    time.sleep(2)
                else:raise ValueError('systemd PID 1 agent did not become reachable')
                entry['agentReadySec']=round(time.monotonic()-t0,2)
                while time.monotonic()<until and p.poll() is None:
                    r=cli('run',n,'--timeout','10','--','/usr/bin/systemctl','is-active','multi-user.target',ok=False,deadline=18)
                    if r.returncode==0 and r.stdout.strip()==b'active':break
                    jobs=cli('run',n,'--timeout','10','--','/usr/bin/systemctl','list-jobs','--no-legend','--no-pager',ok=False,deadline=18)
                    if jobs.returncode==0 and not jobs.stdout.strip():break
                    time.sleep(3)
                entry['bootSettledSec']=round(time.monotonic()-t0,2)
                yield entry
            finally:
                if p.poll() is None:
                    try:cli('stop',n,deadline=180);p.wait(30)
                    finally:
                        if p.poll() is None:p.terminate();p.wait(15)
                raw=log.read_bytes();clean=re.sub(rb'\x1b\[[0-9;]*[A-Za-z]',b'',raw)
                entry.update(workerExit=p.returncode,logSha256=gs.sha(log),elapsedSec=round(time.monotonic()-t0,2))
                gs.need(p.returncode==0 and b'guest=amd64' in clean and b'hostMath":true' in clean and b'Reached target poweroff.target' in clean and b'unhandled trap' not in clean,'unclean native systemd shutdown')
    try:
        n='sys64';cli('create',n,'restricted','--arch','amd64','--offline')
        for idx in (1,2):
            with boot(n,idx) as entry:
                gs.need(cli('run',n,'--','/usr/bin/uname','-m').stdout==b'x86_64\n','expected x86_64')
                gs.need(cli('run',n,'--','/usr/bin/readlink','/proc/1/exe').stdout.strip()==b'/usr/lib/systemd/systemd','PID 1 is not systemd')
                states=cli('run',n,'--','/usr/bin/systemctl','is-active',*SERVICES,ok=False).stdout.decode(errors='replace').splitlines()
                entry['units']=dict(zip(SERVICES,states))
                failed=cli('run',n,'--','/usr/bin/systemctl','--failed','--no-legend','--no-pager',ok=False).stdout.decode(errors='replace').splitlines()
                entry['failed']=[line.strip() for line in failed if line.strip()]
                jobs=cli('run',n,'--','/usr/bin/systemctl','list-jobs','--no-legend','--no-pager',ok=False).stdout.decode(errors='replace').splitlines()
                entry['pendingJobs']=[line.strip() for line in jobs if line.strip()]
                masked=cli('run',n,'--','/usr/bin/systemctl','is-enabled',*MASKED,ok=False).stdout.decode(errors='replace').splitlines()
                entry['masked']=dict(zip(MASKED,masked))
                entry['systemState']=cli('run',n,'--','/usr/bin/systemctl','is-system-running',ok=False).stdout.decode(errors='replace').strip()
                gs.need(not entry['pendingJobs'],'boot left pending jobs: '+json.dumps(entry['pendingJobs']))
                gs.need(not entry['failed'],'failed units after boot: '+json.dumps(entry['failed']))
                gs.need(all(v=='masked' for v in entry['masked'].values()),'cloud-only unit not masked: '+json.dumps(entry['masked']))
                gs.need(entry['systemState']=='running','system is not running: '+entry['systemState'])
                gs.need(entry['units'].get('multi-user.target')=='active','multi-user.target not active: '+json.dumps(entry))
                for req in ('systemd-journald.service','dbus.service','systemd-udevd.service','systemd-resolved.service','systemd-logind.service','chrix-agent.service','chrix-services.service'):
                    gs.need(entry['units'].get(req)=='active',f'{req} not active: {entry["units"].get(req)}')
                if idx==1:
                    cli('run',n,'--','/bin/sh','-ec','printf "boot-1\\n" > /root/systemd-witness && sync')
                else:
                    got=cli('run',n,'--','/bin/cat','/root/systemd-witness').stdout
                    gs.need(got==b'boot-1\n',f'persistence mismatch: {got!r}')
                    cli('run',n,'--','/bin/sh','-ec','printf "boot-2\\n" >> /root/systemd-witness && sync')
        gs.verify_package(b,a.pin);report['passed']=True
    except Exception as e:
        report.update(passed=False,error=str(e))
    (d/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report,indent=2),flush=True)
    return int(not report['passed'])

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle',type=Path,required=True);p.add_argument('--pin',type=gs.inventory_pin,required=True)
    p.add_argument('--out',type=Path,required=True);p.add_argument('--seconds',type=int,default=480)
    p.add_argument('--cpus',type=int,default=1)
    sys.exit(main(p.parse_args()))
