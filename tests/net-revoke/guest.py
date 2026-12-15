"""Two private Ubuntu guests, one deliberately slow stdio helper and one real loopback network.
No external service, host interface/route changes, or edits to the supplied development package.
"""
import _winapi
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import socketserver
import subprocess
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
REVOKE_S, STOP_S = 5, 120  # includes CLI launch/response; not changes to product limits


def need(ok, why):
    if not ok:
        raise RuntimeError(why)


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def build(out, bundle):
    feed = out/'offline-feed'; feed.mkdir()
    version = json.loads((bundle/'notices/components.json').read_bytes())['dotnetRuntime']
    def publish(project, dest, name, standalone=True):
        subprocess.run(['dotnet', 'publish', ROOT/project, '-c', 'Release', '-r', 'win-x64',
                        '--self-contained', str(standalone).lower(), f'-p:RuntimeFrameworkVersion={version}',
                        '-p:PublishSingleFile=true', '-p:DebugType=None', f'-p:RestoreSources={feed}',
                        '--artifacts-path', out/f'obj-{name}', '-o', dest], check=True)
    cli, normal, slow = out/'bin', out/'normal-runtime', out/'slow-runtime'
    publish('product/Chrix.csproj', cli, 'cli'); shutil.copyfile(bundle/'chrix-job.dll', cli/'chrix-job.dll')
    publish('native/g3/managed/Chrix.Worker.csproj', normal, 'worker')
    for n in ('chrix-kernel.dll', 'chrix-device-shim.dll', 'self-contained-v1'):
        shutil.copyfile(bundle/'worker'/n, normal/n)
    if (bundle/'x64').is_dir():
        shutil.copytree(bundle/'x64', out/'x64')
    shutil.copytree(normal, slow)
    publish('tests/net-revoke/NetGrant.csproj', slow, 'fixture', False)
    shutil.copyfile(bundle/'worker/chrix-net.exe', normal/'chrix-net.exe')
    need(sha(slow/'chrix-net.exe') != sha(normal/'chrix-net.exe'), 'expected different helpers')
    return cli/'chrix.exe', normal, slow


class Guest:
    def __init__(self, out, name, exe, runtime, assets, gate=None):
        self.dir = out/name; self.dir.mkdir(); self.name = name+'-'+uuid.uuid4().hex[:8]; self.exe = exe
        self.env = {**os.environ, 'CHRIX_HOME': str(self.dir/'home'), 'CHRIX_RUNTIME': str(runtime), 'CHRIX_ASSETS': str(assets)}
        if gate: self.env['CHRIX_TEST_HELPER_DIR'] = str(gate)
        self.boot = self.dir/'boot.raw'; self.worker = None; self.stats = {}

    def cli(self, verb, *args):
        return subprocess.run([self.exe, verb, self.name, *args], env=self.env, stdin=subprocess.DEVNULL,
                              capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)

    def ok(self, verb, *args):
        r = self.cli(verb, *args)
        need(r.returncode==0, f'{self.name}/{verb}: {r.returncode} {(r.stderr+r.stdout)[-400:]!r}')
        return r.stdout

    def start(self):
        self.ok('create', 'trusted')  # no share and no port forwards; exercise the real per-instance net grant
        with self.boot.open('xb') as log:
            self.worker = subprocess.Popen([self.exe, 'start', self.name, 'interp'], env=self.env, stdin=subprocess.DEVNULL,
                                          stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
        limit=time.monotonic()+330
        while time.monotonic()<limit and self.worker.poll() is None:
            r=self.cli('exec','printf READY','--timeout','5')
            if r.returncode==0 and r.stdout==b'READY': return
            time.sleep(0.5)
        raise RuntimeError(self.name+': guest not ready')

    def stop(self):
        if self.worker is None: return
        t=time.monotonic();need(self.worker.poll() is None,'guest exited before ordinary stop')
        self.ok('stop');rc=self.worker.wait(20);self.worker=None
        elapsed=time.monotonic()-t;raw=self.boot.read_bytes();broker=re.search(rb'^\[broker\] appContainer=true capabilities=0\b[^\n]*\bjobLimit=1\b[^\n]*\bcalls=\d+\b[^\n]*\bdenied=(\d+)\b[^\n]*\bexit=0\b[^\n]*$',raw,re.M)
        device=json.loads(re.search(rb'^\[devices\] (.*)$',raw,re.M)[1]);net,=[d for d in device['devices'] if d['Id']==1]
        need(rc==0 and broker and device['rc']==0 and net['Rejects']==0,'missing clean broker/worker/device exit')
        self.stats.update(stopSeconds=round(elapsed,3), brokerExit=0, workerExit=rc, denied=int(broker[1]),
                          net=net, bootLogSha256=sha(self.boot));need(elapsed<=STOP_S,'stop deadline')

    def binary(self):
        src,dst=self.dir/'in.bin',self.dir/'out.bin';src.write_bytes(random.Random(2026).randbytes(65536))
        self.ok('put',src,'/run/net-gate.bin');self.ok('get','/run/net-gate.bin',dst);d=sha(src)
        need(src.read_bytes()==dst.read_bytes() and self.ok('exec','sha256sum /run/net-gate.bin').split()[0].decode()==d,'64 KiB round-trip')
        self.stats['binary65536Sha256']=d


class TCP(socketserver.StreamRequestHandler):
    def handle(self): self.wfile.write(self.rfile.readline(100))


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data,s=self.request;s.sendto(data,self.client_address)


def normal_net(guest,tcp,udp,tag):
    cmd=f"""python3 - <<'PY'
import socket
ip=socket.gethostbyname('host.chrix.internal');assert ip=='192.168.127.254'
msg=b'{tag}\\n'
with socket.create_connection((ip,{tcp}),5) as s:
 s.sendall(msg);assert s.makefile('rb').readline(100)==msg
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 s.settimeout(5);s.sendto(msg,(ip,{udp}));assert s.recv(100)==msg
print('DNS TCP UDP OK')
PY"""
    t=time.monotonic();need(guest.ok('exec',cmd).strip()==b'DNS TCP UDP OK','loopback echo')
    guest.stats[tag+'Seconds']=round(time.monotonic()-t,3)


def run(bundle,assets,stalled):
    out=ROOT/'.work/net-revoke'/('guests-'+uuid.uuid4().hex[:12]);out.mkdir(parents=True);print('Evidence:',out,flush=True)
    manifest=json.loads(assets.read_bytes());need(shutil.disk_usage(out).free>2*(assets.parent/manifest['Blank']).stat().st_size+2*1024**3,'insufficient space')
    exe,real,fake=build(out,bundle);gate=out/'barrier';gate.mkdir()
    if not stalled:(gate/'duplex').touch()
    a=Guest(out,'slow',exe,fake,assets,gate);b=Guest(out,'peer',exe,real,assets)
    report=dict(passed=False,stalledBothDirections=stalled,slow=a.stats,peer=b.stats,revokeBudgetSeconds=REVOKE_S,stopBudgetSeconds=STOP_S,
                cliSha256=sha(exe),workerSha256=sha(real/'Chrix.Worker.exe'),slowHelperSha256=sha(fake/'chrix-net.exe'),
                realHelperSha256=sha(real/'chrix-net.exe'),rootSha256=manifest['RootSha'])
    try:
        with ExitStack() as stack:
            tcp=stack.enter_context(socketserver.ThreadingTCPServer(('127.0.0.1',0),TCP));udp=stack.enter_context(socketserver.ThreadingUDPServer(('127.0.0.1',0),UDP))
            for server in (tcp,udp):
                threading.Thread(target=server.serve_forever,daemon=True).start();stack.callback(server.shutdown)
            ports=tcp.server_address[1],udp.server_address[1]
            stack.callback(a.stop);stack.callback(b.stop)
            with ThreadPoolExecutor(2) as pool:
                starts=[pool.submit(g.start) for g in (a,b)]
                for f in starts:f.result()
                normal_net(b,*ports,'before');b.binary()
                pid=int((gate/'ready').read_text());handle=_winapi.OpenProcess(_winapi.SYNCHRONIZE|0x1000,False,pid);stack.callback(_winapi.CloseHandle,handle)
                # With the socketless fixture in this private runtime, this guest-local broadcast
                # can only reach its stdio. No ARP server, host interface, or outside route needed.
                cmd="""python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)
 for i in range(24):s.sendto((b'CHRIX-LOCAL-PAUSE' if i==0 else b'data')+bytes(1300),('192.168.127.255',19837))
PY"""
                a.ok('exec',cmd);until=time.monotonic()+3
                while not (gate/'paused').is_file() and time.monotonic()<until: time.sleep(0.01)
                need((gate/'paused').is_file(),'slow helper not at read barrier')
                def revoke():
                    t=time.monotonic();a.ok('revoke','network');elapsed=time.monotonic()-t
                    exited=_winapi.WaitForSingleObject(handle,0)==_winapi.WAIT_OBJECT_0
                    return elapsed,exited,_winapi.GetExitCodeProcess(handle),(gate/'pipe-closed').is_file()
                rev=pool.submit(revoke);normal_net(b,*ports,'during')
                elapsed,exited,code,voluntary=rev.result();a.stats['revokeSeconds']=round(elapsed,3)
                need(elapsed<=REVOKE_S and exited,'revoke deadline or helper still live')
                a.stats.update(helperExitedAtAck=exited,helperExit=code,voluntaryPipeClose=voluntary)
                if not stalled:need(a.stats['voluntaryPipeClose'] and a.stats['helperExit']==0,'cooperative helper did not exit normally')
                a.ok('exec',cmd);a.binary();a.stop();normal_net(b,*ports,'after');b.stop()
                need(a.stats['denied']>1,'no post-revoke denials');report['passed']=True
    except Exception as e:
        report['error']=str(e);raise
    finally:
        (out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',required=True,type=Path);p.add_argument('--assets',required=True,type=Path)
    p.add_argument('--stalled',action='store_true',help='also hold the RX direction; exercise the owned-child fallback')
    a=p.parse_args();run(a.bundle.resolve(),a.assets.resolve(),a.stalled)
