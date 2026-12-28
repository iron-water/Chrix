# SPDX-License-Identifier: GPL-2.0-or-later
"""Run a live workload, require both processes to finish, then verify snapshot rejection.

Requires a local matching amd64 or ARM64 Ubuntu image with Python 3 and loopback networking.
Uses only a new temporary CHRIX_HOME and guest loopback. No host listeners or external traffic.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import time
from live_machine_test import LiveTest, add_guest_options, corrupt_first_byte

WORKLOAD = r'''
import errno, json, os, socket, time
from pathlib import Path
root = Path('/dev/shm/busy')
root.mkdir()
server = socket.socket()
server.bind(('127.0.0.1', 0))
server.listen(4)
server.settimeout(3)
client = socket.create_connection(server.getsockname(), timeout=3)
peer, _ = server.accept()
peer.settimeout(3)
boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
(root/'ready').write_text(str(os.getpid()))
acc = 0
n = 0
with open('/root/active.log', 'w', buffering=1) as log:
    while n < 100000:
        # Keep both the accumulator and the stream position live across the fork.
        n += 1
        acc += n*(n+1)
        if n % 16 == 0:
            log.write('%d %d\n' % (n, acc))
            time.sleep(0.005)
            if (root/'finish').exists(): break
    else: raise RuntimeError('workload timed out waiting for fork')
    for _ in range(512):
        n += 1
        acc += n*(n+1)
        if n % 16 == 0: log.write('%d %d\n' % (n, acc))
    os.fsync(log.fileno())
now = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
try:
    client.sendall(b'A')
    connected = peer.recv(1) == b'A'
except OSError as e:
    if e.errno not in (errno.ECONNRESET, errno.ENOTCONN, errno.EPIPE, errno.ECONNABORTED): raise
    connected = False
with socket.create_connection(server.getsockname(), timeout=3) as fresh:
    accepted, _ = server.accept()
    fresh.sendall(b'B')
    listener = accepted.recv(1) == b'B'
lines = Path('/root/active.log').read_text().splitlines()
consistent = len(lines) == n//16 and all(line == '%d %d' % (i, i*(i+1)*(i+2)//3) for line,i in zip(lines,range(16,n+1,16)))
(root/'tmp').write_text(json.dumps(dict(pid=os.getpid(), initial=boot, boot=now,
    connected=connected, listener=listener, consistent=consistent, count=n, total=acc,
    sample=os.urandom(16).hex())))
(root/'tmp').rename(root/'done')
'''


def wait_file(t, env, filename):
    r=t.live_exec(env, 'i=0; while [ ! -s /dev/shm/busy/'+filename+' ]; do '
        'i=$((i+1)); if [ "$i" -ge 150 ]; then cat /tmp/busy.err >&2; exit 1; fi; '
        'sleep 0.1; done; cat /dev/shm/busy/'+filename, timeout=35)
    return r.stdout.decode().strip()


def check(condition, what):
    if not condition:
        raise AssertionError(what)


def memory(s, suffix):
    return sum(s[k+suffix] for k in ('broker','worker'))


def run(t, cpus, ram, arch='amd64'):
    parent, child = 'active', 'split'
    t.envs.update((parent, child))
    t.children.add(child)
    t.run('create',parent,'restricted','--arch',arch,'--offline','--cpus',cpus,'--ram',ram)
    t.start_foreground(parent)
    t.require_guest_shape(parent,arch,ram)
    t.live_exec(parent, "cat > /tmp/busy.py <<'BUSY_EOF'\n" + WORKLOAD +
        "\nBUSY_EOF\n/usr/bin/python3 /tmp/busy.py </dev/null >/tmp/busy.err 2>&1 &")
    pid=int(wait_file(t,parent,'ready'))
    before=t.run_json('live','status',parent)
    start=time.monotonic()
    result=t.run_json('live','fork',parent,child,timeout=260)
    elapsed=round(1000*(time.monotonic()-start))
    check(result['processState'] and not result.get('guestStopped', False), 'process state missing')
    if os.environ.get('CHRIX_NO_FORK_SECTIONS') == '1':
        check(result['diskBackend'] in ('block-clone','copy'), 'file fallback did not run')
    if os.environ.get('CHRIX_REQUIRE_FORK_SECTIONS') == '1':
        check(result['diskBackend'] in ('section-clone','section-copy'), 'anonymous transfer did not run')
        check(not list((t.home/parent/'hot').glob('fork-*')), 'private fork image was retained')
    after=t.run_json('live','status',parent)
    clone=t.run_json('live','status',child)
    check(before['workerPid']==after['workerPid']!=clone['workerPid'] and clone['restored'], 'wrong worker identities')
    if os.environ.get('CHRIX_REQUIRE_FORK_SECTIONS') == '1':
        check(clone['anonymousFork'], 'no anonymous restore at the child')
    if os.environ.get('CHRIX_REQUIRE_LIVE_STANDBY') == '1':
        check(clone['standby'], 'the intended standby worker was not claimed')
    for name in (parent,child):
        t.live_exec(name,'test ! -e /dev/shm/busy/done && touch /dev/shm/busy/finish')
    a,b=[json.loads(wait_file(t,name,'done')) for name in (parent,child)]
    check(a.pop('sample')!=b.pop('sample'), 'child reused parent random stream')
    check(a['boot']==a['initial']==b['initial']!=b['boot'], 'wrong boot identity')
    check(a['connected'] and not b['connected'] and a['listener'] and b['listener'], 'wrong TCP inheritance')
    for item in (a,b):
        n=item['count']
        check(item['pid']==pid and item['consistent'] and n>512 and item['total']==n*(n+1)*(n+2)//3, 'lost active work or dirty data')
    summary=dict(architecture=arch,cpus=cpus,ramMiB=ram,requestToReadyMs=elapsed,
        brokerReadyMs=result['readyMs'],diskBackend=result['diskBackend'],child=clone,parentBefore=before,parentAfter=after,
        parentIterations=a['count'],childIterations=b['count'],tcpReset=True,listenerRetained=True,entropyDiverged=True)
    for kind in ('PrivateBytes','WorkingSetBytes'):
        summary['delta'+kind]=memory(after,kind)+memory(clone,kind)-memory(before,kind)
    # Exercise COW-on-COW, stop the owner and prove a modified bank cannot boot.
    t.run('live','checkpoint',child,'again',timeout=180)
    t.run('stop',child)
    image=t.home/child/'hot'/'again'/'kernel.bin'
    with corrupt_first_byte(image):
        t.require_restore_rejected(child,'again','damaged')
    t.children.add('again')
    t.envs.add('again')
    restored=t.run_json('live','restore',child,'again','again',timeout=180)
    check(restored['processState'] and json.loads(wait_file(t,'again','done'))['count']==b['count'], 'recursive restore changed state')
    for name in ('again',child):
        t.run('live','drop',name,timeout=120)
        t.children.discard(name)
        t.envs.discard(name)
    return summary


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--cli',required=True,type=Path)
    ap.add_argument('--out',type=Path,required=True)
    add_guest_options(ap)
    opt=ap.parse_args()
    test=LiveTest(opt.cli.resolve())
    try:
        result=run(test,opt.cpus,opt.ram,opt.arch)
        opt.out.parent.mkdir(parents=True,exist_ok=True)
        opt.out.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
        print('PASS',opt.out,result['requestToReadyMs'],'ms',result['deltaWorkingSetBytes'],'working set bytes')
    except Exception:
        for _,_,path in test.procs.values():
            print(path.read_text(errors='replace')[-550:],file=sys.stderr)
        raise
    finally:
        test.cleanup()
