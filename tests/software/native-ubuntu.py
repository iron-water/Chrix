# SPDX-License-Identifier: GPL-2.0-or-later
"""Boot a fresh offline native Ubuntu amd64 disk pair. A zero worker status alone never passes."""
import argparse,hashlib,json,os,re,shutil,subprocess,tempfile,time,threading
from pathlib import Path

RAM_DEFAULT_MIB=768;RAM_MIN_MIB=128;RAM_MAX_MIB=8192;RAM_STEP_MIB=128
STRESS_CHUNK_MIB=64;STRESS_RESERVE_MIB=256;STRESS_CAP_MIB=5120;STRESS_CAPACITY_EXIT=41
STRESS_MARKERS=('MEM-STRESS-CAPACITY-OK','MEM-STRESS-NODE-PASS','MEM-STRESS-TSC-PASS','MEM-STRESS-PASS')
STRESS_FAILURES=('MEM-STRESS-CAPACITY-BAD','MEM-STRESS-NODE-FAIL','MEM-STRESS-NODE-MISSING','MEM-STRESS-NODE-INSUFFICIENT','MEM-STRESS-TSC-FAIL','MEM-STRESS-TSC-MISSING')

def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def isolated_exit(lines):
    # Key order varies by broker version. Reject duplicated fields and privileges.
    rows=[line.split()[1:] for line in lines if line.startswith('[broker] ')]
    if len(rows)!=1:return False
    fields={}
    for token in rows[0]:
        key,sep,val=token.partition('=')
        if not sep:continue
        if key in fields:return False
        fields[key]=val
    required={'appContainer':'true','capabilities':'0','jobLimit':'1','exit':'0'}
    return fields.get('workerElevated','false').lower()=='false' and all(fields.get(k)==v for k,v in required.items())

def ram_mib_value(value):
    try:v=int(value)
    except (TypeError,ValueError):raise argparse.ArgumentTypeError(f'--ram-mib must be an integer MiB value, got {value!r}')
    if not RAM_MIN_MIB<=v<=RAM_MAX_MIB or v%RAM_STEP_MIB:
        raise argparse.ArgumentTypeError(f'--ram-mib must be a multiple of {RAM_STEP_MIB} in {RAM_MIN_MIB}..{RAM_MAX_MIB} MiB (W4 targets 1536/4096/8192), got {v}')
    return v

def stress_budget_mib(ram):
    """Anonymous-memory budget handed to the guest stress: 5/8 of guest RAM, 64..5120 MiB."""
    return min(max(ram*5//8,64),STRESS_CAP_MIB)

def share_slot(path):
    """9P slot name used by Workspace.GrantArgs/ubuntu-boot.c: drive letter or 'host'."""
    anchor=Path(path).anchor
    return anchor[0].lower() if len(anchor)==3 and anchor[0].isalpha() else 'host'

def find_typescript_root(root):
    """Resolve an explicit --typescript-root (tests/agent-ops/scenario_typescript.sh layout).

    Only the given directory is inspected; a missing tsc is an error, never a silent skip.
    """
    root=Path(root).resolve()
    if not root.is_dir():raise ValueError(f'--typescript-root is not a directory: {root}')
    tsc=next((p for p in (root/'tsc',root/'bin/tsc',root/'typescript/bin/tsc',root/'lib/tsc.js',root/'typescript/lib/tsc.js',root/'node_modules/typescript/bin/tsc',root/'node_modules/.bin/tsc') if p.is_file()),None)
    if tsc is None:raise ValueError(f'--typescript-root has no tsc entry: {root}')
    node=next((p for p in (root/'node',root/'bin/node') if p.is_file()),None)
    pkg=tsc.parent
    while not (pkg/'package.json').is_file() and pkg!=root:pkg=pkg.parent
    copies=[pkg.relative_to(root).as_posix()] if pkg!=root else [p.name for p in sorted(root.iterdir()) if p.name!='node']
    if (root/'node_modules/@typescript').is_dir() and 'node_modules/@typescript' not in copies:copies.append('node_modules/@typescript')
    return {'root':root,'tsc':tsc,'tscRel':tsc.relative_to(root).as_posix(),'node':node,'copies':copies}

def newc_cpio(entries):
    """Minimal SVR4 newc cpio archive (same layout as tools/chrix-initramfs.py append)."""
    data=bytearray()
    for ino,(name,mode,payload) in enumerate([*entries,('TRAILER!!!',0,b'')],1):
        n=name.encode()+b'\0';fields=(ino,mode,0,0,1,0,len(payload),0,0,0,0,len(n),0)
        data+=b'070701'+b''.join(f'{v:08x}'.encode() for v in fields)+n;data+=bytes(-len(data)%4)+payload;data+=bytes(-len(data)%4)
    return bytes(data+bytes(-len(data)%512))

def strip_cpio_entries(base,names):
    """Drop the named entries from one or more concatenated newc archives."""
    if base[:6] not in (b'070701',b'070702'):raise ValueError('not a newc cpio archive')
    out=bytearray();pos=0;size=len(base)
    while pos+110<=size:
        if base[pos:pos+6] not in (b'070701',b'070702'):
            # Concatenated archives are NUL padded; resume at the next header or stop.
            nxt=[i for i in (base.find(b'070701',pos),base.find(b'070702',pos)) if i>=0]
            if not nxt:break
            pos=min(nxt);continue
        fields=[int(base[pos+6+i*8:pos+14+i*8],16) for i in range(13)]
        filesize=fields[6];namesize=fields[11]
        name=base[pos+110:pos+110+namesize].rstrip(b'\0').decode('ascii','replace')
        data_start=(pos+110+namesize+3)&~3;end=(data_start+filesize+3)&~3
        if name=='TRAILER!!!':pos=end;continue
        if name not in names:out+=base[pos:end]
        pos=end
    return bytes(out)

def build_job_cpio(base,job):
    """Append one job entry to a base initrd; any existing job entry is dropped first."""
    out=strip_cpio_entries(base,{'job'})+newc_cpio([('job',0o100755,job)])
    return out+bytes(-len(out)%512)

_STRESS_JS=r"""'use strict';
// W4 user-side anonymous memory stress: chunked allocation, page-by-page tags, spot verification.
const fs = require('node:fs');
const MiB = 1024 * 1024;
const PAGE = 4096;
const desiredMiB = Number(process.argv[2] || 0) | 0;
const chunkMiB = Math.max(1, Number(process.argv[3] || 64) | 0);
const reserveMiB = Math.max(0, Number(process.argv[4] || 0) | 0);
function meminfo() {
  const out = {};
  let text = '';
  try { text = fs.readFileSync('/proc/meminfo', 'utf8'); } catch { return out; }
  for (const line of text.split('\n')) {
    const m = /^([A-Za-z0-9_()]+):\s+(\d+)\s+kB/.exec(line);
    if (m) out[m[1]] = Number(m[2]);
  }
  return out;
}
function tag(chunk, page) {
  const a = (Math.imul(chunk + 1, 0x9e3779b1) ^ Math.imul(page + 1, 0x85ebca6b) ^ 0x5bd1e995) >>> 0;
  const b = Math.imul(a ^ 0xc2b2ae35, 0x27d4eb2f) >>> 0;
  return [a, b];
}
const boot = meminfo();
const availableMiB = Math.floor((boot.MemAvailable ?? boot.MemFree ?? 0) / 1024);
const capMiB = Math.max(0, availableMiB - reserveMiB);
const budgetMiB = Math.min(desiredMiB, capMiB);
console.log(`MEM-STRESS-NODE-BEGIN desired_mib=${desiredMiB} budget_mib=${budgetMiB} cap_mib=${capMiB} chunk_mib=${chunkMiB} memtotal_kb=${boot.MemTotal ?? -1} memavailable_kb=${boot.MemAvailable ?? -1}`);
if (budgetMiB < 64) { console.log('MEM-STRESS-NODE-INSUFFICIENT'); process.exit(2); }
const chunkBytes = chunkMiB * MiB;
const totalBytes = budgetMiB * MiB;
const chunks = [];
let allocated = 0;
let pages = 0;
const started = process.hrtime.bigint();
while (allocated < totalBytes) {
  const size = Math.min(chunkBytes, totalBytes - allocated);
  const buf = Buffer.allocUnsafeSlow(size);
  const chunk = chunks.length;
  for (let off = 0, page = 0; off < size; off += PAGE, page++) {
    const [a, b] = tag(chunk, page);
    buf.writeUInt32LE(a, off);
    buf.writeUInt32LE(b, off + 4);
    buf.writeUInt32LE(a, off + PAGE - 8);
    buf.writeUInt32LE(b, off + PAGE - 4);
  }
  chunks.push(buf);
  allocated += size;
  pages += Math.ceil(size / PAGE);
}
const filledMs = Number(process.hrtime.bigint() - started) / 1e6;
const filled = meminfo();
console.log(`MEM-STRESS-NODE-FILLED allocated_mib=${Math.floor(allocated / MiB)} chunks=${chunks.length} pages=${pages} ms=${Math.round(filledMs)} memavailable_kb=${filled.MemAvailable ?? -1} memfree_kb=${filled.MemFree ?? -1}`);
try { console.log('MEMINFO-BEGIN phase=node-filled'); console.log(fs.readFileSync('/proc/meminfo', 'utf8').trimEnd()); console.log('MEMINFO-END phase=node-filled'); } catch {}
let checked = 0;
let bad = 0;
function verify(chunk, page) {
  const buf = chunks[chunk];
  const off = page * PAGE;
  if (!buf || off + 8 > buf.length) { bad++; return; }
  const [a, b] = tag(chunk, page);
  checked++;
  if (buf.readUInt32LE(off) !== a || buf.readUInt32LE(off + 4) !== b) bad++;
  if (buf.readUInt32LE(off + PAGE - 8) !== a || buf.readUInt32LE(off + PAGE - 4) !== b) bad++;
}
for (let c = 0; c < chunks.length; c++) {
  const count = Math.ceil(chunks[c].length / PAGE);
  verify(c, 0);
  verify(c, count - 1);
  const stride = Math.max(1, Math.floor(count / 97));
  for (let p = stride; p < count - 1; p += stride) verify(c, p);
}
const verifyMs = Number(process.hrtime.bigint() - started) / 1e6 - filledMs;
console.log(`MEM-STRESS-NODE-VERIFY checked=${checked} bad=${bad} ms=${Math.round(verifyMs)}`);
if (bad !== 0) { console.log('MEM-STRESS-NODE-FAIL reason=verify'); process.exit(1); }
chunks.length = 0;
const after = meminfo();
console.log(`MEM-STRESS-NODE-PASS allocated_mib=${Math.floor(allocated / MiB)} pages=${pages} checked=${checked} ms=${Math.round(filledMs + verifyMs)} memavailable_kb=${after.MemAvailable ?? -1}`);
process.exitCode = 0;
"""

_TSC_TSCONFIG='''{
  "compilerOptions": {
    "strict": true,
    "target": "ES2022",
    "module": "ESNext",
    "moduleResolution": "Bundler",
    "noEmit": true,
    "skipLibCheck": true
  },
  "include": ["src/**/*.ts"]
}'''

_TSC_MODEL='''export interface Item { id: number; name: string; }
export class Registry<T extends Item> {
  readonly items = new Map<number, T>();
  add(item: T): T { this.items.set(item.id, item); return item; }
  names(): string[] { return [...this.items.values()].map(item => item.name).sort(); }
}'''

_TSC_MAIN='''import { Registry, type Item } from './model';
interface Task extends Item { done: boolean; }
const registry = new Registry<Task>();
registry.add({ id: 1, name: 'alpha', done: false });
registry.add({ id: 2, name: 'beta', done: true });
const names: string[] = registry.names();
if (names.join(',') !== 'alpha,beta') throw new Error('bad registry');
console.log(names.length);'''

_STRESS_JOB=r"""#!/bin/sh
# W4 user-side RAM capacity + anonymous memory stress job (generated by tests/software/native-ubuntu.py).
set -u
EXPECTED_MIB=__EXPECTED_MIB__
STRESS_MIB=__STRESS_MIB__
CHUNK_MIB=__CHUNK_MIB__
RESERVE_MIB=__RESERVE_MIB__
SHARE_MNT='__SHARE_MNT__'
TSC_ENTRY='__TSC_ENTRY__'
export PATH=/opt/chrix-node/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
meminfo_begin() { printf 'MEMINFO-BEGIN phase=%s\n' "$1"; cat /proc/meminfo; printf 'MEMINFO-END phase=%s\n' "$1"; }
# 1) Capacity fast exit: a wrong RAM size leaves before any load, so a mismatch never waits on stress.
memtotal_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
expected_kb=$((EXPECTED_MIB * 1024))
slack_kb=$((expected_kb / 5))
[ "$slack_kb" -le 524288 ] || slack_kb=524288
if [ -z "$memtotal_kb" ] || [ "$memtotal_kb" -gt "$expected_kb" ] || [ "$memtotal_kb" -lt $((expected_kb - slack_kb)) ]; then
  printf 'MEM-STRESS-CAPACITY-BAD expected_mib=%s memtotal_kb=%s\n' "$EXPECTED_MIB" "${memtotal_kb:-missing}"
  exit __CAPACITY_EXIT__
fi
printf 'MEM-STRESS-CAPACITY-OK expected_mib=%s memtotal_kb=%s\n' "$EXPECTED_MIB" "$memtotal_kb"
meminfo_begin boot
# 2) Node.js anonymous memory: chunked allocation, page-by-page tags, deterministic spot check.
NODE=
if [ -x /opt/chrix-node/bin/node ]; then NODE=/opt/chrix-node/bin/node
elif [ -f "$SHARE_MNT/node" ]; then cp "$SHARE_MNT/node" /tmp/chrix-node && chmod 755 /tmp/chrix-node && NODE=/tmp/chrix-node
fi
if [ -z "$NODE" ]; then printf 'MEM-STRESS-NODE-MISSING\n'; exit 42; fi
cat > /tmp/chrix-mem-stress.cjs <<'MEMSTRESSJS'
__STRESS_JS__
MEMSTRESSJS
"$NODE" /tmp/chrix-mem-stress.cjs "$STRESS_MIB" "$CHUNK_MIB" "$RESERVE_MIB" || { printf 'MEM-STRESS-NODE-FAIL\n'; exit 42; }
meminfo_begin after-node
# 3) Real tsc from the explicit --typescript-root, copied off the read-only noexec 9P share.
rm -rf /tmp/chrix-tsc /tmp/chrix-tsc-project
mkdir -p /tmp/chrix-tsc
for rel in __TSC_COPIES__; do
  if [ ! -e "$SHARE_MNT/$rel" ]; then printf 'MEM-STRESS-TSC-MISSING rel=%s\n' "$rel"; exit 43; fi
  mkdir -p "/tmp/chrix-tsc/$(dirname "$rel")"
  cp -R "$SHARE_MNT/$rel" "/tmp/chrix-tsc/$rel" || { printf 'MEM-STRESS-TSC-FAIL stage=copy rel=%s\n' "$rel"; exit 43; }
done
[ -f "/tmp/chrix-tsc/$TSC_ENTRY" ] || { printf 'MEM-STRESS-TSC-MISSING entry=%s\n' "$TSC_ENTRY"; exit 43; }
find /tmp/chrix-tsc -type f -name tsc -exec chmod 755 {} + 2>/dev/null || :
mkdir -p /tmp/chrix-tsc-project/src
cat > /tmp/chrix-tsc-project/tsconfig.json <<'TSJSON'
__TSC_TSCONFIG__
TSJSON
cat > /tmp/chrix-tsc-project/src/model.ts <<'TSMODEL'
__TSC_MODEL__
TSMODEL
cat > /tmp/chrix-tsc-project/src/main.ts <<'TSMAIN'
__TSC_MAIN__
TSMAIN
TSC_VERSION=$("$NODE" "/tmp/chrix-tsc/$TSC_ENTRY" --version 2>&1) || { printf 'MEM-STRESS-TSC-FAIL stage=version\n'; exit 43; }
TSC_VERSION=$(printf '%s\n' "$TSC_VERSION" | head -n 1)
"$NODE" "/tmp/chrix-tsc/$TSC_ENTRY" -p /tmp/chrix-tsc-project --pretty false --noEmit >/tmp/chrix-tsc.log 2>&1 || { printf 'MEM-STRESS-TSC-FAIL stage=compile\n'; cat /tmp/chrix-tsc.log; exit 43; }
printf 'MEM-STRESS-TSC-PASS version=%s\n' "$TSC_VERSION"
meminfo_begin final
printf 'MEM-STRESS-PASS expected_mib=%s stress_mib=%s\n' "$EXPECTED_MIB" "$STRESS_MIB"
exit 0
"""

def stress_job_script(expected_mib,stress_mib,chunk_mib,reserve_mib,share_mnt,tsc_entry,copies):
    """Render the W4 guest job: capacity fast exit, Node.js memory stress, real tsc, meminfo."""
    quoted=' '.join("'"+c.replace("'","'\\''")+"'" for c in copies)
    values={'__EXPECTED_MIB__':str(expected_mib),'__STRESS_MIB__':str(stress_mib),'__CHUNK_MIB__':str(chunk_mib),'__RESERVE_MIB__':str(reserve_mib),
            '__SHARE_MNT__':share_mnt,'__TSC_ENTRY__':tsc_entry,'__CAPACITY_EXIT__':str(STRESS_CAPACITY_EXIT),'__STRESS_JS__':_STRESS_JS.strip('\n'),
            '__TSC_COPIES__':quoted,'__TSC_TSCONFIG__':_TSC_TSCONFIG,'__TSC_MODEL__':_TSC_MODEL,'__TSC_MAIN__':_TSC_MAIN}
    script=_STRESS_JOB
    for key,value in values.items():script=script.replace(key,value)
    return script

def parse_kv(line):
    out={}
    for token in line.split()[1:]:
        key,sep,value=token.partition('=')
        if sep:out[key]=value
    return out

def parse_meminfo_blocks(lines):
    blocks={};phase=None;current={}
    for line in lines:
        if line.startswith('MEMINFO-BEGIN '):
            phase=parse_kv(line).get('phase','unknown');current={}
        elif line.startswith('MEMINFO-END '):
            if phase is not None:blocks[phase]=current
            phase=None
        elif phase is not None:
            m=re.match(r'^([A-Za-z0-9_()]+):\s+(\d+)\s+kB\s*$',line)
            if m:current[m.group(1)]=int(m.group(2))
    return blocks

def capacity_bounds(expected_mib):
    """Guest MemTotal must sit in [expected - min(20%, 512 MiB), expected] kB."""
    expected_kb=expected_mib*1024;slack=min(expected_kb//5,524288)
    return expected_kb-slack,expected_kb

def evaluate_stress(lines,meta):
    """Judge the W4 job output: markers, ordering, capacity arithmetic and meminfo evidence."""
    values={};seq=[]
    for line in lines:
        if not line.startswith('MEM-STRESS-'):continue
        head=line.split()[0]
        values[head]=parse_kv(line);seq.append(head)
    meminfo=parse_meminfo_blocks(lines);expected=meta['expectedMiB'];low,high=capacity_bounds(expected)
    total_kb=meminfo.get('boot',{}).get('MemTotal')
    capacity_ok=total_kb is not None and low<=total_kb<=high and values.get('MEM-STRESS-CAPACITY-OK',{}).get('memtotal_kb')==str(total_kb)
    ok=all(name in values for name in STRESS_MARKERS)
    ok=ok and not any(name in values for name in STRESS_FAILURES)
    ok=ok and values.get('MEM-STRESS-CAPACITY-OK',{}).get('expected_mib')==str(expected)
    ok=ok and values.get('MEM-STRESS-PASS',{}).get('expected_mib')==str(expected)
    ok=ok and capacity_ok
    chain=('MEM-STRESS-CAPACITY-OK','MEM-STRESS-NODE-BEGIN','MEM-STRESS-NODE-PASS','MEM-STRESS-TSC-PASS','MEM-STRESS-PASS')
    ok=ok and all(name in seq for name in chain) and all(seq.index(a)<seq.index(b) for a,b in zip(chain,chain[1:]))
    verify=values.get('MEM-STRESS-NODE-VERIFY',{})
    ok=ok and verify.get('bad')=='0' and int(verify.get('checked','0'))>0
    ok=ok and int(values.get('MEM-STRESS-NODE-PASS',{}).get('allocated_mib','0'))>=64
    exit_line=next((line for line in lines if line.startswith('CHRIX-AMD64-JOB-EXIT=')),None)
    job_exit=int(exit_line.split('=',1)[1]) if exit_line else None
    ok=ok and job_exit==0
    tsc_line=next((line for line in lines if line.startswith('MEM-STRESS-TSC-PASS')),None)
    tsc_version=tsc_line.split('version=',1)[1].strip() if tsc_line and 'version=' in tsc_line else None
    report={'passed':bool(ok),'expectedMiB':expected,'stressMiB':meta['stressMiB'],'chunkMiB':meta['chunkMiB'],'reserveMiB':meta['reserveMiB'],
            'shareSlot':meta['shareSlot'],'typescriptRoot':meta['typescriptRoot'],'typescriptEntry':meta['typescriptEntry'],'typescriptCopies':meta['typescriptCopies'],
            'typescriptNode':meta.get('typescriptNode'),'jobSha256':meta['jobSha256'],'jobExit':job_exit,
            'capacity':{'ok':bool(capacity_ok),'expectedMiB':expected,'memTotalKb':total_kb,'boundsKb':[low,high],'reported':values.get('MEM-STRESS-CAPACITY-OK') or values.get('MEM-STRESS-CAPACITY-BAD')},
            'meminfo':meminfo,
            'node':{'begin':values.get('MEM-STRESS-NODE-BEGIN'),'filled':values.get('MEM-STRESS-NODE-FILLED'),'verify':values.get('MEM-STRESS-NODE-VERIFY'),'pass':values.get('MEM-STRESS-NODE-PASS'),'failed':[name for name in STRESS_FAILURES if name.startswith('MEM-STRESS-NODE') and name in values]},
            'tsc':{'version':tsc_version,'pass':tsc_line,'failed':[name for name in STRESS_FAILURES if name.startswith('MEM-STRESS-TSC') and name in values]},
            'markers':seq}
    return report

def main(a):
    assets=a.assets.resolve();m=json.loads((assets/'manifest.json').read_bytes());bundle=a.cli.resolve().parent
    if a.memory_stress:
        if a.locked or a.node:raise ValueError('--memory-stress boots its own W4 job; it cannot be combined with --locked or --node')
        if a.typescript_root is None:raise ValueError('--memory-stress requires an explicit --typescript-root (tests/agent-ops/run.py style; no default is assumed)')
    elif a.typescript_root is not None:
        raise ValueError('--typescript-root is only used with --memory-stress')
    if a.bundle_pin:
        import sys;sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'storage-refs'));import guest_session as gs
        gs.verify_package(bundle,a.bundle_pin);gs.need(a.runtime.resolve()==bundle/'worker','qualification must use the actual packaged worker')
    if a.asset_pin and sha(assets/'manifest.json')!=a.asset_pin:raise ValueError('asset digest')
    if not(m['Architecture']=='amd64' and sha(assets/m['Root'])==m['RootSha'] and sha(assets/m['Blank'])==m['BlankSha']):raise ValueError('wrong native amd64 root or blank upper')
    ts=None
    if a.memory_stress:
        ts=find_typescript_root(a.typescript_root)
        if a.image is None and sha(assets/m['Initrd'])!=m['InitrdSha']:raise ValueError('wrong native amd64 initrd')
    a.out.mkdir(parents=True,exist_ok=True);d=Path(tempfile.mkdtemp(dir=a.out.resolve(),prefix='native-'));print('Evidence:',d,flush=True);rw=d/'overlay.ext4';shutil.copyfile(assets/m['Blank'],rw)
    stress=None;slot=None
    if a.memory_stress:
        slot=share_slot(ts['root'])
        job=stress_job_script(a.ram_mib,stress_budget_mib(a.ram_mib),STRESS_CHUNK_MIB,STRESS_RESERVE_MIB,'/mnt/'+slot,ts['tscRel'],ts['copies']).encode('utf-8')
        cpio=d/'memory-stress.cpio';cpio.write_bytes(build_job_cpio((a.image.resolve() if a.image else assets/m['Initrd']).read_bytes(),job))
        stress={'expectedMiB':a.ram_mib,'stressMiB':stress_budget_mib(a.ram_mib),'chunkMiB':STRESS_CHUNK_MIB,'reserveMiB':STRESS_RESERVE_MIB,'shareSlot':slot,
                'typescriptRoot':str(ts['root']),'typescriptEntry':ts['tscRel'],'typescriptCopies':ts['copies'],'typescriptNode':None if ts['node'] is None else str(ts['node']),
                'jobSha256':hashlib.sha256(job).hexdigest()}
    else:
        cpio=a.image.resolve() if a.image else assets/'job.cpio'
    t=time.monotonic();log=d/'boot.log'
    cmdline='console=hvc0 rdinit=/init'+(' chrix.x64-decode=1' if a.diagnose else '')
    if a.execution_stats:cmdline+=' chrix.x64-stats=1'
    if a.memory_stress:cmdline+=' chrix.share=ro:'+slot
    cmd=[a.cli.resolve(),'boot',cpio,sha(cpio),cmdline,str(a.ram_mib),a.mode,'--arch','amd64','--lower',assets/m['Root'],m['RootSha'],'--upper',rw,'--offline','--timeout',str(a.seconds)]
    if a.memory_stress:cmd.extend(['--share-ro',str(ts['root'])])
    cmd.extend(['--cpus',str(a.cpus)])
    env={**os.environ,'CHRIX_HOME':str(d/'home'),'CHRIX_RUNTIME':str(a.runtime.resolve())}
    stamps={}
    with log.open('xb') as f,subprocess.Popen(cmd,cwd=d,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW) as r:
        def record():
            for row in r.stdout:
                now=time.monotonic();f.write(row);f.flush();s=row.strip()
                if s in (b'NPM-BEGIN',b'NPM-END',b'LOCKED-NPM-BEGIN',b'LOCKED-NPM-END'):stamps[s.decode()]=now
        reader=threading.Thread(target=record);reader.start()
        try:r.wait(a.seconds+35)
        except subprocess.TimeoutExpired:r.terminate();r.wait(15)
        finally:reader.join(20)
    raw=log.read_bytes().replace(b'\r',b'');req=['UBUNTU:ubuntu:26.04:amd64','apple 3','pear 9','PKG:libc6:amd64','NATIVE-UBUNTU-TOOLS-PASS','CHRIX-AMD64-JOB-EXIT=37']
    if a.node:req+=['ENGINE:linux:x64:v26.14.0','NATIVE-NODE-NPM=42']
    if a.locked:req=['LOCKED-NPM-BEGIN','LOCKED-NPM-END','CHRIX-REGISTRY-SMOKE=42','LOCKED-NATIVE-SOFTWARE-PASS','CHRIX-AMD64-JOB-EXIT=37']
    if a.memory_stress:req=list(STRESS_MARKERS)+['CHRIX-AMD64-JOB-EXIT=0']
    dd=re.findall(rb'^\[devices\] (.+)$',raw,re.M);devices=json.loads(dd[0]) if len(dd)==1 else {};lines=raw.decode(errors='replace').splitlines()
    def present(name):return name in lines or (a.memory_stress and any(line.startswith(name+' ') for line in lines))
    ok=r.returncode==0 and devices.get('rc')==0 and devices.get('machine')==62 and devices.get('mode')==a.mode and (a.mode!='jit' or devices.get('compiled',0)>0) and devices.get('hostMath') and devices.get('mathSteps',0)>0 and all(present(s) for s in req) and b'unhandled trap' not in raw and isolated_exit(lines)
    stress_report=None
    if a.memory_stress:
        stress_report=evaluate_stress(lines,stress);ok=ok and stress_report['passed']
    if a.bundle_pin:gs.verify_package(bundle,a.bundle_pin)
    begin='LOCKED-NPM-BEGIN' if a.locked else 'NPM-BEGIN';end=begin.replace('BEGIN','END');install=round(stamps[end]-stamps[begin],3) if begin in stamps and end in stamps else None
    telemetry=None; errors=[]
    if a.execution_stats:
        import sys
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'perf-matrix'))
        from telemetry import parse_chrix_telemetry,validate_telemetry
        telemetry=parse_chrix_telemetry(raw.decode(errors='replace'))
        errors=validate_telemetry(telemetry)
        if 'exitReasonCounts' not in (telemetry.get('execution') or {}):errors.append('missing_exit_counts')
        ok=ok and not errors and devices.get('cpus')==a.cpus
    (d/'report.json').write_text(json.dumps(dict(passed=bool(ok),cpus=a.cpus,ramMiB=a.ram_mib,telemetry=telemetry,telemetryErrors=errors,bundleSha256=a.bundle_pin,sha256={p.name:sha(p) for p in (cpio,assets/'manifest.json',a.runtime/'chrix-device-shim.dll',a.runtime.parent/'x64/chrix-kernel.dll',log)},requested=req,installHostSeconds=install,elapsedSec=round(time.monotonic()-t,2),workerExit=r.returncode,devices=devices,memoryStress=stress_report),indent=2)+'\n');print('\n'.join(line[:440] for line in lines[-16:]));print('install seconds',install,'telemetry errors',errors);return int(not ok)

def parser():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cli','runtime','assets','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--execution-stats',action='store_true');p.add_argument('--cpus',type=int,choices=range(1,9),default=1)
    p.add_argument('--bundle-pin');p.add_argument('--asset-pin');p.add_argument('--image',type=Path);p.add_argument('--mode',choices=('interp','jit'),default='interp');p.add_argument('--diagnose',action='store_true');p.add_argument('--node',action='store_true');p.add_argument('--locked',action='store_true');p.add_argument('--seconds',type=int,default=600)
    p.add_argument('--ram-mib',type=ram_mib_value,default=RAM_DEFAULT_MIB,help=f'guest RAM in MiB handed to chrix boot (multiple of {RAM_STEP_MIB} in {RAM_MIN_MIB}..{RAM_MAX_MIB}; W4 targets 1536/4096/8192; default {RAM_DEFAULT_MIB})')
    p.add_argument('--memory-stress',action='store_true',help='boot a generated W4 job: fast capacity exit, Node.js chunked anonymous-memory fill/spot check, real tsc, /proc/meminfo evidence')
    p.add_argument('--typescript-root',type=Path,help='explicit local root providing tsc for --memory-stress (e.g. .work/core-m1/tsc); no default is assumed')
    return p
if __name__=='__main__':raise SystemExit(main(parser().parse_args()))
