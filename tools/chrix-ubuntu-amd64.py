# SPDX-License-Identifier: GPL-2.0-or-later
"""Build a Chrix native amd64 environment from the full signed Ubuntu cloud root.
The builder never runs a target ELF or extracts rootfs links onto a host filesystem.
"""
import argparse,io,json,lzma,runpy,shutil,subprocess,tarfile,tempfile
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[1];common=runpy.run_path(str(ROOT/'tools/chrix-compat-kit.py'));append=runpy.run_path(str(ROOT/'tools/chrix-initramfs.py'))['append'];sha=common['sha'];need=common['need']

def _norm_tar_path(raw):
    name=raw.lstrip('/')
    while name.startswith('./'):name=name[2:]
    name=name.rstrip('/')
    if name in ('','.'):return ''
    p=PurePosixPath(name)
    need(not p.is_absolute() and '..' not in p.parts,'unsafe archive path: '+raw)
    return p.as_posix()

def _parse_deb_overlay(deb_dir,pins_path):
    debs=sorted(deb_dir.glob('*.deb'))
    need(bool(debs),'--deb-dir contains no .deb files')
    if pins_path:
        pins=json.loads(pins_path.read_text(encoding='utf-8'))
        need(isinstance(pins,dict) and set(pins.keys())=={d.name for d in debs},'deb-pins file set mismatch')
        for d in debs:
            need(sha(d)==pins[d.name].lower(),'deb digest mismatch: '+d.name)
    records=[];replaced=set()
    for d in debs:
        ctrl_files={}
        with subprocess.Popen(['dpkg-deb','--ctrl-tarfile',d],stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout,mode='r|') as tf:
                for m in tf:
                    n=_norm_tar_path(m.name)
                    if m.isfile() and n in ('control','md5sums','conffiles'):
                        ctrl_files[n]=tf.extractfile(m).read()
            need(proc.wait()==0,'dpkg-deb --ctrl-tarfile failed: '+d.name)
        need('control' in ctrl_files,'missing control stanza: '+d.name)
        ctrl_text=ctrl_files['control'].decode('utf-8').strip()
        fields={}
        for line in ctrl_text.splitlines():
            if ': ' in line and not line.startswith((' ','\t')):
                k,v=line.split(': ',1);fields[k]=v.strip()
        pkg=fields.get('Package','');arch=fields.get('Architecture','');ma=fields.get('Multi-Arch','')
        need(bool(pkg) and bool(arch),'invalid control metadata: '+d.name)
        info_key=f'{pkg}:{arch}' if ma=='same' else pkg
        paths=[]
        with subprocess.Popen(['dpkg-deb','--fsys-tarfile',d],stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout,mode='r|') as tf:
                for m in tf:
                    n=_norm_tar_path(m.name)
                    if not n:continue
                    top=PurePosixPath(n).parts[0]
                    need(top not in ('bin','sbin','lib','lib64'),'usr-merge collision in deb: '+n)
                    need(m.isfile() or m.isdir() or m.issym() or m.islnk(),'unsupported tar member type in deb: '+n)
                    if m.islnk():_norm_tar_path(m.linkname)
                    paths.append('/'+n)
                    if not m.isdir():replaced.add(n)
            need(proc.wait()==0,'dpkg-deb --fsys-tarfile failed: '+d.name)
        for ext in ('list','md5sums','conffiles'):
            replaced.add(f'var/lib/dpkg/info/{info_key}.{ext}')
        records.append({'deb':d,'name':d.name,'sha256':sha(d),'pkg':pkg,'arch':arch,'info_key':info_key,'control':ctrl_text,'ctrl_files':ctrl_files,'paths':paths})
    return records,replaced

def _update_dpkg_status(old_bytes,records):
    by_pkg={r['pkg']:r for r in records}
    kept=[]
    for stanza in old_bytes.decode('utf-8').strip().split('\n\n'):
        pkg=''
        for line in stanza.splitlines():
            if line.startswith('Package: '):pkg=line.split(': ',1)[1].strip();break
        if pkg not in by_pkg:kept.append(stanza)
    for r in records:
        lines=r['control'].splitlines()
        out_lines=[]
        inserted=False
        for line in lines:
            out_lines.append(line)
            if not inserted and line.startswith('Package: '):
                out_lines.append('Status: install ok installed');inserted=True
        kept.append('\n'.join(out_lines))
    return ('\n\n'.join(kept)+'\n\n').encode('utf-8')

def _emit_bytes(dest,name,data,mode=0o644):
    ti=tarfile.TarInfo(name);ti.size=len(data);ti.mode=mode;ti.uid=ti.gid=0;ti.uname=ti.gname='root';ti.mtime=0
    dest.addfile(ti,io.BytesIO(data))

def build(a):
    out=a.out.resolve();need(not out.exists(),'new output directory required');out.mkdir(parents=True);cloud=a.cloud.resolve();img=cloud/common['CLOUD'];pin=common['CLOUD_SHA']
    subprocess.run(['gpgv','--keyring','/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg',cloud/'SHA256SUMS.gpg',cloud/'SHA256SUMS'],check=True);need(pin+' *'+img.name in (cloud/'SHA256SUMS').read_text().splitlines() and sha(img)==pin,'Ubuntu digest mismatch');need(subprocess.check_output([a.zig,'version'],text=True).strip()=='0.16.0','expected Zig 0.16.0');
    if a.node:need(sha(a.node)==common['NODE_SHA'],'expected pinned Node Linux x64 tar.xz')
    deb_records,replaced_paths=_parse_deb_overlay(a.deb_dir.resolve(),a.deb_pins.resolve() if a.deb_pins else None) if a.deb_dir else ([],set())
    with tempfile.TemporaryDirectory(prefix='chrix-ubuntu64-') as tmp:
        work=Path(tmp);items=[(p,0o40755,b'') for p in ('dev','proc','sys','lower','data','newroot')];
        for n,source in [
            ('init','native/x64/ubuntu-boot.c'),
            ('agent','native/g3/guest/agent.c'),
            ('supervise','native/g3/guest/distro-init.c'),
            ('service','native/g3/guest/service.c'),
            ('chrix-host','native/g3/guest/chrix-host.c'),
            ('chrix-shm','native/g3/guest/chrix-shm.c'),
            ('chrix-compute','native/g3/guest/chrix-compute.c'),
            ('chrix-wayland-relay','native/g3/guest/wayland-relay.c'),
            ('chrix-audio','native/g3/guest/chrix-audio.c'),
            ('chrix-virgl-relay','native/g3/guest/chrix-virgl-relay.c'),
        ]:
            exe=work/n;subprocess.run([a.zig,'cc','-target','x86_64-linux-musl','-mcpu=baseline','-static','-Os','-s','-Wall','-Wextra','-Werror',ROOT/source,'-o',exe],check=True);items.append((n,0o100755,exe.read_bytes()))
        for name,program in [('chrix-agent','agent'),('chrix-services','service --daemon')]:
            unit=f'[Unit]\nDescription={name} on native amd64\nAfter=local-fs.target\n[Service]\nExecStart=/usr/local/lib/chrix/{program}\nEnvironment=PATH=/opt/chrix-node/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin\nRestart=on-failure\nTimeoutStopSec=8s\n[Install]\nWantedBy=multi-user.target\n';items.append((name+'.service',0o100644,unit.encode()))
        guest=ROOT/'native/g3/guest'
        items.append(('chrix-wayland.service',0o100644,(guest/'chrix-wayland.service').read_bytes()))
        items.append(('chrix-audio.service',0o100644,(guest/'chrix-audio.service').read_bytes()))
        items.append(('chrix-audio-init.sh',0o100755,(guest/'chrix-audio-init.sh').read_bytes()))
        items.append(('wayland-xterm',0o100755,(guest/'wayland-xterm.sh').read_bytes()))
        items.append(('serial-console.conf',0o100644,b'[Unit]\n# This machine exposes hvc0, not a Linux virtual video console.\nConditionPathExists=/sys/class/vtconsole/vtcon0\n'));(out/'native.cpio').write_bytes(append(b'',items));
        if a.job:(out/'job.cpio').write_bytes(append((out/'native.cpio').read_bytes(),[('job',0o100644,a.job.read_bytes())]));
        # mksquashfs receives regular tar streams only, preserving the complete original
        # Unix ownership, mode bits, links and package DB. squashfs-tools may
        # omit system POSIX ACL keys; do not claim a byte-for-byte disk image.
        args=['mksquashfs','-',str(out/'ubuntu-amd64.squashfs'),'-tar','-ignore-zeros','-numeric-owner','-noappend','-no-progress','-processors','4','-comp','zstd','-mkfs-time','0'];
        if a.reuse_root:
            need(a.root_pin and sha(a.reuse_root)==a.root_pin,'unexpected existing root digest');shutil.copyfile(a.reuse_root,out/'ubuntu-amd64.squashfs')
        else:
            with subprocess.Popen(args,stdin=subprocess.PIPE) as proc:
                if not deb_records:
                    with lzma.open(img,'rb') as f:shutil.copyfileobj(f,proc.stdin)
                    if a.node:
                        with tarfile.open(a.node,'r|xz') as src,tarfile.open(fileobj=proc.stdin,mode='w|') as dest:
                            for m in src:
                                p=PurePosixPath(m.name);need(not p.is_absolute() and '..' not in p.parts and p.parts[0]==common['NODE_NAME'],'Node archive path');buf=src.extractfile(m) if m.isfile() else None;m.name=str(PurePosixPath('opt/chrix-node',*p.parts[1:]));m.uid=m.gid=0;m.uname=m.gname='root';dest.addfile(m,buf)
                else:
                    seen_dirs=set()
                    with tarfile.open(fileobj=proc.stdin,mode='w|',format=tarfile.PAX_FORMAT) as dest:
                        with tarfile.open(img,'r|xz') as src:
                            for m in src:
                                n=_norm_tar_path(m.name)
                                if not n:continue
                                if m.isdir():seen_dirs.add(n)
                                if n=='var/lib/dpkg/status' and m.isfile():
                                    updated=_update_dpkg_status(src.extractfile(m).read(),deb_records)
                                    _emit_bytes(dest,n,updated,mode=m.mode);continue
                                if not m.isdir() and n in replaced_paths:continue
                                buf=src.extractfile(m) if m.isfile() else None
                                m.name=n
                                if m.islnk():m.linkname=_norm_tar_path(m.linkname)
                                dest.addfile(m,buf)
                        for r in deb_records:
                            with subprocess.Popen(['dpkg-deb','--fsys-tarfile',r['deb']],stdout=subprocess.PIPE) as dp:
                                with tarfile.open(fileobj=dp.stdout,mode='r|') as src:
                                    for m in src:
                                        n=_norm_tar_path(m.name)
                                        if not n:continue
                                        if m.isdir():
                                            if n in seen_dirs:continue
                                            seen_dirs.add(n)
                                        buf=src.extractfile(m) if m.isfile() else None
                                        m.name=n;m.uid=m.gid=0;m.uname=m.gname='root'
                                        if m.islnk():m.linkname=_norm_tar_path(m.linkname)
                                        dest.addfile(m,buf)
                                need(dp.wait()==0,'dpkg-deb stream failed: '+r['name'])
                            key=r['info_key']
                            _emit_bytes(dest,f'var/lib/dpkg/info/{key}.list',('/.\n'+'\n'.join(r['paths'])+'\n').encode('utf-8'))
                            if 'md5sums' in r['ctrl_files']:_emit_bytes(dest,f'var/lib/dpkg/info/{key}.md5sums',r['ctrl_files']['md5sums'])
                            if 'conffiles' in r['ctrl_files']:_emit_bytes(dest,f'var/lib/dpkg/info/{key}.conffiles',r['ctrl_files']['conffiles'])
                        if a.node:
                            with tarfile.open(a.node,'r|xz') as src:
                                for m in src:
                                    p=PurePosixPath(m.name);need(not p.is_absolute() and '..' not in p.parts and p.parts[0]==common['NODE_NAME'],'Node archive path');buf=src.extractfile(m) if m.isfile() else None;m.name=str(PurePosixPath('opt/chrix-node',*p.parts[1:]));m.uid=m.gid=0;m.uname=m.gname='root';dest.addfile(m,buf)
                proc.stdin.close();need(proc.wait()==0,'mksquashfs failed')
        blank=out/'blank.ext4';
        with blank.open('xb') as f:f.truncate(256<<20)
        subprocess.run(['mke2fs','-q','-F','-t','ext4','-L','chrix-g1-rw','-m','0','-E','lazy_itable_init=0,nodiscard',blank],check=True)
    m={'Version':1,'Architecture':'amd64','Initrd':'native.cpio','Root':'ubuntu-amd64.squashfs','Blank':'blank.ext4','WaylandRelay':True,'AudioRelay':True,'VirglRelay':True}
    for k in ('Root','Initrd','Blank'):m[k+'Sha']=sha(out/m[k]);
    if deb_records:m['OverlayDebs']={r['name']:r['sha256'] for r in deb_records}
    (out/'manifest.json').write_text(json.dumps(m,indent=2)+'\n');print('Chrix native amd64 assets:',sha(out/'manifest.json'),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True);p.add_argument('--cloud',type=Path,required=True);p.add_argument('--node',type=Path);p.add_argument('--deb-dir',type=Path,help='optional directory of signed Ubuntu .deb overlays streamed into the squashfs');p.add_argument('--deb-pins',type=Path,help='optional JSON map of filename->sha256 for --deb-dir');p.add_argument('--job',type=Path);p.add_argument('--reuse-root',type=Path,help='reuse a previously built root when changing only the bootstrap');p.add_argument('--root-pin');p.add_argument('--zig',default='zig');build(p.parse_args())
