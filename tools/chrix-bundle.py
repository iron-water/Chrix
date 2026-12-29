"""Assemble/verify a LOCAL Windows development bundle, not a release or a source-compliance check."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NET = ROOT / 'native/g3/net'
NATIVE = ('chrix-job.dll', 'worker/chrix-device-shim.dll', 'worker/chrix-kernel.dll',
          'worker/chrix-net.exe', 'x64/chrix-kernel.dll')
ASSETS = {'Initrd': 'virtio.cpio', 'Root': 'ubuntu.squashfs', 'Blank': 'blank-overlay.ext4'}
RECORDS = tuple(f'notices/{arch}/{file}' for arch in ('worker', 'x64')
                for file in ('build-inputs.txt', 'kernel.config'))
RUNTIME_NOTICES = ('LICENSE.TXT', 'THIRD-PARTY-NOTICES.TXT')
PUBLISH = {'chrix.exe': 'product/Chrix.csproj',
           'worker/Chrix.Worker.exe': 'native/g3/managed/Chrix.Worker.csproj'}
# Old inventory-v1 bundles predate the optional Python execution adapter.
# Ship it in new assemblies without invalidating older recorded inventories.
SDK_CORE = ('sdk/js/chrix.mjs', 'sdk/js/README.md', 'sdk/python/chrix.py', 'sdk/python/README.md')
SDK_FILES = (*SDK_CORE, 'sdk/python/agent_exec.py')
REQUIRED = {*NATIVE, *RECORDS, *PUBLISH, *SDK_CORE, 'COPYING', 'notices/upstream.txt', 'notices/go.sum',
            'notices/managed-arm64.txt', 'worker/self-contained-v1', 'assets/manifest.json',
            'notices/network-build.txt', 'notices/components.json',
            *(f'notices/dotnet/{f}' for f in RUNTIME_NOTICES)}


def save(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')


def inventory(root):
    result = {}
    for file in sorted(root.rglob('*')):
        if (file.is_file()
                and file not in (root / 'inventory.json', root / 'inventory.sha256')
                and not (file.parent == root / 'sdk' / 'python' / '__pycache__' and file.suffix == '.pyc')):
            with file.open('rb') as src:
                result[file.relative_to(root).as_posix()] = hashlib.file_digest(src, 'sha256').hexdigest()
    return result


def kernel_descriptor(image):
    # native/g1/kernel/pe.py emits .chrix as the first section at RVA 0x1000 (the shim's ABI).
    pe = int.from_bytes(image[0x3c:0x40], 'little')
    opt = pe + 24
    table = opt + int.from_bytes(image[pe + 20:pe + 22], 'little')
    first = image[table:table + 40]
    if (image[:2] != b'MZ' or image[pe:pe + 6] != b'PE\0\0\x64\x86' or image[opt:opt + 2] != b'\x0b\x02'
            or len(first) != 40 or first[:8] != b'.chrix\0\0'):
        raise ValueError('missing Chrix PE descriptor section')
    size, rva, raw_size, offset = struct.unpack_from('<4I', first, 8)
    desc = image[offset:offset + 136]
    if (rva != 0x1000 or min(size, raw_size) < 136 or offset + raw_size > len(image)
            or desc[:8] != b'CHRXG1\0\0' or struct.unpack_from('<Q', desc, 112)[0] != 0x334d4d494f435258):
        raise ValueError('invalid Chrix guest ABI descriptor')
    return desc


def check_kernel_pair(root, slot, guest_machine):
    records = root / 'notices' / slot
    lines = (records / 'build-inputs.txt').read_text(encoding='ascii').splitlines()
    build = re.fullmatch(r'build=([0-9a-f]{12})', lines[0]) if lines else None
    hashes = {}
    for line in lines[1:]:
        row = re.fullmatch(r'([0-9a-f]{64})  (.+)', line)
        # Builder paths are provenance, not filenames for the verifier to open.
        name = row[2].rsplit('/', 1)[-1] if row else None
        if not row or name in hashes:
            raise ValueError(f'{slot}: invalid or duplicate build-inputs.txt entry: {line}')
        hashes[name] = row[1]
    if not build or hashes.keys() != {'g3-linked.elf', '.config', 'chrix-kernel.dll', 'adapter.o'}:
        raise ValueError(f'{slot}: incomplete or unknown build-inputs.txt format')

    image = (root / slot / 'chrix-kernel.dll').read_bytes()
    desc = kernel_descriptor(image)
    if struct.unpack_from('<II', desc, 128) != (guest_machine, 1):
        raise ValueError(f'{slot}: expected guest machine {guest_machine} and ABI version 1')
    for name, actual in [('chrix-kernel.dll', hashlib.sha256(image).hexdigest()),
                         ('.config', hashlib.sha256((records / 'kernel.config').read_bytes()).hexdigest()),
                         ('g3-linked.elf', desc[48:80].hex())]:
        if hashes[name] != actual:
            raise ValueError(f'{slot}: build-inputs.txt digest mismatch: {name}')
    if not re.search(rb'Linux version [^\x00\n]* #' + build[1].encode('ascii') + rb' ', image):
        raise ValueError(f'{slot}: build-inputs.txt build ID does not match kernel banner')


def check_kernels(root):
    check_kernel_pair(root, 'worker', 183)  # EM_AARCH64; both PE images contain AMD64 host code
    check_kernel_pair(root, 'x64', 62)      # EM_X86_64


def verify(root):
    files = inventory(root)
    inv_raw = (root / 'inventory.json').read_bytes()
    recorded = json.loads(inv_raw)
    if not isinstance(recorded, dict):
        raise ValueError('invalid inventory')
    sha_file = root / 'inventory.sha256'
    if sha_file.is_file() and sha_file.read_text(encoding='ascii').strip() != hashlib.sha256(inv_raw).hexdigest():
        raise ValueError('inventory.sha256 digest mismatch')
    bad = sorted(n for n in files.keys() | recorded.keys() | REQUIRED
                 if n not in files or files[n] != recorded.get(n))
    if bad:
        raise ValueError('missing file or inventory digest mismatch: ' + ', '.join(bad))
    check_kernels(root)
    manifest = json.loads((root / 'assets/manifest.json').read_bytes())
    for key in ASSETS:
        name = manifest[key]
        if (manifest['Version'] != 1 or Path(name).name != name or 'assets/' + name not in files
                or files['assets/' + name] != manifest[key + 'Sha']):
            raise ValueError(f'bad asset name or digest: {key}')
    if any(k.startswith('assets/amd64/') for k in files):
        m=json.loads((root/'assets/amd64/manifest.json').read_bytes())
        if m.get('Version')!=1 or m.get('Architecture')!='amd64' or m.get('ForeignAbis'):raise ValueError('invalid native amd64 manifest')
        for k in ASSETS:
            n=m[k]
            if Path(n).name!=n or files.get('assets/amd64/'+n)!=m[k+'Sha']:raise ValueError('bad amd64 '+k)
    components = json.loads((root / 'notices/components.json').read_bytes())
    if not components['networkModules'] or not all(
            dep['rootNotices'] and all(n.startswith('notices/go/') and n in files for n in dep['rootNotices'])
            for dep in components['networkModules']):
        raise ValueError('missing network module notices')
    return len(files)


def network_inputs(inputs, cache):
    # Inspect the actual helper; only use already available modules, never fetch replacements.
    env = dict(os.environ, GOMODCACHE=str(cache), GOPROXY='off', GOSUMDB='off', GOWORK='off', GOTOOLCHAIN='local')
    def go(*args, cwd):
        return subprocess.check_output(['go', *args], cwd=cwd, env=env, text=True, encoding='utf-8')
    build = go('version', '-m', 'chrix-net.exe', cwd=inputs / 'worker')
    embedded = [line.split()[1:] for line in build.splitlines() if line.startswith('\tdep\t')]
    if (not embedded or any(len(dep) != 3 for dep in embedded) or '\n\t=>\t' in build):
        raise ValueError('missing network helper dependency digests or unsupported module replacements')
    listing = go('list', '-mod=readonly', '-m', '-f', '{{.Path}}\t{{.Version}}\t{{.Sum}}\t{{.Dir}}',
                 *(dep[0] for dep in embedded), cwd=NET)
    cached = {name: (version, digest, directory) for name, version, digest, directory in
              (line.split('\t') for line in listing.splitlines())}
    sources, deps, missing = {}, [], []
    for name, version, digest in embedded:
        ver, checksum, directory = cached[name]
        if (version, digest) != (ver, checksum) or not directory or not Path(directory).is_dir():
            missing.append(f'{name}@{version} (missing module or wrong digest)')
            continue
        notices = []
        for file in sorted(Path(directory).iterdir()):
            if file.is_file() and file.name.upper().startswith(('LICENSE', 'LICENCE', 'COPYING', 'NOTICE')):
                target = f'notices/go/{name.replace("/", "_")}/{file.name}'
                sources[target] = file
                notices.append(target)
        if not notices:
            missing.append(f'{name}@{version} (no root license/notice)')
        deps.append(dict(module=name, version=version, goSum=digest, rootNotices=notices))
    if missing:
        raise ValueError('missing Go inputs:\n  ' + '\n  '.join(missing))
    return sources, build, deps


def assemble(args):
    inputs, packages, cache = (p.resolve() for p in (args.inputs, args.nuget_packages, args.go_cache))
    dest = args.directory.absolute()
    if os.path.lexists(dest) or any(dest.resolve().is_relative_to(p) for p in (inputs, packages, cache)):
        raise ValueError('choose a NEW output directory outside the inputs and caches')
    if not re.fullmatch(r'\d+\.\d+\.\d+', args.runtime_version):
        raise ValueError('expected a numeric .NET runtime version')
    pack_id = 'microsoft.netcore.app.runtime.win-x64'
    pack = packages / pack_id / args.runtime_version
    pack_sha = pack / f'{pack_id}.{args.runtime_version}.nupkg.sha512'
    sources = {n: inputs / n for n in (*NATIVE, *RECORDS, 'notices/upstream.txt',
                                         *(f'assets/{v}' for v in ASSETS.values()))}
    if (inputs / 'chrix-owner.exe').is_file():
        sources['chrix-owner.exe'] = inputs / 'chrix-owner.exe'
    sources.update({'COPYING': ROOT / 'COPYING', 'notices/managed-arm64.txt': ROOT / 'native/g2/NOTICE.md',
                    'notices/go.sum': NET / 'go.sum', **{f'notices/dotnet/{n}': pack / n for n in RUNTIME_NOTICES},
                    **{f: ROOT / f for f in SDK_FILES}})
    missing = [str(f) for f in (*sources.values(), pack_sha) if not f.is_file() or not f.stat().st_size]
    missing += [str(cache)] if not cache.is_dir() else []
    missing += [tool for tool in ('dotnet', 'go') if not shutil.which(tool)]
    if missing:
        raise ValueError('missing or empty bundle inputs:\n  ' + '\n  '.join(missing))
    check_kernels(inputs)  # reject mismatched prepared inputs before publishing or creating output
    licenses, build, deps = network_inputs(inputs, cache)
    sources.update(licenses)
    sources.update({'notices/amd64-arithmetic.txt': ROOT/'native/x64/host-math.md',
                    'notices/iced-LICENSE.txt': ROOT/'native/x64/ICED-LICENSE.txt'})
    if args.amd64_assets:
        p=args.amd64_assets.resolve(strict=True)
        if not args.amd64_pin or hashlib.sha256(p.read_bytes()).hexdigest()!=args.amd64_pin:raise ValueError('wrong amd64 asset manifest pin')
        m=json.loads(p.read_bytes())
        if m.get('Version')!=1 or m.get('Architecture')!='amd64' or m.get('ForeignAbis'):raise ValueError('native amd64 assets required')
        sources['assets/amd64/manifest.json']=p
        for k in ASSETS:
            n=m[k]
            if Path(n).name!=n or n in ('','manifest.json'):raise ValueError('unsafe built-in amd64 asset name')
            f=(p.parent/n).resolve(strict=True)
            with f.open('rb') as src:
                if f.parent!=p.parent or hashlib.file_digest(src,'sha256').hexdigest()!=m[k+'Sha']:raise ValueError('mismatched amd64 '+k)
            sources['assets/amd64/'+n]=f

    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.chrix-bundle-', dir=dest.parent) as tmp:
        stage = Path(tmp) / 'package'
        for exe, project in PUBLISH.items():
            output = Path(tmp) / ('publish-' + Path(exe).stem)
            subprocess.run(['dotnet', 'publish', ROOT / project, '-c', 'Release', '-r', 'win-x64',
                            '--self-contained', 'true', '-p:PublishSingleFile=true', '-p:DebugType=None',
                            f'-p:RuntimeFrameworkVersion={args.runtime_version}', '-p:NuGetAudit=false',
                            '--source', packages, '--artifacts-path', Path(tmp) / 'obj' / Path(exe).stem,
                            '-o', output, '--nologo'], check=True, env=dict(os.environ, NUGET_PACKAGES=str(packages)))
            if {p.name for p in output.iterdir()} != {Path(exe).name}:
                raise ValueError(f'not a single-file publish: {exe}')
            sources[exe] = output / Path(exe).name
        for name, source in sources.items():
            (stage / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, stage / name)
        (stage / 'worker/self-contained-v1').write_text('1\n', encoding='ascii')
        (stage / 'notices/network-build.txt').write_text(build, encoding='utf-8')
        save(stage / 'notices/components.json', dict(classification='internal-only', dotnetRuntime=args.runtime_version,
             runtimePackSha512=pack_sha.read_text().strip(), networkModules=deps,
             open=['license/source review including per-file notices, Ubuntu redistribution',
                   'clean Windows runner', 'independent boundary review']))
        assets = {'Version': 1, **ASSETS}
        for key, name in ASSETS.items():
            with (stage / 'assets' / name).open('rb') as f:
                assets[key + 'Sha'] = hashlib.file_digest(f, 'sha256').hexdigest()
        arm_manifest = inputs / 'assets/manifest.json'
        if arm_manifest.is_file():
            arm_assets = json.loads(arm_manifest.read_bytes())
            if (arm_assets.get('WaylandRelay') is True and arm_assets.get('Architecture') == 'arm64'
                    and arm_assets.get('Initrd') == ASSETS['Initrd']
                    and arm_assets.get('InitrdSha') == assets['InitrdSha']):
                assets['WaylandRelay'] = True
        save(stage / 'assets/manifest.json', assets)
        save(stage / 'inventory.json', inventory(stage))
        inv_sha = hashlib.sha256((stage / 'inventory.json').read_bytes()).hexdigest()
        (stage / 'inventory.sha256').write_text(inv_sha + '\n', encoding='ascii')
        count = verify(stage)
        stage.rename(dest)  # Windows rename refuses an existing destination.
        return count


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest='mode', required=True)
    build = sub.add_parser('assemble', help='publish from source and assemble offline in a NEW directory')
    build.add_argument('directory', type=Path)
    build.add_argument('--inputs', type=Path, required=True,
                       help='prepared native binaries, assets/ and notices/{upstream.txt,worker/,x64/}; '
                            'see tests/public-build/inputs.md for the exact layout')
    build.add_argument('--nuget-packages', type=Path, required=True, help='prepared local win-x64 NuGet package cache')
    build.add_argument('--go-cache', type=Path, required=True, help='populated Go module cache (go env GOMODCACHE)')
    build.add_argument('--runtime-version', default='11.0.0')
    build.add_argument('--amd64-assets',type=Path,help='optional independently pinned native Ubuntu amd64 manifest to include alongside ARM64');build.add_argument('--amd64-pin')
    sub.add_parser('verify', help='verify required files and SHA-256 inventory').add_argument('directory', type=Path)
    args = ap.parse_args()
    try:
        count = assemble(args) if args.mode == 'assemble' else verify(args.directory)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as e:
        ap.exit(1, f'chrix-bundle: {e}\n')
    print(f'PASS internal self-contained package: {count} verified files; {args.directory}')


if __name__ == '__main__':
    main()
