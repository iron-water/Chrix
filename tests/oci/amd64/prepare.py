# SPDX-License-Identifier: GPL-2.0-or-later
"""Build new AMD64 Docker engine Chrix assets, using only reverified local inputs.

Run on a disposable Linux builder. No guest binaries, package scripts, Docker,
API listeners or host package installations are started by preparation.
"""
import argparse
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import runpy
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile

from inputs import digest, local, need, pin, verify

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
GUEST = ROOT / "native/g3/guest"
REQUIRED = ("CGROUPS", "CGROUP_PIDS", "MEMCG", "NAMESPACES", "NET_NS", "OVERLAY_FS", "EXT4_FS", "VETH", "BRIDGE",
            "BRIDGE_NETFILTER", "NF_TABLES", "NF_TABLES_IPV4", "NFT_COMPAT", "NFT_NAT", "NFT_MASQ", "SECCOMP",
            "SECCOMP_FILTER", "VIRTIO_VSOCKETS")
DAEMON = {
    "hosts": ["unix:///run/chrix-docker/docker.sock"], "data-root": "/var/lib/chrix-engine-data/docker",
    "exec-root": "/run/chrix-docker/exec", "pidfile": "/run/chrix-docker/dockerd.pid",
    "containerd": "/run/chrix-docker/containerd.sock", "storage-driver": "overlay2", "live-restore": True,
    "features": {"containerd-snapshotter": False}, "iptables": True, "ip-masq": True, "userland-proxy": True,
}
UNIT = """[Unit]
Description=Chrix private Docker engine and vsock relay
After=network.target
Conflicts=docker.service docker.socket containerd.service
ConditionKernelCommandLine=chrix.docker=1
[Service]
Type=simple
ExecStart=/usr/local/lib/chrix-docker/engine
Restart=on-failure
RestartSec=3
TimeoutStopSec=45
[Install]
WantedBy=multi-user.target
"""


def dump(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def safe_name(raw):
    parts = PurePosixPath(raw).parts
    need(raw == "." or (parts and not raw.startswith("/") and ".." not in parts and "\\" not in raw), f"unsafe package path: {raw}")
    return parts


def ancestors(root, parts):
    path = root
    for part in parts:
        path = path / part
        need(not path.is_symlink(), f"package symlink used as directory: {part}")
        path.mkdir(exist_ok=True)
    return path


def extract(deb, root):
    links = []
    with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", str(deb)], stdout=subprocess.PIPE) as p:
        with tarfile.open(fileobj=p.stdout, mode="r|") as tar:
            for member in tar:
                parts = safe_name(member.name)
                if not parts:
                    continue
                need(parts[0] not in {"bin", "sbin", "lib", "lib64"}, "usr-merge path collision in package")
                parent = ancestors(root, parts[:-1]); dest = parent / parts[-1]
                if member.isdir():
                    ancestors(parent, parts[-1:])
                    continue
                exists = dest.exists() or dest.is_symlink()
                need(not exists, f"conflicting Docker input payload path: {member.name}")
                if member.isfile():
                    with dest.open("xb") as out:
                        shutil.copyfileobj(tar.extractfile(member), out)
                    dest.chmod(member.mode & 0o777)
                elif member.issym():
                    link = member.linkname
                    need(bool(link) and "\\" not in link and "\x00" not in link, "invalid symlink target")
                    # Absolute guest links stay guest paths; no host traversal is
                    # attempted while populating any archive member.
                    if not link.startswith("/"):
                        normalized = posixpath.normpath(posixpath.join(*parts[:-1], link))
                        need(normalized != ".." and not normalized.startswith("../"), "escaping relative symlink")
                    dest.symlink_to(link)
                elif member.islnk():
                    links.append((dest, safe_name(member.linkname)))
                else:
                    raise ValueError("unsupported package file type")
        need(p.wait() == 0, f"package extraction failed: {deb.name}")
    for dest, parts in links:
        src = ancestors(root, parts[:-1]) / parts[-1]
        need(not src.is_symlink() and src.is_file(), "bad package hard-link target")
        os.link(src, dest)


def elf(path):
    with path.open("rb") as f:
        h = f.read(64)
    need(len(h) == 64 and h[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", h, 18)[0] == 62, f"not an amd64 ELF: {path.name}")


def command(root, name):
    dest = ancestors(root, ("usr", "bin")) / name
    candidates = [f for f in sorted((root / "usr").rglob(name)) if not f.is_symlink() and f.is_file() and f.stat().st_mode & stat.S_IXUSR]
    if dest.is_file() and not dest.is_symlink():
        src = dest
    else:
        need(not dest.exists() and not dest.is_symlink() and len(candidates) == 1, f"missing/ambiguous engine command: {name}")
        src = candidates[0]
        os.link(src, dest)
    elf(src)
    return digest(src)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("mirror", "keyring", "lock", "bundle", "zig", "out"):
        ap.add_argument(f"--{name}", type=Path, required=True)
    for name in ("lock", "inventory", "assets", "zig"):
        ap.add_argument(f"--{name}-sha256", required=True)
    # EngineMachine.Provision enforces Workspace.MaxDiskBytes on this image.
    ap.add_argument("--disk-gib", type=int, default=4, choices=(4,), help="Engine overlay size in GiB (workspace limit 4)")
    a = ap.parse_args()
    output = a.out.resolve(); need(not output.exists(), "choose a new output directory")
    bundle = a.bundle.resolve(strict=True); inventory = bundle / "inventory.json"
    pin(inventory, a.inventory_sha256, "bundle inventory")
    # Use the product's existing independent inventory/PE/build ID verification.
    runpy.run_path(str(ROOT / "tools/chrix-bundle.py"))["verify"](bundle)
    asset_dir = bundle / "assets/amd64"; assets_file = asset_dir / "manifest.json"
    pin(assets_file, a.assets_sha256, "base amd64 assets")
    assets = json.loads(assets_file.read_bytes())
    need(assets.get("Version") == 1 and assets.get("Architecture") == "amd64", "not the native amd64 base image")
    for name in ("Root", "Initrd", "Blank"):
        pin(local(asset_dir, assets[name]), assets[name + "Sha"], name)
    config = bundle / "notices/x64/kernel.config"
    kernel_config = set(config.read_text().splitlines())
    need(all(f"CONFIG_{name}=y" in kernel_config for name in REQUIRED), "bundle kernel does not have the AMD64 containers configuration")
    build_id = (bundle / "notices/x64/build-inputs.txt").read_text().splitlines()[0].split("=", 1)[1]
    compiler = a.zig.resolve(strict=True)
    pin(compiler, a.zig_sha256, "Zig builder executable")
    need(subprocess.check_output([compiler, "version"], text=True).strip() == "0.16.0", "expected Zig 0.16.0 SDK")
    output.mkdir()
    with tempfile.TemporaryDirectory(prefix=".build-", dir=output) as scratch_name:
        scratch = Path(scratch_name)
        data = verify(a.mirror.resolve(), a.keyring.resolve(), a.lock, a.lock_sha256, scratch)
        tree = scratch / "tree"; upper = tree / "upper"
        for path in (upper, tree / "work", tree / "docker-data"):
            path.mkdir(parents=True)
        (tree / "docker-data" / ".chrix-engine-data-v1").write_text("amd64 containers\n", encoding="ascii", newline="\n")
        for entry in data["packages"]:
            archive = local(a.mirror.resolve(), entry["relative"])
            pin(archive, entry["sha256"], entry["package"])
            extract(archive, upper)
        executables = {n: command(upper, n) for n in ("dockerd", "docker-proxy", "containerd", "containerd-shim-runc-v2", "runc", "ctr")}
        # A download-only overlay has no update-alternatives state. Supply the
        # standard names using only the verified in-guest nft multi-call binary.
        nft = next((p for p in (upper / "usr").rglob("xtables-nft-multi") if p.is_file() and not p.is_symlink()), None)
        need(nft is not None, "missing signed iptables/nft userspace dependency")
        elf(nft)
        for name in ("iptables", "ip6tables"):
            alias = ancestors(upper, ("usr", "sbin")) / name
            if not alias.exists() and not alias.is_symlink():
                alias.symlink_to(os.path.relpath(nft, alias.parent))
        rel = ancestors(upper, ("usr", "local", "lib", "chrix-docker"))
        src = GUEST / "docker-relay.c"
        env = {**os.environ, "ZIG_GLOBAL_CACHE_DIR": str(scratch / "zig-cache"), "ZIG_LOCAL_CACHE_DIR": str(scratch / "zig-local")}
        cc = [compiler, "cc", "-target", "x86_64-linux-musl", "-mcpu=baseline", "-static", "-O2", "-s", "-Wall", "-Wextra", "-Werror"]
        witness = output / "engine-probe.elf"
        for source, binary in ((src, rel / "relay"), (HERE / "witness.c", witness)):
            subprocess.run([*cc, source, "-o", binary], check=True, env=env)
            elf(binary)
        shutil.copyfile(GUEST / "docker-engine.sh", rel / "engine"); (rel / "engine").chmod(0o755)
        cfg = ancestors(upper, ("etc", "chrix-docker")); dump(cfg / "daemon.json", DAEMON)
        sys = ancestors(upper, ("etc", "systemd", "system")); (sys / "chrix-docker.service").write_text(UNIT, encoding="utf-8")
        # The input packages must not start an additional general-purpose daemon
        # or their ordinary Unix socket inside the Chrix engine guest.
        for unit in ("docker.service", "docker.socket", "containerd.service"):
            (sys / unit).symlink_to("/dev/null")
        wants = ancestors(sys, ("multi-user.target.wants",)); (wants / "chrix-docker.service").symlink_to("../chrix-docker.service")
        mount = ancestors(upper, ("var", "lib", "chrix-engine-data")); mount.chmod(0o700); (tree / "docker-data").chmod(0o700)
        disk = output / "engine-overlay.ext4"
        with disk.open("xb") as f:
            f.truncate(a.disk_gib << 30)
        # No mke2fs writes to the input bundle or a host block device.
        subprocess.run(["fakeroot", "sh", "-euc", 'chown -hR 0:0 "$1"; exec mke2fs -q -F -t ext4 -m 0 -L chrix-g1-rw -E lazy_itable_init=0,nodiscard -d "$1" "$2"',
                        "sh", tree, disk], check=True)
        for name in ("Root", "Initrd"):
            source = local(asset_dir, assets[name]); shutil.copyfile(source, output / source.name); assets[name] = source.name
        manifest = {**assets, "Blank": disk.name, "BlankSha": digest(disk)}
        dump(output / "manifest.json", manifest)
        dump(output / "engine-provenance.json", dict(architecture="amd64", kernelProfile="containers", buildId=build_id,
             bundleInventorySha256=a.inventory_sha256, baseAssetsSha256=a.assets_sha256, fixtureManifestSha256=digest(output / "manifest.json"),
             inputLockSha256=a.lock_sha256, kernelSha256=digest(bundle / "x64/chrix-kernel.dll"), kernelConfigSha256=digest(config),
             executables=executables, relaySha256=digest(rel / "relay"), relaySourceSha256=digest(src), entrypointSha256=digest(rel / "engine"),
             daemonConfigSha256=digest(cfg / "daemon.json"), witnessSha256=digest(witness), witnessSourceSha256=digest(HERE / "witness.c"),
             persistentDiskBacking="vdb ext4 /docker-data (bind-mounted by the private guest service)",
             builderZigSha256=a.zig_sha256, status="prepared-not-runtime-verified"))
    for name in ("manifest.json", "engine-provenance.json"):
        print(f"{name} SHA256 (retain independently): {digest(output / name)}")


if __name__ == "__main__":
    main()
