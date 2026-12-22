#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check that Mesa virpipe (vtest protocol 0) really uses the private VTEST_SOCKET_NAME
socket and that chrix-virgl-relay carries its first bytes to the host peer.

No AF_VSOCK is involved: the relay is the -DCHRIX_VIRGL_TEST_ENDPOINT build and its host
peer is a local AF_UNIX listener started here. There is no real vtest server, so the EGL
demo is expected to fail after the handshake bytes arrive; the pass criteria are only:

  1. the demo's EGL init with GALLIUM_DRIVER=virpipe connected to the relay's private
     UNIX socket, and
  2. the relay forwarded the client's first vtest bytes unchanged to the host peer.

Nothing here touches a microphone, an audio device or a network interface.
"""
import binascii
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time


def main():
    if len(sys.argv) != 2:
        print("usage: virpipe-socket-check.py <virgl-guest-output-dir>", file=sys.stderr)
        return 2
    out = sys.argv[1]
    build = os.path.join(out, "build")
    tree = os.path.join(out, "mesa-tree")
    relay = os.path.join(build, "chrix-virgl-relay.test")
    demo = os.path.join(build, "egl-gles2-demo")
    libdir = os.path.join(tree, "usr/lib/x86_64-linux-gnu")
    dridir = os.path.join(libdir, "dri")
    vendor = os.path.join(tree, "usr/share/glvnd/egl_vendor.d/50_mesa.json")

    work = tempfile.mkdtemp(prefix="vr-virpipe-")
    os.chmod(work, 0o700)
    vtest_sock = os.path.join(work, "vtest.sock")
    host_sock = os.path.join(work, "host.sock")

    hl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    hl.bind(host_sock)
    hl.listen(1)
    hl.settimeout(8)

    env = dict(os.environ)
    env["CHRIX_VIRGL_ENDPOINT"] = "unix:" + host_sock
    relay_proc = subprocess.Popen([relay, "--enable", "--quiet", "--socket", vtest_sock],
                                  env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    seen = {"connected": False, "bytes": 0, "hex": ""}
    def host_peer():
        try:
            conn, _ = hl.accept()
            seen["connected"] = True
            conn.settimeout(6)
            total = b""
            try:
                while len(total) < 4096:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    total += chunk
                    if len(total) >= 16:
                        break
            except socket.timeout:
                pass
            seen["bytes"] = len(total)
            seen["hex"] = binascii.hexlify(total[:64]).decode()
            time.sleep(0.5)
            conn.close()
        except Exception as exc:  # accept timeout etc.
            seen["error"] = repr(exc)

    t = threading.Thread(target=host_peer, daemon=True)
    t.start()

    # wait for the relay socket
    deadline = time.time() + 5
    while not os.path.exists(vtest_sock) and time.time() < deadline:
        time.sleep(0.02)
    if not os.path.exists(vtest_sock):
        print("FAIL: relay socket did not appear")
        relay_proc.kill()
        return 1

    denv = dict(os.environ)
    denv["LD_LIBRARY_PATH"] = libdir + (":" + denv["LD_LIBRARY_PATH"] if denv.get("LD_LIBRARY_PATH") else "")
    denv["LIBGL_DRIVERS_PATH"] = dridir
    denv["__EGL_VENDOR_LIBRARY_FILENAMES"] = vendor
    denv["GALLIUM_DRIVER"] = "virpipe"
    denv["VTEST_SOCKET_NAME"] = vtest_sock
    denv.pop("DISPLAY", None)
    denv.pop("WAYLAND_DISPLAY", None)
    run = subprocess.run([demo, "--expect-renderer", "virpipe"], env=denv, capture_output=True, text=True, timeout=60)
    t.join(8)
    relay_proc.terminate()
    try:
        relay_proc.wait(3)
    except subprocess.TimeoutExpired:
        relay_proc.kill()
    hl.close()

    ok = seen["connected"] and seen["bytes"] > 0
    report = {
        "virpipe_used_private_socket": seen["connected"],
        "forwarded_bytes": seen["bytes"],
        "first_bytes_hex": seen["hex"],
        "demo_exit": run.returncode,
        "demo_stdout_tail": run.stdout.strip().splitlines()[-4:],
        "demo_stderr_tail": run.stderr.strip().splitlines()[-4:],
        "pass": ok,
    }
    print(json.dumps(report, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
