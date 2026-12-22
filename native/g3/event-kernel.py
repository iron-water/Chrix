#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Apply P7 to the pinned Linux tree, with one verified anchor per change."""
from pathlib import Path
import subprocess
import sys

TREE = "d358427bea2270855259bd68ee02fd40c11fd702"
FILES = {
    "event-wire.h": "arch/wasm/include/asm/chrix_event_wire.h",
    "event-kernel.h": "arch/wasm/include/asm/chrix_event_kernel.h",
    "event-kernel.c": "fs/chrix_event.c",
}


def install(root, check=False, *, return_blobs=False):
    root = Path(root)
    def git(*args):
        return subprocess.check_output(["git", "-C", root, *args]).decode()
    if git("rev-parse", "HEAD^{tree}").strip() != TREE:
        raise ValueError("P7 Linux baseline changed")
    inc = "#include <asm/chrix_event_kernel.h>\n"
    updates = {}
    prepared = {"arch/wasm/kernel/traps.c"}

    def stable(rel, before, after):
        src = updates.get(rel)
        if src is None:
            src = (root / rel).read_text(encoding="utf-8") if rel in prepared else git("show", "HEAD:" + rel)
        if rel in prepared and src.count(after) == 1:
            return
        if src.count(before) != 1:
            raise ValueError(f"P7 missing/ambiguous Linux anchor in {rel}")
        updates[rel] = src.replace(before, after, 1)

    stable("fs/Makefile", "obj-$(CONFIG_BUFFER_HEAD)", "obj-y += chrix_event.o\n\nobj-$(CONFIG_BUFFER_HEAD)")

    defs = "include/linux/cgroup-defs.h"
    # Core cftype.file_offset is relative to the css address, while offsets
    # are calculated on struct cgroup. The embedded self must stay first.
    self_css = "\tstruct cgroup_subsys_state self;\n"
    stable(defs, self_css, self_css + "\tatomic64_t chrix_retired;\n\tbool chrix_retired_enabled;\n")
    cgroup = "kernel/cgroup/cgroup.c"
    stable(cgroup, "#include <linux/irq_work.h>\n", "#include <linux/irq_work.h>\n" + inc)
    base = "/* cgroup core interface files for the default hierarchy */\n"
    stable(cgroup, base, """static_assert(offsetof(struct cgroup, self) == 0);

static u64 chrix_retired_read_u64(struct cgroup_subsys_state *css, struct cftype *cft)
{
\treturn chrix_retired_read(css->cgroup);
}

static int chrix_retired_write_u64(struct cgroup_subsys_state *css, struct cftype *cft, u64 enable)
{
\tif (!capable(CAP_SYS_ADMIN))
\t\treturn -EPERM;
\treturn enable == 1 ? chrix_retired_enable(css->cgroup) : -EINVAL;
}

""" + base)
    table = "static struct cftype cgroup_base_files[] = {\n"
    stable(cgroup, table, table + """\t{
\t\t.name = "chrix.retired",
\t\t.flags = CFTYPE_NOT_ON_ROOT,
\t\t.read_u64 = chrix_retired_read_u64,
\t\t.write_u64 = chrix_retired_write_u64,
\t},
""")

    # This source already contains the amd64 ABI and SMP overlays. Keep the
    # real kernel user loop and account before any trap, syscall or scheduler
    # entry. A native fast handoff completes this same kw_run() once per slice.
    traps = "arch/wasm/kernel/traps.c"
    anchor = "#include <asm/entry.h>\n"
    stable(traps, anchor, anchor + inc)
    stable(traps, "\t\tu64 prof_rest, step_rest = 0;\n",
           "\t\tstruct cgroup *charged_group;\n\t\tu64 before, allowance, prof_rest, step_rest = 0;\n")
    stable(traps, "\t\tev = kw_run(cpu, &regs->user);\n",
           "\t\tcharged_group = chrix_retired_begin();\n\t\tbefore = cpu->icount;\n"
           "\t\tallowance = cpu->budget;\n\t\tev = kw_run(cpu, &regs->user);\n")
    stop = "\t\tlocal_irq_disable();\n\n\t\t/*\n\t\t * A stop only for an instruction sample:"
    stable(traps, stop, "\t\tlocal_irq_disable();\n"
           "\t\tchrix_retired_end(charged_group, before, cpu->icount, allowance);\n" + stop.split("\n", 1)[1])
    stable("fs/exec.c", "#include <linux/kernel_read_file.h>\n", "#include <linux/kernel_read_file.h>\n" + inc)
    stable("fs/exec.c", "\ttrace_sched_process_exec(current, old_pid, bprm);\n",
           "\ttrace_sched_process_exec(current, old_pid, bprm);\n\tchrix_event_exec();\n")
    stable("fs/read_write.c", "#include <linux/uio.h>\n", "#include <linux/uio.h>\n" + inc)
    stable("fs/read_write.c", "\tfile_end_write(file);\n\treturn ret;\n}\n\n/* file_ppos",
           "\tfile_end_write(file);\n\tchrix_event_write(file, ret);\n\treturn ret;\n}\n\n/* file_ppos")
    stable("fs/read_write.c", "\tfile_end_write(file);\nout:\n\tkfree(iov);",
           "\tfile_end_write(file);\n\tchrix_event_write(file, ret);\nout:\n\tkfree(iov);")
    stable("include/linux/tcp.h", "struct tcp_sock {\n", "struct tcp_sock {\n")
    # inet_connection_sock must remain the first member (all inet/tcp casts use offset zero).
    tcp = updates["include/linux/tcp.h"]
    begin = tcp.index("struct tcp_sock {\n")
    at = tcp.index("\n", tcp.index("struct inet_connection_sock", begin))
    updates["include/linux/tcp.h"] = tcp[:at] + "\n\tu32 chrix_connect_tgid;" + tcp[at:]
    stable("net/ipv4/tcp_output.c", "#include <net/tcp.h>\n", "#include <net/tcp.h>\n" + inc)
    stable("net/ipv4/tcp_output.c", "\ttcp_call_bpf(sk, BPF_SOCK_OPS_TCP_CONNECT_CB, 0, NULL);\n",
           "\tchrix_event_connect_begin(sk);\n\ttcp_call_bpf(sk, BPF_SOCK_OPS_TCP_CONNECT_CB, 0, NULL);\n")
    stable("net/ipv4/tcp.c", "#include <crypto/md5.h>\n", "#include <crypto/md5.h>\n" + inc)
    stable("net/ipv4/tcp.c", "\tinet_sk_state_store(sk, state);\n}\n\n/*\n *\tState processing on a close.",
           "\tinet_sk_state_store(sk, state);\n\tchrix_event_connect_state(sk, oldstate, state);\n}\n\n/*\n *\tState processing on a close.")

    # The EXE1 owner is the privileged guest agent. Keep unprivileged task
    # children from posing as that agent on its AF_VSOCK control port.
    vsock = "net/vmw_vsock/af_vsock.c"
    connect = "static int vsock_connect(struct socket *sock, struct sockaddr_unsized *addr,\n"
    stable(vsock, connect,
           "static noinline bool chrix_control_allowed(const struct sockaddr_vm *addr)\n"
           "{\n\treturn addr->svm_cid != VMADDR_CID_HOST || addr->svm_port != 4040 ||\n"
           "\t       capable(CAP_SYS_ADMIN);\n}\n\n" + connect)
    remote = "\t\t/* Set the remote address that we are connecting to. */\n"
    stable(vsock, remote, "\t\tif (!chrix_control_allowed(remote_addr)) {\n"
           "\t\t\terr = -EACCES;\n\t\t\tgoto out;\n\t\t}\n\n" + remote)

    here = Path(__file__).resolve().parent
    blobs = {rel: text.encode() for rel, text in updates.items()}
    blobs.update({target: (here / src).read_bytes() for src, target in FILES.items()})
    for rel, raw in blobs.items():
        path = root / rel
        if path.exists() and path.read_bytes() == raw:
            continue
        # A stale auxiliary file can be regenerated; never clobber another source overlay.
        if rel in updates and rel not in prepared and path.read_bytes() != git("show", "HEAD:" + rel).encode():
            raise ValueError(f"P7 conflicts with another Linux overlay: {rel}")
        if not check:
            path.write_bytes(raw)
    return blobs if return_blobs else len(blobs)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or len(sys.argv) == 3 and sys.argv[2] != "--check":
        raise SystemExit("usage: event-kernel.py KERNEL_TREE [--check]")
    print(f"P7 verified {install(sys.argv[1], len(sys.argv) == 3)} Linux paths")
