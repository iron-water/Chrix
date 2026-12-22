#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Attach P7 to the already generated G3 shim, not to the shared G1/G2 files.

Call add_events(s) after the current G3 build-worker.py has inlined live-machine.h
and before it writes out/g3shim.c. An upstream boundary change fails the build.
"""
from pathlib import Path


def add_events(s):
    def once(before, after):
        nonlocal s
        if s.count(before) != 1:
            raise ValueError("G3 P7 boundary changed: " + before)
        s = s.replace(before, after, 1)

    here = Path(__file__).resolve().parent
    shim = (here / "event-shim.inc").read_text(encoding="utf-8")
    header = (here / "event-wire.h").read_text(encoding="utf-8")
    shim = shim.replace('#include "event-wire.h"', '#define CHRIX_EVENT_NO_MATCH\n' + header, 1)
    once("enum snapshot_phase { SNAP_NONE,", "enum snapshot_phase { SNAP_BUDGET = -1, SNAP_NONE = 0,")
    once("static void chrix_pause_gate(unsigned cid);", "static void chrix_pause_gate(unsigned cid);\n"
         "static void p7_event_handoff(void);\nstatic volatile LONG p7_wait_bound;")
    entry = "static void g2_yield(struct kw_public *cpu,uint8_t *regs,uint64_t serial,uint64_t isa){"
    once(entry, "static void p7_event_boundary(void);\n" + entry)
    # During a P7 suspension, never serialize this boundary: it may be in a
    # native kernel Fiber holding locks or in the middle of a device operation.
    once("        memcpy(&g_hot_box[cid],&box,sizeof(box));",
         "        if(g_snapshot_phase!=SNAP_BUDGET){\n        memcpy(&g_hot_box[cid],&box,sizeof(box));")
    once("        InterlockedExchange(&g_vcpu_parked[cid],generation);",
         "        }\n        InterlockedExchange(&g_vcpu_parked[cid],generation);")
    mask = "__declspec(dllexport) uint32_t g3_hot_parked_mask(void){"
    once(mask, mask + "\n    if(g_snapshot_phase==SNAP_BUDGET)return UINT32_MAX;")
    once("__declspec(dllexport) int g3_hot_resume(int success){\n    AcquireSRWLockExclusive(&g_snapshot_lock);",
         "__declspec(dllexport) int g3_hot_resume(int success){\n    AcquireSRWLockExclusive(&g_snapshot_lock);\n"
         "    if(g_snapshot_phase==SNAP_BUDGET){ReleaseSRWLockExclusive(&g_snapshot_lock);return 0;}")
    # Freeze safety remains attached to actual KW_PARK. Budget pauses need the
    # native handoff even when AOT keeps the CLR out of the fast loop entirely.
    once('if(tid!=GetCurrentThreadId()||parked||GetCurrentFiber()==caller)fatal("invalid CPU handoff");',
         'if(tid!=GetCurrentThreadId()||parked||GetCurrentFiber()==caller)fatal("invalid CPU handoff");\n    p7_event_boundary();')
    once('if(parked||io_fiber||GetCurrentThreadId()!=tid||GetCurrentFiber()==caller)fatal("invalid device rendezvous");',
         'if(parked||io_fiber||GetCurrentThreadId()!=tid||GetCurrentFiber()==caller)fatal("invalid device rendezvous");\n    p7_event_boundary();')
    once("static int host_atomic_wait32(volatile unsigned int *addr,unsigned int expected,long long timeout_ns){",
         "static int host_atomic_wait32(volatile unsigned int *addr,unsigned int expected,long long timeout_ns){\n    p7_event_handoff();")
    once("static void host_idle_smp(long long ns){", "static void host_idle_smp(long long ns){\n    p7_event_handoff();")
    once("static void host_halt_smp(int code){", "static void host_halt_smp(int code){\n    p7_event_handoff();")
    # Lost-wakeup closure for the generic raw-address waiter: pair the published
    # slot with a second poll. A bounded wait in negotiated P7 mode is needed
    # because wakeups on an unchanged address are allowed to be lost by Win32.
    once("    BOOL ok=WaitOnAddress((volatile VOID*)addr,&expected,4,ms);",
         "    if(chrix_pause_requested()){if(cid<CHRIX_MAX_CPUS)wait_addrs[cid]=NULL;chrix_pause_gate(cid);\n"
         "        if(chrix_is_halted())host_halt_smp(chrix_halt_code());return 0;}\n"
         "    const int retry=p7_wait_bound&&ms>25;\n"
         "    BOOL ok=WaitOnAddress((volatile VOID*)addr,&expected,4,retry?25:ms);\n"
         "    if(retry&&!ok)ok=TRUE; /* spurious wake, not a forged timeout */")
    wait = "        return WaitOnAddress((volatile VOID*)addr,&expected,4,ms)?0:1;"
    if s.count(wait) != 2:
        raise ValueError("G3 P7 irq fallback changed")
    s = s.replace(wait, "        if(p7_wait_bound&&ms>25){(void)WaitOnAddress((volatile VOID*)addr,&expected,4,25);return 0;}\n" + wait)
    live_anchor = "static int live_image_data(int restore){"
    once(live_anchor, shim + "\n" + live_anchor)
    anchor = "    if(!restore)for(unsigned i=0;i<3;i++)memset((BYTE *)live+LIVE_IMAGE+live_hooks[i]-base,0,sizeof(void *));"
    once(anchor, anchor + "\n    if(!restore)p7_event_seal_scrub((BYTE *)live+LIVE_IMAGE,base);")
    once("    g_live_irq=(volatile LONG *)(base+ext[10]);",
         "    if(!p7_event_bind(img,d))return 0;\n    g_live_irq=(volatile LONG *)(base+ext[10]);")
    once('        if(live_restoring)return 258;\n    }\n    caller=ConvertThreadToFiberEx',
         '        if(live_restoring)return 258;\n    }else if(!p7_event_bind(img,d))return load_error("invalid event descriptor");\n    caller=ConvertThreadToFiberEx')
    return s
