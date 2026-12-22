#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Wire deterministic native inputs into the existing G3 same-thread rendezvous."""
from pathlib import Path


def add_replay(source):
    def replace(old, new):
        nonlocal source
        if source.count(old) != 1:
            raise ValueError('G3 replay boundary changed: ' + old)
        source = source.replace(old, new, 1)

    declarations = '''static uint32_t replay_mode;
static int replay_wait(volatile unsigned int *,unsigned int,long long);
static void replay_idle(long long);
static void replay_console_write(const void *,unsigned);
'''
    replace('static uint32_t machine;', 'static uint32_t machine;\n' + declarations)
    replace('static void reap(void)', 'static void replay_delete_fiber(void *fiber);\n'
            'static void *replay_create_fiber(void *entry);\n'
            'static void replay_track_stack(void *anchor);\n'
            'static void reap(void)')
    # Keep the reservation of a retired Fiber until the seal. This prevents a
    # dormant native stack reference from aliasing a later logical Fiber.
    if source.count('DeleteFiber(f->handle)') != 3:
        raise ValueError('G3 Fiber retirement sites changed')
    source = source.replace('DeleteFiber(f->handle)', 'replay_delete_fiber(f->handle)')
    replace('CreateFiberEx(64*1024,1024*1024,FIBER_FLAG_FLOAT_SWITCH,(LPFIBER_START_ROUTINE)fn,NULL)',
            'replay_create_fiber(fn)')
    replace('static VOID WINAPI boot(void *unused){(void)unused;entry(&ops);',
            'static VOID WINAPI boot(void *unused){(void)unused;replay_track_stack(_AddressOfReturnAddress());entry(&ops);')
    replace('#include "host.h"', '#include "host.h"\n#include <intrin.h>')
    # The entropy pointer is held only on this stopped native stack. The vCPU
    # returns through the same IO packet as MMIO, then resumes via P/Invoke.
    section = '__declspec(dllexport) int g2_boot(const unsigned char *, unsigned, const char *, unsigned, HANDLE, HANDLE);'
    shim = (Path(__file__).parent / 'replay-shim.inc').read_text(encoding='utf-8')
    replace(section, shim.replace('static uint32_t replay_mode;\n', '', 1) + '\n' + section)
    replace('static void host_write_smp(const void *p,unsigned n){',
            'static void host_write_smp(const void *p,unsigned n){\n    replay_console_write(p,n);')
    replace('ops=(struct g1_host_ops){host_clock,host_write_smp,host_read,host_idle_smp,host_entropy,',
            'ops=(struct g1_host_ops){replay_clock,host_write_smp,replay_read,host_idle_smp,replay_entropy,')
    replace('    if(live_restoring&&live->base!=(uintptr_t)img){\n'
            '        img=live_map_kernel(path,img,d,(size_t)(bytes-prefix),&restored_desc);',
            '    if(replay_mode&&(!live||live_restoring))return load_error("replay requires a cold live activation");\n'
            '    if((live_restoring&&live->base!=(uintptr_t)img)||(replay_mode&&(uintptr_t)img!=REPLAY_IMAGE)){\n'
            '        img=replay_mode?replay_map_kernel(path,img,d,(size_t)(bytes-prefix),&restored_desc):\n'
            '            live_map_kernel(path,img,d,(size_t)(bytes-prefix),&restored_desc);')
    # Replay can park at entropy before Linux has unpacked the initrd. Its read-only
    # section remains mapped until this one-activation worker exits.
    replace('    UnmapViewOfFile(view);\n    return rc;',
            '    if(!replay_mode||rc<256)UnmapViewOfFile(view);\n    return rc;')
    # Wait results, timer expiry and scheduling no longer depend on Win32 waits
    # or host QPC when replay is enabled. IRQs from MMIO are still taken by Linux.
    wait = 'static int host_atomic_wait32(volatile unsigned int *addr,unsigned int expected,long long timeout_ns){'
    replace(wait, wait + '\n    if(replay_mode&&!chrix_is_halted())return replay_wait(addr,expected,timeout_ns);')
    idle = 'static void host_idle_smp(long long ns){'
    replace(idle, idle + '\n    if(replay_mode&&!chrix_is_halted()){replay_idle(ns);return;}')
    return source
