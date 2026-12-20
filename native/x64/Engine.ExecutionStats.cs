// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Chrix.X64;

internal sealed partial class Cpu
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    delegate int ExecutionStatsFn(uint vcpu, [Out] ulong[]? counters, uint slots, [Out] ulong[]? pages, uint pageCount);
    ExecutionStatsFn? executionStats;
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    delegate int HintStatsFn(uint vcpu, [Out] ulong[] counters, uint count);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    delegate void FinishMissFn();

    internal void FinishMissPublication()
    {
        if (aotLib != null && NativeLibrary.TryGetExport(aotLib.Handle, "chrix_aot_miss_finish_v1", out nint fn))
            Marshal.GetDelegateForFunctionPointer<FinishMissFn>(fn)();
    }

    internal void StartExecutionStats()
    {
        if (aotLib == null || !NativeLibrary.TryGetExport(aotLib.Handle, "chrix_aot_execution_stats", out nint address)) return;
        var read = Marshal.GetDelegateForFunctionPointer<ExecutionStatsFn>(address);
        if (read(VcpuId, null, 0, null, 0) == 1) executionStats = read;
    }

    // Only the boot thread calls this after joining all secondary threads. Legacy DLLs
    // lack exit counters. Omit the absent data instead of reporting zero exits.
    internal static string ExecutionLine(IEnumerable<Cpu?> cpus)
    {
        ulong total = 0, aot = 0, dynjit = 0, block = 0, il = 0, managedReturns = 0;
        ulong[] exits = new ulong[9], local = new ulong[9];
        ulong[]? pages = null;
        bool complete = true, hasHints = false;
        ulong[] hints = new ulong[5], hintLocal = new ulong[5];
        foreach (Cpu? cpu in cpus)
        {
            if (cpu == null) continue;
            total += cpu.Steps;
            aot += cpu.AotSteps;
            managedReturns += cpu.AotManagedReturns;
            block += cpu.BlockSteps;
            il += cpu.IlSteps;
            if (cpu.aotLib == null) continue;
            cpu.aotLib.DynJitStats(cpu.VcpuId, out _, out ulong steps, out _, out _);
            dynjit += steps;
            // The DLL owns a single physical-page histogram shared by all vCPUs.
            // W4: End is a 64-bit byte address; the page histogram is bounded by 8192 MiB (2M entries).
            ulong[]? output = pages == null ? new ulong[checked((int)(cpu.M.Ram.End >> 12))] : null;
            if (cpu.executionStats == null || cpu.executionStats(cpu.VcpuId, local, (uint)local.Length,
                    output, (uint)(output?.Length ?? 0)) != 1)
            {
                complete = false;
                continue;
            }
            if (NativeLibrary.TryGetExport(cpu.aotLib.Handle, "chrix_aot_exec_hint_stats_v1", out nint readHints) &&
                Marshal.GetDelegateForFunctionPointer<HintStatsFn>(readHints)(cpu.VcpuId, hintLocal, (uint)hintLocal.Length) == 1)
            {
                hasHints = true;
                for (int i = 0; i < hints.Length; i++) hints[i] += hintLocal[i];
            }
            pages ??= output;
            for (int i = 0; i < exits.Length; ++i) exits[i] += local[i];
        }
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteStartObject("instructionCounts");
            json.WriteNumber("total", total);
            json.WriteNumber("aot", aot);
            json.WriteNumber("dynjit", dynjit);
            json.WriteNumber("block", block);
            json.WriteNumber("il", il);
            json.WriteNumber("one", checked(total - aot - block));
            json.WriteEndObject();
            if (complete && pages != null)
            {
                json.WriteStartObject("exitReasonCounts");
                json.WriteNumber("budget", exits[AotExitBudget]);
                json.WriteNumber("fallback", exits[AotExitFallback]);
                json.WriteNumber("fault", exits[AotExitFault]);
                json.WriteNumber("smc", exits[AotExitSmc]);
                json.WriteNumber("syscall", exits[AotExitSyscall]);
                json.WriteNumber("markcode", exits[AotExitMarkCode]);
                json.WriteNumber("de", exits[AotExitDe]);
                json.WriteNumber("align", exits[AotExitAlign]);
                json.WriteEndObject();
                json.WriteNumber("aotSyncContext", exits[0]);
                json.WriteNumber("managedReturns", managedReturns);
                if (hasHints)
                {
                    json.WriteStartObject("execHints");
                    json.WriteNumber("ranges", hints[0]);
                    json.WriteNumber("invalidated", hints[1]);
                    json.WriteNumber("queued", hints[2]);
                    json.WriteNumber("ignored", hints[3]);
                    json.WriteNumber("fullFlushes", hints[4]);
                    json.WriteEndObject();
                }
                json.WriteStartObject("smcByPage");
                json.WriteStartObject("pages");
                ulong writes = 0;
                int count = 0;
                for (int i = 0; i < pages.Length; ++i)
                {
                    if (pages[i] == 0) continue;
                    json.WriteNumber($"0x{(ulong)i << 12:x}", pages[i]);
                    writes += pages[i];
                    count++;
                }
                json.WriteEndObject();
                json.WriteNumber("pageCount", count);
                json.WriteNumber("total", writes);
                json.WriteEndObject();
            }
            json.WriteEndObject();
        }
        return System.Text.Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }
}
