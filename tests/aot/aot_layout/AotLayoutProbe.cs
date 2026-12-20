// SPDX-License-Identifier: GPL-2.0-or-later
// W1.1 AotState single backing store probe for native/x64/Engine.Aot.cs + Engine.cs.
//
// Compiles the real engine sources (AllowUnsafeBlocks=false) and proves that the
// xmm / ymmh MemoryMarshal views, the pinned ulong[104] AotState words and the
// interpreter lazy-load path (EnsureXmm/EnsureYmm/EnsureVec) all address one backing
// store whose layout mirrors tools/aot/aot_runtime.h (sizeof(AotState)==832, xmm@168,
// ymmh@424, vcpu_id@772). There is no pull step and no pending/synced bridge flag.
using System.Buffers.Binary;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using Chrix.G2;
using Chrix.X64;

internal static class AotLayoutProbe
{
    static int total, failed;

    static void Check(string name, bool ok, string detail = "")
    {
        total++;
        if (ok) Console.WriteLine("PASS " + name);
        else { failed++; Console.WriteLine("FAIL " + name + (detail.Length > 0 ? ": " + detail : "")); }
    }

    static ulong Lo(Vector128<byte> v) => v.AsUInt64().GetElement(0);
    static ulong Hi(Vector128<byte> v) => v.AsUInt64().GetElement(1);
    static Vector128<byte> Lane(ulong lo, ulong hi) => Vector128.Create(lo, hi).AsByte();
    static ulong XLo(int i) => 0x1111_0000_0000_0000UL + (ulong)i;
    static ulong XHi(int i) => 0x2222_0000_0000_0000UL + (ulong)i;
    static ulong YLo(int i) => 0x3333_0000_0000_0000UL + (ulong)i;
    static ulong YHi(int i) => 0x4444_0000_0000_0000UL + (ulong)i;
    const ulong Split = 0x0f0f_0000_0000_0000UL;

    static object? Field(object o, string name) => o.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(o);

    static int Main()
    {
        var cpu = new Cpu(new Physical(new byte[9 * 4096]));

        // Layout constants locked to the C ABI _Static_asserts; the guard must accept.
        Check("layout/constants",
            Cpu.AotRamFirstByte == 808 && Cpu.AotRamEndByte == 816 && Cpu.AotRamZeroByte == 824 &&
            Cpu.AotStateBytes == 832 && Cpu.AotStateWords == 104 && Cpu.AotXmmByte == 168 &&
            Cpu.AotYmmhByte == 424 && Cpu.AotVcpuIdByte == 772 && Cpu.AotXmmWord == 21 &&
            Cpu.AotYmmhWord == 53 && Cpu.AotVecLanes == 16 && Cpu.AotVecWords == 32,
            $"{Cpu.AotStateBytes}/{Cpu.AotStateWords}/{Cpu.AotXmmWord}/{Cpu.AotYmmhWord}/{Cpu.AotVecWords}");
        string? mismatch = cpu.AotLayoutMismatch();
        Check("layout/guard-clean", mismatch == null, mismatch ?? "");

        ulong[] r = (ulong[])Field(cpu, "r")!;
        Check("backing/words", r.Length == Cpu.AotStateWords, r.Length.ToString());

        Span<Vector128<byte>> xv = cpu.AotXmmView();
        Span<Vector128<byte>> yv = cpu.AotYmmHiView();
        Check("view/lanes", xv.Length == 16 && yv.Length == 16, $"{xv.Length}/{yv.Length}");

        // Write through the views, read back from the AotState words, then the reverse.
        for (int i = 0; i < 16; i++)
        {
            xv[i] = Lane(XLo(i), XHi(i));
            yv[i] = Lane(YLo(i), YHi(i));
        }
        bool x2r = true, y2r = true, r2x = true, r2y = true;
        for (int i = 0; i < 16; i++)
        {
            x2r &= r[21 + i * 2] == XLo(i) && r[22 + i * 2] == XHi(i);
            y2r &= r[53 + i * 2] == YLo(i) && r[54 + i * 2] == YHi(i);
            r[21 + i * 2] = XLo(i) ^ Split; r[22 + i * 2] = XHi(i) ^ Split;
            r[53 + i * 2] = YLo(i) ^ Split; r[54 + i * 2] = YHi(i) ^ Split;
        }
        for (int i = 0; i < 16; i++)
        {
            r2x &= Lo(xv[i]) == (XLo(i) ^ Split) && Hi(xv[i]) == (XHi(i) ^ Split);
            r2y &= Lo(yv[i]) == (YLo(i) ^ Split) && Hi(yv[i]) == (YHi(i) ^ Split);
        }
        Check("view/xmm-aliases-r", x2r && r2x, $"view->r={x2r} r->view={r2x}");
        Check("view/ymmh-aliases-r", y2r && r2y, $"view->r={y2r} r->view={r2y}");

        // The 512-byte vector region ends at r[84]: trap_abi/exit_code (r[20]) and budget
        // (r[85]) stay outside both views.
        Check("view/region-bounds",
            r[20] == 0 && r[85] == 0 && r[52] == (XHi(15) ^ Split) && r[84] == (YHi(15) ^ Split),
            $"r20={r[20]:x} r52={r[52]:x} r84={r[84]:x} r85={r[85]:x}");

        // Re-obtained views keep reading the same words (no snapshot, no copy).
        xv[3] = Lane(0xaaaa_bbbb_cccc_ddddUL, 0x0102_0304_0506_0708UL);
        Check("view/reobtained", Lo(cpu.AotXmmView()[3]) == 0xaaaa_bbbb_cccc_ddddUL &&
            r[27] == 0xaaaa_bbbb_cccc_ddddUL && r[28] == 0x0102_0304_0506_0708UL);

        // W1.1: there is no pull step. The pinned words ARE the register file, and AOT
        // exit only marks the shared views loaded+dirty; the lazy-load path decides which
        // copy (Packet / nativeBox vs. the shared view) is authoritative. Prove the shape
        // first, then exercise the lazy-load state machine directly.
        const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
        Check("shape/no-pull-methods",
            typeof(Cpu).GetMethod("PullAotXmm", flags) == null &&
            typeof(Cpu).GetMethod("PullAotYmm", flags) == null);
        Check("shape/no-bridge-flags",
            typeof(Cpu).GetField("aotXmmPending", flags) == null &&
            typeof(Cpu).GetField("aotYmmPending", flags) == null &&
            typeof(Cpu).GetField("aotXmmSynced", flags) == null &&
            typeof(Cpu).GetField("aotYmmSynced", flags) == null);

        void Set(string name, object value) => typeof(Cpu).GetField(name, flags)!.SetValue(cpu, value);
        bool Flag(string name) => (bool)typeof(Cpu).GetField(name, flags)!.GetValue(cpu)!;
        void CallVoid(string name) => typeof(Cpu).GetMethod(name, flags)!.Invoke(cpu, null);
        void CallBool(string name, bool arg) => typeof(Cpu).GetMethod(name, flags)!.Invoke(cpu, new object?[] { arg });

        ulong[] state = (ulong[])Field(cpu, "r")!;
        var packedFlags = typeof(Cpu).GetProperty("flags", flags)!;
        var packedMxcsr = typeof(Cpu).GetProperty("mxcsr", flags)!;
        state[19] = 0x1f8000000202UL;
        packedFlags.SetValue(cpu, 0x243u);
        Check("scalar/flags-preserve-mxcsr", state[19] == 0x1f8000000243UL);
        packedMxcsr.SetValue(cpu, 0x3f80u);
        Check("scalar/mxcsr-preserve-flags", state[19] == 0x3f8000000243UL);
        foreach (var (name, slot) in new[] { ("rip",16), ("fs",17), ("gs",18) })
        {
            var reg = typeof(Cpu).GetProperty(name, flags)!;
            state[slot] = 0x1020304050607080UL;
            Check("scalar/native-" + name, (ulong)reg.GetValue(cpu)! == state[slot]);
            reg.SetValue(cpu, 0xabcdUL);
            Check("scalar/managed-" + name, state[slot] == 0xabcdUL);
        }
        // Load() resets the lazy-load flags. With no nativeBox, Packet supplies the input.
        CallVoid("Load");

        // A missing xmm load pulls the words out of Packet 288..543 into the shared view.
        byte[] pk = (byte[])Field(cpu, "Packet")!;
        for (int i = 0; i < 16; i++) pk[288 + 7 * 16 + i] = (byte)(0x40 + i);
        Set("xmmLoaded", false);
        Set("xmmDirty", false);
        CallBool("EnsureXmm", false);
        bool lazyX = Flag("xmmLoaded") && !Flag("xmmDirty");
        for (int i = 0; i < 16; i++)
            lazyX &= cpu.AotXmmView()[7].GetElement(i) == (byte)(0x40 + i);
        Check("lazy/ensure-xmm-loads-packet", lazyX);

        Set("xmmDirty", false);
        CallBool("EnsureXmm", true);
        Check("lazy/ensure-xmm-dirty-request", Flag("xmmDirty"));

        Set("ymmLoaded", false);
        Set("ymmDirty", false);
        CallBool("EnsureYmm", true);
        Check("lazy/ensure-ymm-dirty-request", Flag("ymmLoaded") && Flag("ymmDirty"));

        // WriteYmmHi/ReadYmmHi keep one copy of the ymm high halves and mark them dirty.
        Set("ymmDirty", false);
        cpu.WriteYmmHi(5, Lane(0x7777_0000_0000_0000UL, 0x8888_0000_0000_0000UL));
        Check("lazy/write-read-ymmhi",
            Flag("ymmDirty") && Lo(cpu.ReadYmmHi(5)) == 0x7777_0000_0000_0000UL && Hi(cpu.ReadYmmHi(5)) == 0x8888_0000_0000_0000UL);

        // An authoritative+dirty shared view drains into Packet through EnsureVec.
        cpu.AotXmmView()[9] = Lane(0x9a9a_0000_0000_0000UL, 0x9b9b_0000_0000_0000UL);
        for (int i = 0; i < 16; i++) pk[288 + 9 * 16 + i] = 0;
        Set("xmmLoaded", true);
        Set("xmmDirty", true);
        Set("vecDirty", false);
        CallBool("EnsureVec", false);
        bool flushX = BinaryPrimitives.ReadUInt64LittleEndian(pk.AsSpan(288 + 9 * 16)) == 0x9a9a_0000_0000_0000UL &&
                      BinaryPrimitives.ReadUInt64LittleEndian(pk.AsSpan(288 + 9 * 16 + 8)) == 0x9b9b_0000_0000_0000UL;
        Check("lazy/ensure-vec-flushes-packet",
            flushX && !Flag("xmmDirty") && Flag("vecDirty"),
            $"xmmDirty={Flag("xmmDirty")} vecDirty={Flag("vecDirty")}");

        // A dirty EnsureVec hands Packet authority back (xmmLoaded=false) without losing words.
        CallBool("EnsureVec", true);
        Check("lazy/ensure-vec-packet-authority", !Flag("xmmLoaded") && Flag("vecDirty"));


        Console.WriteLine($"SUMMARY total={total} failed={failed}");
        return failed == 0 ? 0 : 1;
    }
}
