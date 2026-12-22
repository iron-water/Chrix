// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.InteropServices;

namespace Chrix.G2;

internal sealed class Arm64Vm : IArm64Vm
{
    Engine? cpu;
    ulong epoch;

    [DllImport("chrix-device-shim",ExactSpelling=true)]
    static extern nint g2_irq_ptr();

    public ulong Steps => cpu?.Steps ?? 0;
    public ulong CompiledSteps => cpu?.CompiledSteps ?? 0;

    public Kind StepPacket(nint box, Func<nint, ulong, ulong, Physical> getRam, uint mib, bool jit,
        ulong serial, ulong budget, ulong count, bool pending, ulong deadline,
        ulong hostCpuVal, out uint dir, out ulong addr, out ulong insn, out ulong left, out ulong cnt)
    {
        if (cpu == null)
        {
            var ram = getRam(Marshal.ReadIntPtr(box, 56), (ulong)Marshal.ReadInt64(box, 64), (ulong)Marshal.ReadInt64(box, 80));
            ram.EnableArm64();
            cpu = new Engine(ram, jit);
        }
        var s = cpu.S;
        ulong pgd = (ulong)Marshal.ReadInt64(box, 8);
        if (cpu.M.CurrentRoot != pgd || (serial >> 32) != (epoch >> 32)) cpu.ClearArm64Reservation();
        cpu.M.Context(pgd, serial);
        epoch = serial;
        s.Put8(Semantics.Cpu, hostCpuVal);
        Marshal.Copy(box + 120, s.Buf, Semantics.Regs, 800);
        s.LoadPc();
        // The native IRQ word belongs to this rendezvous thread and is used only
        // until the current managed slice returns, never across a kernel resume.
        var ev = cpu.Run(budget, count, pending, deadline, cpu.M.Ram.IsSmp ? g2_irq_ptr() : 0);
        s.SavePc();
        Marshal.Copy(s.Buf, Semantics.Regs, box + 120, 800);
        dir = cpu.Direction;
        addr = cpu.Address;
        insn = cpu.Instruction;
        left = cpu.Left;
        cnt = cpu.Count;
        return ev;
    }
}
