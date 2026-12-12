// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.InteropServices;

namespace Chrix.G2;

internal sealed class Arm64Vm : IArm64Vm
{
    Engine? cpu;
    ulong epoch;

    public ulong Steps => cpu?.Steps ?? 0;
    public ulong CompiledSteps => cpu?.CompiledSteps ?? 0;

    public Kind StepPacket(nint box, Func<nint, uint, uint, Physical> getRam, uint mib, bool jit,
        ulong serial, ulong budget, ulong count, bool pending, ulong deadline,
        ulong hostCpuVal, out uint dir, out ulong addr, out ulong insn, out ulong left, out ulong cnt)
    {
        cpu ??= new Engine(
            getRam((nint)Marshal.ReadInt64(box, 56), checked((uint)Marshal.ReadInt64(box, 64)), checked((uint)Marshal.ReadInt64(box, 80))),
            jit);
        var s = cpu.S;
        cpu.M.Context(Marshal.ReadInt64(box, 8) is var pgd ? (ulong)pgd : 0, (uint)serial);
        if ((serial >> 32) != (epoch >> 32)) s.ClearReservation();
        epoch = serial;
        s.Put8(Semantics.Cpu, hostCpuVal);
        Marshal.Copy(box + 120, s.Buf, Semantics.Regs, 800);
        s.LoadPc();
        var ev = cpu.Run(budget, count, pending, deadline);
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
