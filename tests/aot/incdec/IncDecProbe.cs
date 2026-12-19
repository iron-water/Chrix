// SPDX-License-Identifier: GPL-2.0-or-later
// INC/DEC + short Jcc reference probe on the plain C# interpreter tier (EnableBlocks=false).
//
// stdin: one case per line, five space-separated fields
//     width(1|2|4|8)  inc|dec  cc(0..15)  rax(hex, no 0x)  cf(0|1)          e.g. "1 inc 4 ff 1"
// Each case writes a fresh code fragment at 0x4000 and retires exactly two instructions
//     INC|DEC AL/AX/EAX/RAX ; Jcc rel8(+2) ; ud2
// then prints exactly one line with five space-separated numbers
//     <final full RAX> <full RFLAGS> <RSP> <RIP> <taken 0|1>   (integers in lowercase hex,
//     taken as 0|1)
// The same Cpu/MMU/RAM instance is reused for every line. Any malformed line, unexpected
// retirement count/kind, illegal PC or changed RSP writes to stderr and exits non-zero.
using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Chrix.G2;
using Chrix.X64;

internal static class IncDecProbe
{
    const ulong Code = 0x4000, StackTop = 0x7800;
    const ulong RflagsIdle = 0x202; // IF + bit1, CF is added from the case
    const uint FlagMask = 0x8d5;    // CF|PF|AF|ZF|SF|OF

    static void Need(bool ok, string why)
    {
        if (!ok) throw new InvalidDataException("incdec probe: " + why);
    }

    static void Pte(byte[] ram, int frame, int index, ulong value) =>
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(frame * 4096 + index * 8), value);

    // PML4 -> PDPT -> PD -> PT, VA 0x4000 = RX code (frame 5), VA 0x7000 = RW stack (frame 6).
    static (Cpu Cpu, byte[] Ram) Machine()
    {
        var ram = new byte[9 * 4096];
        for (int n = 1; n <= 3; n++) Pte(ram, n, 0, (ulong)((n + 1) << 10) | 1);
        Pte(ram, 4, 4, (5UL << 10) | 0x5b);
        Pte(ram, 4, 7, (6UL << 10) | 0xd7);
        var cpu = new Cpu(new Physical(ram)) { EnableBlocks = false, EnableIl = false };
        Need(!cpu.EnableBlocks, "block tier must stay disabled");
        cpu.M.Context(4096, 1);
        return (cpu, ram);
    }

    static void Set(Cpu c, int offset, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(c.Packet.AsSpan(offset), v);
    static ulong Get(Cpu c, int offset) => BinaryPrimitives.ReadUInt64LittleEndian(c.Packet.AsSpan(offset));

    // INC/DEC r (AL/AX/EAX/RAX), then Jcc rel8 +2 that jumps over the ud2 tripwire.
    static byte[] Fragment(int width, bool inc, int cc)
    {
        byte modrm = (byte)(inc ? 0xc0 : 0xc8); // /0 = INC, /1 = DEC, mod=11, rm=000
        byte[] alu = width switch
        {
            1 => new byte[] { 0xfe, modrm },              // INC/DEC r/m8  -> AL
            2 => new byte[] { 0x66, 0xff, modrm },        // INC/DEC r/m16 -> AX
            4 => new byte[] { 0xff, modrm },              // INC/DEC r/m32 -> EAX
            8 => new byte[] { 0x48, 0xff, modrm },        // INC/DEC r/m64 -> RAX
            _ => throw new InvalidDataException("incdec probe: width must be 1, 2, 4 or 8")
        };
        return [.. alu, (byte)(0x70 + cc), 0x02, 0x0f, 0x0b];
    }

    // Jcc condition from the architectural flags (CF/PF/ZF/SF/OF); cc bit0 = invert.
    static bool Condition(int cc, uint flags)
    {
        bool cf = (flags & 1) != 0, pf = (flags & 4) != 0, zf = (flags & 0x40) != 0;
        bool sf = (flags & 0x80) != 0, of = (flags & 0x800) != 0;
        bool b = (cc >> 1) switch
        {
            0 => of, 1 => cf, 2 => zf, 3 => cf || zf,
            4 => sf, 5 => pf, 6 => sf != of, _ => zf || sf != of
        };
        return (cc & 1) == 0 ? b : !b;
    }

    static (int Width, bool Inc, int Cc, ulong Rax, bool Cf) Parse(string line, int number)
    {
        string[] f = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (f.Length != 5) throw new InvalidDataException($"line {number}: expected 5 fields, got {f.Length}");
        int width = f[0] switch { "1" => 1, "2" => 2, "4" => 4, "8" => 8, _ => throw new InvalidDataException($"line {number}: width must be 1, 2, 4 or 8") };
        bool inc = f[1] switch { "inc" => true, "dec" => false, _ => throw new InvalidDataException($"line {number}: op must be inc or dec") };
        if (!int.TryParse(f[2], NumberStyles.None, CultureInfo.InvariantCulture, out int cc) || cc > 15 ||
            f[2] != cc.ToString(CultureInfo.InvariantCulture))
            throw new InvalidDataException($"line {number}: condition code must be decimal 0..15");
        string hex = f[3];
        if (hex.Length is 0 or > 16) throw new InvalidDataException($"line {number}: initial RAX must be 1..16 hex digits without 0x");
        foreach (char ch in hex)
            if (!char.IsAsciiHexDigit(ch)) throw new InvalidDataException($"line {number}: initial RAX must be hex digits without 0x");
        ulong rax = ulong.Parse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
        bool cf = f[4] switch { "0" => false, "1" => true, _ => throw new InvalidDataException($"line {number}: CF must be 0 or 1") };
        return (width, inc, cc, rax, cf);
    }

    static (ulong Rax, uint Flags, ulong Rsp, ulong Rip, int Taken) Step(Cpu cpu, byte[] ram, int width, bool inc, int cc, ulong rax, bool cf)
    {
        byte[] code = Fragment(width, inc, cc);
        Array.Clear(ram, 5 * 4096, 32);
        code.CopyTo(ram, 5 * 4096);

        Set(cpu, 0, rax);                       // RAX
        Set(cpu, 248, StackTop);                // RSP (unused by these two instructions)
        Set(cpu, 256, Code);                    // RIP
        Set(cpu, 264, RflagsIdle | (cf ? 1UL : 0UL));
        Kind ev = cpu.Run(2, 0, false, ulong.MaxValue);
        Need(ev == Kind.Budget, $"expected Kind.Budget after two instructions, got {ev}");
        Need(cpu.Count == 2, $"expected exactly 2 retired instructions, got {cpu.Count}");
        Need(cpu.BlockSteps == 0, "block tier retired instructions while EnableBlocks=false");

        ulong pc = Get(cpu, 256), past = Code + (ulong)code.Length, fall = past - 2;
        Need(pc == past || pc == fall, $"illegal PC 0x{pc:x}: expected 0x{fall:x} (not taken) or 0x{past:x} (taken)");
        ulong rsp = Get(cpu, 248);
        Need(rsp == StackTop, $"RSP changed from 0x{StackTop:x} to 0x{rsp:x}");
        int taken = pc == past ? 1 : 0;
        uint rflags = (uint)Get(cpu, 264);
        Need(Condition(cc, rflags & FlagMask) == (taken == 1), $"Jcc {cc} outcome disagrees with flags 0x{rflags:x}");
        return (Get(cpu, 0), rflags, rsp, pc, taken);
    }

    static int Main()
    {
        try
        {
            var (cpu, ram) = Machine();
            var text = new StringBuilder();
            int cases = 0;
            string? line;
            while ((line = Console.ReadLine()) != null)
            {
                cases++;
                var (width, inc, cc, rax, cf) = Parse(line, cases);
                var (final, flags, rsp, rip, taken) = Step(cpu, ram, width, inc, cc, rax, cf);
                text.Append(final.ToString("x", CultureInfo.InvariantCulture)).Append(' ')
                    .Append(flags.ToString("x", CultureInfo.InvariantCulture)).Append(' ')
                    .Append(rsp.ToString("x", CultureInfo.InvariantCulture)).Append(' ')
                    .Append(rip.ToString("x", CultureInfo.InvariantCulture)).Append(' ')
                    .Append(taken.ToString(CultureInfo.InvariantCulture)).Append('\n');
            }
            Need(cases > 0, "no probe cases on stdin");
            Console.Out.Write(text.ToString());
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"FAIL: {ex.GetType().Name}: {ex.Message}");
            return 1;
        }
    }
}
