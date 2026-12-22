// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Runtime.Intrinsics.X86;
using Chrix.G2;
using Chrix.X64;
internal static class HostMathCases{
    static void Need(bool ok,string why){if(!ok)throw new InvalidDataException("physical math: "+why);}
    internal static void Run(){byte[] ram=new byte[10*4096];var cpu=new Cpu(new Physical(ram));Need(cpu.EnableHostMath(),"paired native helper not loaded");
        void Map(int page,int slot,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(page*4096+slot*8),value);
        void S(int off,ulong v)=>BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(off),v);ulong G(int off)=>BinaryPrimitives.ReadUInt64LittleEndian(cpu.Packet.AsSpan(off));
        for(int i=1;i<4;i++)Map(i,0,(ulong)((i+1)<<10)|1);Map(4,4,(5UL<<10)|0x5b);Map(4,6,(7UL<<10)|0xd7);cpu.M.Context(4096,1);
        void Arm(byte[] b){b.CopyTo(ram,5*4096);S(256,0x4000);}Kind Step(params byte[] b){Arm(b);return cpu.Run(1,0,false,ulong.MaxValue);}
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(276),0x58465033);var host=X86Base.CpuId(0,0);S(0,0);Need(Step(0x0f,0xa2)==Kind.Budget&&G(96)==(uint)host.Ebx&&G(88)==(uint)host.Edx&&G(80)==(uint)host.Ecx,"truthful physical provider");
        S(0,0x40000000);Step(0x0f,0xa2);Need(G(96)==0x69726843&&G(80)==0x72695678&&G(88)==0x55504374,"Chrix virtual identity");S(0,1);Step(0x0f,0xa2);Need((G(88)&0x07808101)==0x07808101&&(G(80)&0x1c000000)==0,"mandatory bits present; no AVX/XSAVE claims");
        S(544,0x37f);Need(Step(0xd9,0xe8)==Kind.Budget&&Step(0xd9,0xfa)==Kind.Budget,"x87 FLD1+FSQRT");Need(G(576)==1UL<<63&&(G(584)&65535)==0x3fff&&G(552)==0x4000,"guest-only FIP and correct ST0");
        S(0,0x6000);Need(Step(0xdd,0x30)==Kind.Budget&&cpu.Packet[548]==0,"FNSAVE resets");Need(Step(0xdd,0x20)==Kind.Budget&&cpu.Packet[548]==128&&G(576)==1UL<<63,"FRSTOR logical stack and FTW");
        // SIMD aliasing: implicit XMM0 is *the original* mask, not DEST after assignment.
        if(Sse41.IsSupported){S(288,0x8000000080000000);S(296,0);S(304,0xff00ff00ff00ff00);S(312,ulong.MaxValue);Need(Step(0x66,0x0f,0x38,0x10,0xc1)==Kind.Budget&&G(288)==0xff000000ff000000&&G(296)==0,"PBLENDVB XMM0 alias");}
        if (Sse42.IsSupported) {
            // Equal ordered, as used by Go bytealg.Index. Test both index and mask
            // destinations, explicit and implicit lengths, with and without REX.W.
            "--ab------------"u8.CopyTo(ram.AsSpan(7*4096+3));
            S(304,0x6261); S(312,0);
            foreach (bool wide in new[]{false,true}) foreach (byte op in new byte[]{0x60,0x61,0x62,0x63}) {
                byte[] ins = wide ? [0x66,0x48,0x0f,0x3a,op,0x0b,0x0c] : [0x66,0x0f,0x3a,op,0x0b,0x0c];
                S(0,2); S(88,16); S(96,0x6003); S(80,77); S(288,99); S(296,99);
                Need(Step(ins)==Kind.Budget && ((op&1)==1 ? G(80)==2 : G(288)==4 && G(296)==0),"unaligned string compare");
                S(96,0x6ff8); S(80,77); S(288,99); S(296,99);
                Need(Step(ins)==Kind.Fault && cpu.Address==0x7000 && G(256)==0x4000 && G(80)==77 && G(288)==99 && G(296)==99,
                    "unmapped second page of string compare must fault before writeback");
            }
            S(96,0x6003);
            Need(Step(0x66,0x0f,0x6f,0x0b)==Kind.Misaligned,"MOVDQA retains its alignment requirement");
        }
        S(0,0x6ff8);S(288,123);S(296,456);Need(Step(0x0f,0x11,0x00)==Kind.Fault&&cpu.Address==0x7000&&ram.AsSpan(8*4096-8,8).SequenceEqual(new byte[8]),"split MOVUPS must not publish half a write");
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(268),0x1d80);S(288,0x3ff0000000000000);S(304,0);Need(Step(0xf2,0x0f,0x5e,0xc1)==Kind.Illegal&&cpu.Instruction==0x58443634584d0004&&G(288)==0x3ff0000000000000&&G(256)==0x4000,"faulted DIVSD does not commit");
        Console.WriteLine("PASS native discovery, x87 stack+environment, implicit XMM alias, precise faults and same-ISA math");
    }
}
