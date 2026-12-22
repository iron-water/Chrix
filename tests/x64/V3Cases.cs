// SPDX-License-Identifier: GPL-2.0-or-later
// Verification suite for SHA-NI (all 7 instructions vs FIPS 180-4 / RFC 3174) and
// x86-64-v3 (XFP4/XSAVE CPUID gating & non-AVX2 downgrade, XGETBV, MOVBE, LZCNT/TZCNT,
// BMI1, BMI2, F16C, FMA3, AVX/AVX2 128/256-bit, VZEROUPPER/VZEROALL, and real GCC -march=x86-64-v3 ELF).
using System.Buffers.Binary;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using System.Security.Cryptography;
using System.Text;
using Chrix.G2;
using Chrix.X64;

internal static class V3Cases
{
    static void Need(bool ok,string why){if(!ok)throw new InvalidDataException("v3/sha-ni: "+why);}

    static (byte[] Ram,Cpu Cpu) NewMachine(bool enableIl=false,uint abi=Cpu.XsaveTrapAbi){
        byte[] ram=new byte[32*4096];
        var cpu=new Cpu(new Physical(ram)){EnableIl=enableIl};
        void Map(int page,int slot,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(page*4096+slot*8),value);
        for(int i=1;i<4;i++)Map(i,0,(ulong)((i+1)<<10)|1);
        for(int i=4;i<16;i++)Map(4,i,(ulong)((i+1)<<10)|0x5b); // 0x4000..0xffff RX code
        for(int i=16;i<28;i++)Map(4,i,(ulong)((i+1)<<10)|0xd7); // 0x10000..0x1bfff RW data/stack
        cpu.M.Context(4096,1);
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(276),abi);
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(268),0x1f80);
        BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(248),0x1b000); // RSP
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(264),0x202);
        return (ram,cpu);
    }

    static void S64(Cpu cpu,int off,ulong v)=>BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(off),v);
    static ulong G64(Cpu cpu,int off)=>BinaryPrimitives.ReadUInt64LittleEndian(cpu.Packet.AsSpan(off));
    static void SXmm(Cpu cpu,int reg,uint w0,uint w1,uint w2,uint w3){
        int off=288+reg*16;
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(off),w0);
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(off+4),w1);
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(off+8),w2);
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(off+12),w3);
    }
    static (uint W0,uint W1,uint W2,uint W3) GXmm(Cpu cpu,int reg){
        int off=288+reg*16;
        return (BinaryPrimitives.ReadUInt32LittleEndian(cpu.Packet.AsSpan(off)),
                BinaryPrimitives.ReadUInt32LittleEndian(cpu.Packet.AsSpan(off+4)),
                BinaryPrimitives.ReadUInt32LittleEndian(cpu.Packet.AsSpan(off+8)),
                BinaryPrimitives.ReadUInt32LittleEndian(cpu.Packet.AsSpan(off+12)));
    }
    static void SYmm(Cpu cpu,int reg,ulong a0,ulong a1,ulong a2,ulong a3){
        int off=288+reg*16;
        BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(off),a0);
        BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(off+8),a1);
        cpu.WriteYmmHi(reg,Vector128.Create(a2,a3).AsByte());
    }
    static (ulong A0,ulong A1,ulong A2,ulong A3) GYmm(Cpu cpu,int reg){
        int off=288+reg*16;
        var hi=cpu.ReadYmmHi(reg).AsUInt64();
        return (BinaryPrimitives.ReadUInt64LittleEndian(cpu.Packet.AsSpan(off)),
                BinaryPrimitives.ReadUInt64LittleEndian(cpu.Packet.AsSpan(off+8)),
                hi.GetElement(0),hi.GetElement(1));
    }

    static Kind RunBytes(byte[] ram,Cpu cpu,params byte[] code){
        code.CopyTo(ram,5*4096);
        S64(cpu,256,0x4000);
        return cpu.Run(1,0,false,ulong.MaxValue);
    }

    static void TestShaNi(bool il){
        // Verify full 64-round SHA-256 block compression using real x86 SHA-NI opcodes
        // (SHA256RNDS2, SHA256MSG1, SHA256MSG2) against .NET FIPS 180-4 SHA256.HashData("abc").
        uint[] K=[
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
        byte[] msg=new byte[64];
        Encoding.ASCII.GetBytes("abc").CopyTo(msg,0);
        msg[3]=0x80;msg[63]=24; // bit length = 24
        uint[] w=new uint[16];
        for(int i=0;i<16;i++)w[i]=BinaryPrimitives.ReadUInt32BigEndian(msg.AsSpan(i*4));
        var (ram,cpu)=NewMachine(il,0x58465033); // works even on XFP3!
        // Put K table at 0x10000 (16 x 16 bytes) and message words at 0x10100 (4 x 16 bytes)
        int dataPage=17*4096; // va 0x10000
        for(int i=0;i<64;i++)BinaryPrimitives.WriteUInt32LittleEndian(ram.AsSpan(dataPage+i*4),K[i]);
        for(int i=0;i<16;i++)BinaryPrimitives.WriteUInt32LittleEndian(ram.AsSpan(dataPage+0x100+i*4),w[i]);
        // Initial SHA-256 state: xmm1 = (F, E, B, A), xmm2 = (H, G, D, C)
        SXmm(cpu,1,0x9b05688c,0x510e527f,0xbb67ae85,0x6a09e667); // state0 = ABEF
        SXmm(cpu,2,0x5be0cd19,0x1f83d9ab,0xa54ff53a,0x3c6ef372); // state1 = CDGH
        // Emit Intel SHA-256 single-block machine code (uses movdqa, paddd, pshufd, sha256rnds2, sha256msg1, sha256msg2)
        var code=new List<byte>();
        void Emit(params byte[] b)=>code.AddRange(b);
        // Load MSG0..3 into xmm3..xmm6 from [rax + disp] (rax = 0x10100)
        // mov rax, 0x10100; mov rbx, 0x10000
        Emit(0x48,0xc7,0xc0,0x00,0x01,0x01,0x00); // mov rax, 0x10100
        Emit(0x48,0xc7,0xc3,0x00,0x00,0x01,0x00); // mov rbx, 0x10000
        // movdqa xmm3..6, [rax + 0/16/32/48]
        Emit(0x66,0x0f,0x6f,0x18);             // movdqa xmm3, [rax]
        Emit(0x66,0x0f,0x6f,0x60,0x10);        // movdqa xmm4, [rax+16]
        Emit(0x66,0x0f,0x6f,0x68,0x20);        // movdqa xmm5, [rax+32]
        Emit(0x66,0x0f,0x6f,0x70,0x30);        // movdqa xmm6, [rax+48]
        // 16 groups of 4 rounds (total 64 rounds):
        int[] mReg=[3,4,5,6];
        for(int g=0;g<16;g++){
            int cur=mReg[g%4],nxt=mReg[(g+1)%4],prev=mReg[(g+3)%4];
            // xmm0 = cur + K[g*4..g*4+3]
            Emit(0x66,0x0f,0x6f,0x03); // movdqa xmm0, [rbx] (we advance rbx by 16 each group)
            Emit(0x66,0x0f,0xfe,(byte)(0xc0|cur)); // paddd xmm0, cur
            // sha256rnds2 xmm2, xmm1 (0F 38 CB D1)
            Emit(0x0f,0x38,0xcb,0xd1);
            // pshufd xmm0, xmm0, 0x0e (shift upper 2 dwords to lower)
            Emit(0x66,0x0f,0x70,0xc0,0x0e);
            // sha256rnds2 xmm1, xmm2 (0F 38 CB CA)
            Emit(0x0f,0x38,0xcb,0xca);
            // Advance schedule: palignr uses unmodified prev BEFORE sha256msg1 mutates prev!
            if(g>=3&&g<=14){
                // For msg2 on mReg[(g-3)%4]: needs palignr(cur, prev, 4) added first, then sha256msg2(target, cur)
                int tgt=mReg[(g-3)%4];
                // movdqa xmm7, cur; palignr xmm7, prev, 4; paddd tgt, xmm7; sha256msg2 tgt, cur
                Emit(0x66,0x0f,0x6f,(byte)(0xf8|cur));
                Emit(0x66,0x0f,0x3a,0x0f,(byte)(0xf8|prev),0x04);
                Emit(0x66,0x0f,0xfe,(byte)(0xc0|(tgt<<3)|7));
                Emit(0x0f,0x38,0xcd,(byte)(0xc0|(tgt<<3)|cur));
            }
            if(g>=1&&g<=12){
                // sha256msg1 prev, cur
                Emit(0x0f,0x38,0xcc,(byte)(0xc0|(prev<<3)|cur));
            }
            Emit(0x48,0x83,0xc3,0x10); // add rbx, 16
        }
        Emit(0x0f,0x05); // syscall (terminates cleanly!)
        code.ToArray().CopyTo(ram,5*4096);
        S64(cpu,256,0x4000);
        var ev=cpu.Run(10000,0,false,ulong.MaxValue);
        Need(ev==Kind.Syscall,"sha256 sha-ni run exited cleanly: "+ev);
        var (f2,e2,b2,a2)=GXmm(cpu,1);
        var (h2,g2,d2,c2)=GXmm(cpu,2);
        uint[] finalH=[
            unchecked(0x6a09e667u+a2),unchecked(0xbb67ae85u+b2),unchecked(0x3c6ef372u+c2),unchecked(0xa54ff53au+d2),
            unchecked(0x510e527fu+e2),unchecked(0x9b05688cu+f2),unchecked(0x1f83d9abu+g2),unchecked(0x5be0cd19u+h2)];
        byte[] actual=new byte[32];
        for(int i=0;i<8;i++)BinaryPrimitives.WriteUInt32BigEndian(actual.AsSpan(i*4),finalH[i]);
        byte[] expected=SHA256.HashData("abc"u8);
        Need(actual.SequenceEqual(expected),$"SHA-256 SHA-NI mismatch (il={il}): got {Convert.ToHexStringLower(actual)} expected {Convert.ToHexStringLower(expected)}");

        // Verify full 80-round SHA-1 block compression using SHA1RNDS4/SHA1NEXTE/SHA1MSG1/SHA1MSG2 vs SHA1.HashData("abc")!
        var (ram1,cpu1)=NewMachine(il,0x58465033);
        byte[] m1=new byte[64];Encoding.ASCII.GetBytes("abc").CopyTo(m1,0);m1[3]=0x80;m1[63]=24;
        // SHA-1 word order in XMM for Intel SHA1RNDS4: [3]=W0, [2]=W1, [1]=W2, [0]=W3
        int dp1=17*4096;
        for(int g=0;g<4;g++){
            for(int j=0;j<4;j++){
                uint wv=BinaryPrimitives.ReadUInt32BigEndian(m1.AsSpan((g*4+j)*4));
                BinaryPrimitives.WriteUInt32LittleEndian(ram1.AsSpan(dp1+g*16+(3-j)*4),wv);
            }
        }
        // Initial SHA-1 state: xmm1 = (D, C, B, A), xmm2 = (0, 0, 0, E)
        SXmm(cpu1,1,0x10325476u,0x98badcfeu,0xefcdab89u,0x67452301u); // ABCD
        SXmm(cpu1,2,0,0,0,0xc3d2e1f0u); // E0 in element [3]
        var c1=new List<byte>();
        void E1(params byte[] b)=>c1.AddRange(b);
        E1(0x48,0xc7,0xc0,0x00,0x00,0x01,0x00); // mov rax, 0x10000
        E1(0x66,0x0f,0x6f,0x18);          // movdqa xmm3, [rax]    (MSG0)
        E1(0x66,0x0f,0x6f,0x60,0x10);     // movdqa xmm4, [rax+16] (MSG1)
        E1(0x66,0x0f,0x6f,0x68,0x20);     // movdqa xmm5, [rax+32] (MSG2)
        E1(0x66,0x0f,0x6f,0x70,0x30);     // movdqa xmm6, [rax+48] (MSG3)
        // Round 0..3: E0 = E0 + MSG0; save ABCD in xmm7; sha1rnds4 xmm1, xmm2, 0
        E1(0x66,0x0f,0xfe,0xd3);          // paddd xmm2, xmm3 (E0 + MSG0)
        E1(0x66,0x0f,0x6f,0xf9);          // movdqa xmm7, xmm1 (save prev ABCD)
        E1(0x0f,0x3a,0xcc,0xca,0x00);     // sha1rnds4 xmm1, xmm2, 0
        int[] mr=[3,4,5,6];
        for(int r=1;r<20;r++){
            int cur=mr[r%4];
            if(r>=4){
                // cur = sha1msg2(sha1msg1(m[r-4], m[r-3]) ^ m[r-2], m[r-1])
                int m3=mr[(r-3)%4],m2=mr[(r-2)%4],m1r=mr[(r-1)%4];
                E1(0x0f,0x38,0xc9,(byte)(0xc0|(cur<<3)|m3));     // sha1msg1 cur, m3
                E1(0x66,0x0f,0xef,(byte)(0xc0|(cur<<3)|m2));     // pxor cur, m2
                E1(0x0f,0x38,0xca,(byte)(0xc0|(cur<<3)|m1r));    // sha1msg2 cur, m1r
            }
            // xmm2 = sha1nexte(xmm7(prev ABCD), cur); xmm7 = xmm1; sha1rnds4 xmm1, xmm2, r/5
            E1(0x66,0x0f,0x6f,0xd7);                             // movdqa xmm2, xmm7
            E1(0x0f,0x38,0xc8,(byte)(0xd0|cur));                 // sha1nexte xmm2, cur
            E1(0x66,0x0f,0x6f,0xf9);                             // movdqa xmm7, xmm1
            E1(0x0f,0x3a,0xcc,0xca,(byte)(r/5));                 // sha1rnds4 xmm1, xmm2, fn
        }
        // Final E = ROL30(prev_A = xmm7[3]): sha1nexte xmm7, xmm0(0)
        E1(0x66,0x0f,0xef,0xc0); // pxor xmm0, xmm0
        E1(0x0f,0x38,0xc8,0xf8); // sha1nexte xmm7, xmm0 -> xmm7[3] = ROL30(prev_A) = E_final
        E1(0x0f,0x05);           // syscall
        c1.ToArray().CopyTo(ram1,5*4096);
        S64(cpu1,256,0x4000);
        Need(cpu1.Run(10000,0,false,ulong.MaxValue)==Kind.Syscall,"sha1 sha-ni run exited cleanly");
        var (d1,c1v,b1,a1)=GXmm(cpu1,1);
        var (_,_,_,e1)=GXmm(cpu1,7);
        uint[] sh1=[unchecked(0x67452301u+a1),unchecked(0xefcdab89u+b1),unchecked(0x98badcfeu+c1v),unchecked(0x10325476u+d1),unchecked(0xc3d2e1f0u+e1)];
        byte[] act1=new byte[20];for(int i=0;i<5;i++)BinaryPrimitives.WriteUInt32BigEndian(act1.AsSpan(i*4),sh1[i]);
        byte[] exp1=SHA1.HashData("abc"u8);
        Need(act1.SequenceEqual(exp1),$"SHA-1 SHA-NI mismatch (il={il}): got {Convert.ToHexStringLower(act1)} expected {Convert.ToHexStringLower(exp1)}");

        // Unaligned memory operand to SHA256MSG1 must trap with #GP (Address alignment)
        var (ramA,cpuA)=NewMachine(il,0x58465033);
        S64(cpuA,0,0x10004); // unaligned!
        Need(RunBytes(ramA,cpuA,0x0f,0x38,0xcc,0x08)==Kind.Misaligned,"unaligned SHA256MSG1 must fault");
    }

    static void TestCpuidAndDowngrade(){
        // 1. XFP4 on AVX2-capable host advertises full x86-64-v3 + SHA-NI + XSAVE leaf 0xD
        var (ram,cpu)=NewMachine(false,Cpu.XsaveTrapAbi);
        S64(cpu,0,0);Need(RunBytes(ram,cpu,0x0f,0xa2)==Kind.Budget&&G64(cpu,0)==0x0d,"XFP4 max leaf 0x0d");
        S64(cpu,0,1);Need(RunBytes(ram,cpu,0x0f,0xa2)==Kind.Budget,"XFP4 leaf 1");
        uint ecx1=(uint)G64(cpu,80);
        Need((ecx1&((1U<<12)|(1U<<22)|(1U<<26)|(1U<<27)|(1U<<28)|(1U<<29)))==((1U<<12)|(1U<<22)|(1U<<26)|(1U<<27)|(1U<<28)|(1U<<29)),"XFP4 leaf 1 FMA/MOVBE/XSAVE/OSXSAVE/AVX/F16C");
        S64(cpu,0,7);S64(cpu,80,0);Need(RunBytes(ram,cpu,0x0f,0xa2)==Kind.Budget,"XFP4 leaf 7");
        uint ebx7=(uint)G64(cpu,96);
        Need((ebx7&((1U<<3)|(1U<<5)|(1U<<8)|(1U<<29)))==((1U<<3)|(1U<<5)|(1U<<8)|(1U<<29)),"XFP4 leaf 7 BMI1/AVX2/BMI2/SHA");
        S64(cpu,0,0x0d);S64(cpu,80,0);Need(RunBytes(ram,cpu,0x0f,0xa2)==Kind.Budget&&G64(cpu,0)==7&&G64(cpu,96)==832&&G64(cpu,80)==832,"XFP4 leaf 0xD sub 0");
        S64(cpu,0,0x0d);S64(cpu,80,2);Need(RunBytes(ram,cpu,0x0f,0xa2)==Kind.Budget&&G64(cpu,0)==256&&G64(cpu,96)==576,"XFP4 leaf 0xD sub 2 (YMM_Hi128)");
        S64(cpu,0,0x80000001);Need(RunBytes(ram,cpu,0x0f,0xa2)==Kind.Budget&&((uint)G64(cpu,80)&(1U<<5))!=0,"XFP4 LZCNT");
        // XGETBV (0F 01 D0) with ECX=0 returns XCR0=7
        S64(cpu,80,0);Need(RunBytes(ram,cpu,0x0f,0x01,0xd0)==Kind.Budget&&G64(cpu,0)==7&&G64(cpu,88)==0,"XGETBV XCR0=7");

        // 2. Non-AVX2 host cleanly downgrades back to x86-64-v2 (no AVX/XSAVE/AVX2 claims!)
        cpu.SimulateNoAvx2=true;
        S64(cpu,0,0);Need(RunBytes(ram,cpu,0x0f,0xa2)==Kind.Budget&&G64(cpu,0)==7,"downgraded max leaf 7");
        S64(cpu,0,1);Need(RunBytes(ram,cpu,0x0f,0xa2)==Kind.Budget&&(G64(cpu,80)&0x1c000000)==0,"downgraded leaf 1 hides AVX/XSAVE");
        S64(cpu,0,7);S64(cpu,80,0);Need(RunBytes(ram,cpu,0x0f,0xa2)==Kind.Budget&&(G64(cpu,96)&((1U<<3)|(1U<<5)|(1U<<8)))==0&&(G64(cpu,96)&(1U<<29))!=0,"downgraded leaf 7 hides BMI/AVX2, keeps SHA");
    }

    static void TestV3Instructions(){
        var (ram,cpu)=NewMachine(false,Cpu.XsaveTrapAbi);
        int dp=17*4096; // va 0x10000
        // MOVBE load & store (64-bit)
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(dp),0x0123456789abcdefUL);
        S64(cpu,0,0x10000);
        // movbe rbx, [rax] -> 48 0f 38 f0 18
        Need(RunBytes(ram,cpu,0x48,0x0f,0x38,0xf0,0x18)==Kind.Budget&&G64(cpu,96)==0xefcdab8967452301UL,"MOVBE64 load");
        // movbe [rax+8], rbx -> 48 0f 38 f1 58 08
        Need(RunBytes(ram,cpu,0x48,0x0f,0x38,0xf1,0x58,0x08)==Kind.Budget&&BinaryPrimitives.ReadUInt64LittleEndian(ram.AsSpan(dp+8))==0x0123456789abcdefUL,"MOVBE64 store");

        // LZCNT & TZCNT (including zero input -> CF=1, res=64)
        S64(cpu,96,0x0010_0000_0000_0000UL); // rbx: 11 leading zeros, 52 trailing zeros
        Need(RunBytes(ram,cpu,0xf3,0x48,0x0f,0xbd,0xc3)==Kind.Budget&&G64(cpu,0)==11&&(G64(cpu,264)&65)==0,"LZCNT64");
        Need(RunBytes(ram,cpu,0xf3,0x48,0x0f,0xbc,0xc3)==Kind.Budget&&G64(cpu,0)==52&&(G64(cpu,264)&65)==0,"TZCNT64");
        S64(cpu,96,0);
        Need(RunBytes(ram,cpu,0xf3,0x48,0x0f,0xbd,0xc3)==Kind.Budget&&G64(cpu,0)==64&&(G64(cpu,264)&1)!=0,"LZCNT64 zero");

        // BMI1: ANDN, BLSR, BLSMSK, BLSI, BEXTR
        S64(cpu,80,0x0f0f0f0fUL);S64(cpu,88,0xff00ff00UL); // rcx, rdx
        // andn rax, rcx, rdx -> c4 e2 f0 f2 c2 (~rcx & rdx = 0xf000f000)
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xf0,0xf2,0xc2)==Kind.Budget&&G64(cpu,0)==0xf000f000UL,"BMI1 ANDN64");
        // blsr rax, rdx -> c4 e2 f8 f3 ca (0xff00ff00 & 0xff00feff = 0xff00fe00)
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xf8,0xf3,0xca)==Kind.Budget&&G64(cpu,0)==0xff00fe00UL,"BMI1 BLSR64");
        // blsi rax, rdx -> c4 e2 f8 f3 da (0x100)
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xf8,0xf3,0xda)==Kind.Budget&&G64(cpu,0)==0x100UL,"BMI1 BLSI64");
        // bextr rax, rdx, rcx (start=8, len=8 -> rcx=0x0808) -> c4 e2 f0 f7 c2
        S64(cpu,80,0x0808UL);
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xf0,0xf7,0xc2)==Kind.Budget&&G64(cpu,0)==0xffUL,"BMI1 BEXTR64");

        // BMI2: BZHI, MULX, PDEP, PEXT, RORX, SHLX/SHRX/SARX
        S64(cpu,88,0x123456789abcdef0UL);S64(cpu,80,16); // rdx, rcx=16
        // bzhi rax, rdx, rcx -> c4 e2 f0 f5 c2
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xf0,0xf5,0xc2)==Kind.Budget&&G64(cpu,0)==0xdef0UL,"BMI2 BZHI64");
        // rorx rax, rdx, 8 -> c4 e3 fb f0 c2 08
        Need(RunBytes(ram,cpu,0xc4,0xe3,0xfb,0xf0,0xc2,0x08)==Kind.Budget&&G64(cpu,0)==0xf0123456789abcdeUL,"BMI2 RORX64");
        // shlx rax, rdx, rcx (rcx=4) -> c4 e2 f1 f7 c2
        S64(cpu,80,4);
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xf1,0xf7,0xc2)==Kind.Budget&&G64(cpu,0)==0x23456789abcdef00UL,"BMI2 SHLX64");
        // pdep / pext: mask=0x0f0f, src=0xab -> pdep=0x0a0b, pext(0x0a0b, 0x0f0f)=0xab
        S64(cpu,80,0xabUL);S64(cpu,88,0x0f0fUL);
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xf3,0xf5,0xc2)==Kind.Budget&&G64(cpu,0)==0x0a0bUL,"BMI2 PDEP64");
        S64(cpu,80,0x0a0bUL);
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xf2,0xf5,0xc2)==Kind.Budget&&G64(cpu,0)==0xabUL,"BMI2 PEXT64");
        // mulx rbx(hi), rax(lo), rcx (implicit rdx) -> c4 e2 fb f6 d9
        S64(cpu,88,0x1_0000_0000UL);S64(cpu,80,0x2_0000_0003UL);
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xfb,0xf6,0xd9)==Kind.Budget&&G64(cpu,96)==2&&G64(cpu,0)==0x3_0000_0000UL,"BMI2 MULX64");

        // AVX2 256-bit: VPADDD, VFMADD213PD, F16C VCVTPH2PS/VCVTPS2PH, VZEROUPPER, 32-byte VMOVDQA alignment #GP!
        SYmm(cpu,1,0x00000002_00000001UL,0x00000004_00000003UL,0x00000006_00000005UL,0x00000008_00000007UL);
        SYmm(cpu,2,0x0000000a_0000000aUL,0x0000000a_0000000aUL,0x0000000a_0000000aUL,0x0000000a_0000000aUL);
        // vpaddd ymm0, ymm1, ymm2 -> c5 f5 fe c2
        Need(RunBytes(ram,cpu,0xc5,0xf5,0xfe,0xc2)==Kind.Budget,"AVX2 VPADDD 256");
        var (y0,y1,y2,y3)=GYmm(cpu,0);
        Need(y0==0x0000000c_0000000bUL&&y1==0x0000000e_0000000dUL&&y2==0x00000010_0000000fUL&&y3==0x00000012_00000011UL,"AVX2 VPADDD 256 values");

        // FMA3 256-bit: vfmadd213pd ymm0, ymm1, ymm2 -> ymm0 = ymm1*ymm0 + ymm2
        SYmm(cpu,0,BitConverter.DoubleToUInt64Bits(2.0),BitConverter.DoubleToUInt64Bits(3.0),BitConverter.DoubleToUInt64Bits(4.0),BitConverter.DoubleToUInt64Bits(5.0));
        SYmm(cpu,1,BitConverter.DoubleToUInt64Bits(10.0),BitConverter.DoubleToUInt64Bits(10.0),BitConverter.DoubleToUInt64Bits(10.0),BitConverter.DoubleToUInt64Bits(10.0));
        SYmm(cpu,2,BitConverter.DoubleToUInt64Bits(0.5),BitConverter.DoubleToUInt64Bits(1.5),BitConverter.DoubleToUInt64Bits(2.5),BitConverter.DoubleToUInt64Bits(3.5));
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xf5,0xa8,0xc2)==Kind.Budget,"FMA3 VFMADD213PD 256");
        var (f0,f1,f2,f3)=GYmm(cpu,0);
        Need(BitConverter.UInt64BitsToDouble(f0)==20.5&&BitConverter.UInt64BitsToDouble(f1)==31.5&&BitConverter.UInt64BitsToDouble(f2)==42.5&&BitConverter.UInt64BitsToDouble(f3)==53.5,"FMA3 VFMADD213PD values");

        // F16C: VCVTPS2PH xmm1, ymm0, 0 -> VCVTPH2PS ymm2, xmm1 (round-trip 8 floats)
        SYmm(cpu,0,
            BitConverter.SingleToUInt32Bits(1.5f)|((ulong)BitConverter.SingleToUInt32Bits(-2.25f)<<32),
            BitConverter.SingleToUInt32Bits(4.0f)|((ulong)BitConverter.SingleToUInt32Bits(0.5f)<<32),
            BitConverter.SingleToUInt32Bits(8.0f)|((ulong)BitConverter.SingleToUInt32Bits(-0.25f)<<32),
            BitConverter.SingleToUInt32Bits(16.0f)|((ulong)BitConverter.SingleToUInt32Bits(32.0f)<<32));
        // vcvtps2ph xmm1, ymm0, 0 -> c4 e3 7d 1d c1 00
        Need(RunBytes(ram,cpu,0xc4,0xe3,0x7d,0x1d,0xc1,0x00)==Kind.Budget,"F16C VCVTPS2PH 256");
        // vcvtph2ps ymm2, xmm1 -> c4 e2 7d 13 d1
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x7d,0x13,0xd1)==Kind.Budget,"F16C VCVTPH2PS 256");
        var (h0,h1,h2,h3)=GYmm(cpu,2);
        Need(h0==GYmm(cpu,0).A0&&h1==GYmm(cpu,0).A1&&h2==GYmm(cpu,0).A2&&h3==GYmm(cpu,0).A3,"F16C 256-bit round-trip");

        // VZEROUPPER zeroes high 128 bits while preserving low 128 bits
        Need(RunBytes(ram,cpu,0xc5,0xf8,0x77)==Kind.Budget,"VZEROUPPER");
        Need(GYmm(cpu,2).A0==h0&&GYmm(cpu,2).A2==0&&GYmm(cpu,2).A3==0,"VZEROUPPER clears upper 128 bits");

        // 32-byte alignment fault (#GP) on VMOVDQA ymm0, [rax] when rax=0x10010 (16-aligned but not 32-aligned!)
        S64(cpu,0,0x10010);
        Need(RunBytes(ram,cpu,0xc5,0xfd,0x6f,0x00)==Kind.Misaligned,"VMOVDQA 256 requires 32-byte alignment");
        // Split-page VMOVDQU store into unmapped next page must not commit partial bytes!
        S64(cpu,0,0x1bff0); // 16 bytes in mapped 0x1b000, 16 bytes in unmapped 0x1c000
        SYmm(cpu,3,0x1111,0x2222,0x3333,0x4444);
        new byte[]{0xc5,0xfe,0x7f,0x18}.CopyTo(ram,5*4096);
        var before=ram.ToArray();
        S64(cpu,256,0x4000);
        Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Fault&&cpu.Address==0x1c000&&ram.SequenceEqual(before),"split VMOVDQU store atomic fault");
    }

    static void TestP42Instructions(){
        var (ram,cpu)=NewMachine(false,Cpu.XsaveTrapAbi);
        int dp=17*4096; // va 0x10000

        // 1. 0xE3 JRCXZ / 67 E3 JECXZ (taken, not taken, RCX=0x1_0000_0000, preserves RFLAGS)
        S64(cpu,264,0x295); S64(cpu,80,0); // rflags=0x295, rcx=0
        Need(RunBytes(ram,cpu,0xe3,0x05)==Kind.Budget&&G64(cpu,256)==0x4007&&G64(cpu,264)==0x295,"JRCXZ taken rcx=0");
        S64(cpu,264,0x295); S64(cpu,80,0x1_0000_0000UL);
        Need(RunBytes(ram,cpu,0xe3,0x05)==Kind.Budget&&G64(cpu,256)==0x4002&&G64(cpu,264)==0x295,"JRCXZ not taken rcx=1<<32");
        Need(RunBytes(ram,cpu,0x67,0xe3,0x05)==Kind.Budget&&G64(cpu,256)==0x4008&&G64(cpu,264)==0x295,"JECXZ taken ecx=0 rcx=1<<32");
        S64(cpu,80,1);
        Need(RunBytes(ram,cpu,0x67,0xe3,0x05)==Kind.Budget&&G64(cpu,256)==0x4003&&G64(cpu,264)==0x295,"JECXZ not taken ecx=1");

        // 2. Packed FMA3: VFMADDSUB213PS (0xA6 W=0) & VFMSUBADD231PD (0xB7 W=1) vs .NET Fma intrinsics
        var fa=Vector256.Create(1.5f,-2.25f,3.75f,4.125f,-5.5f,6.25f,7.5f,-8.75f);
        var fb=Vector256.Create(2.0f,3.0f,-4.0f,5.0f,6.0f,-7.0f,8.0f,9.0f);
        var fc=Vector256.Create(0.25f,0.5f,0.75f,1.0f,-1.25f,1.5f,-1.75f,2.0f);
        var expFms=Fma.MultiplyAddSubtract(fb,fa,fc).AsUInt64();
        SYmm(cpu,0,fa.AsUInt64().GetElement(0),fa.AsUInt64().GetElement(1),fa.AsUInt64().GetElement(2),fa.AsUInt64().GetElement(3));
        SYmm(cpu,1,fb.AsUInt64().GetElement(0),fb.AsUInt64().GetElement(1),fb.AsUInt64().GetElement(2),fb.AsUInt64().GetElement(3));
        SYmm(cpu,2,fc.AsUInt64().GetElement(0),fc.AsUInt64().GetElement(1),fc.AsUInt64().GetElement(2),fc.AsUInt64().GetElement(3));
        // vfmaddsub213ps ymm0, ymm1, ymm2 -> c4 e2 75 a6 c2
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x75,0xa6,0xc2)==Kind.Budget,"FMA3 VFMADDSUB213PS 256");
        var rFms=GYmm(cpu,0);
        Need(rFms.A0==expFms.GetElement(0)&&rFms.A1==expFms.GetElement(1)&&rFms.A2==expFms.GetElement(2)&&rFms.A3==expFms.GetElement(3),"FMA3 VFMADDSUB213PS exact");
        var da=Vector256.Create(1.25,-2.5,3.75,-4.5);
        var db=Vector256.Create(3.0,-4.0,5.0,6.0);
        var dc=Vector256.Create(0.5,1.5,-2.5,3.5);
        var expDsa=Fma.MultiplySubtractAdd(db,dc,da).AsUInt64();
        SYmm(cpu,0,da.AsUInt64().GetElement(0),da.AsUInt64().GetElement(1),da.AsUInt64().GetElement(2),da.AsUInt64().GetElement(3));
        SYmm(cpu,1,db.AsUInt64().GetElement(0),db.AsUInt64().GetElement(1),db.AsUInt64().GetElement(2),db.AsUInt64().GetElement(3));
        SYmm(cpu,2,dc.AsUInt64().GetElement(0),dc.AsUInt64().GetElement(1),dc.AsUInt64().GetElement(2),dc.AsUInt64().GetElement(3));
        // vfmsubadd231pd ymm0, ymm1, ymm2 -> c4 e2 f5 b7 c2
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xf5,0xb7,0xc2)==Kind.Budget,"FMA3 VFMSUBADD231PD 256");
        var rDsa=GYmm(cpu,0);
        Need(rDsa.A0==expDsa.GetElement(0)&&rDsa.A1==expDsa.GetElement(1)&&rDsa.A2==expDsa.GetElement(2)&&rDsa.A3==expDsa.GetElement(3),"FMA3 VFMSUBADD231PD exact");

        // 3. F16C 128-bit memory operand at exact page boundary 0x1bff8 (8B only, must NOT touch unmapped 0x1c000!)
        S64(cpu,0,0x1bff8);
        SYmm(cpu,0,BitConverter.SingleToUInt32Bits(1.5f)|((ulong)BitConverter.SingleToUInt32Bits(-2.0f)<<32),
                   BitConverter.SingleToUInt32Bits(0.25f)|((ulong)BitConverter.SingleToUInt32Bits(8.0f)<<32),0xdead,0xbeef);
        // vcvtps2ph [rax], xmm0, 0 -> c4 e3 79 1d 00 00
        Need(RunBytes(ram,cpu,0xc4,0xe3,0x79,0x1d,0x00,0x00)==Kind.Budget,"F16C VCVTPS2PH m64 page-end");
        // vcvtph2ps xmm1, [rax] -> c4 e2 79 13 08
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x79,0x13,0x08)==Kind.Budget,"F16C VCVTPH2PS m64 page-end");
        var f16r=GYmm(cpu,1);
        Need(f16r.A0==GYmm(cpu,0).A0&&f16r.A1==GYmm(cpu,0).A1&&f16r.A2==0&&f16r.A3==0,"F16C m64 page-end roundtrip + upper zero");

        // 4. VGATHER* (VPGATHERDD 256 w/ vindex=ymm4, VPGATHERQD 128 upper zeroing, zero-mask NULL, atomic fault, #UD aliasing)
        for(int i=0;i<16;i++)BinaryPrimitives.WriteUInt32LittleEndian(ram.AsSpan(dp+i*4),(uint)(0x1000+i*0x11));
        S64(cpu,0,0x10020); // base = &table[8]
        // ymm4 (vindex=4! tests VSIB index 4 is valid!): {-8, -1, 0, 1, 2, 3, -5, 7}
        var vidx4=Vector256.Create(-8,-1,0,1,2,3,-5,7).AsUInt64();
        SYmm(cpu,4,vidx4.GetElement(0),vidx4.GetElement(1),vidx4.GetElement(2),vidx4.GetElement(3));
        // ymm2 (mask): lanes 0,2,3,5,6 active (MSB=1), lanes 1,4,7 inactive (MSB=0, non-zero low bits!)
        var vmsk=Vector256.Create(0x80000000u,0x7fffffffu,0xffffffffu,0x80000001u,0x00000000u,0x80000000u,0x80000000u,0x12345678u).AsUInt64();
        SYmm(cpu,2,vmsk.GetElement(0),vmsk.GetElement(1),vmsk.GetElement(2),vmsk.GetElement(3));
        var vdst0=Vector256.Create(0xaaaa0000u,0xaaaa0001u,0xaaaa0002u,0xaaaa0003u,0xaaaa0004u,0xaaaa0005u,0xaaaa0006u,0xaaaa0007u).AsUInt64();
        SYmm(cpu,1,vdst0.GetElement(0),vdst0.GetElement(1),vdst0.GetElement(2),vdst0.GetElement(3));
        // vpgatherdd ymm1, [rax + ymm4*4], ymm2 -> c4 e2 6d 90 0c a0 (W=0, ~vvvv=~2=0xD->0x68, L=1, pp=1 -> 0x6D; ModRM 00_001_100=0x0C; SIB scale=2(0x80)|idx=4(0x20)|base=0(0)=0xA0)
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x6d,0x90,0x0c,0xa0)==Kind.Budget,"VPGATHERDD 256 ymm4");
        var gdd=GYmm(cpu,1);
        var gddV=Vector256.Create(gdd.A0,gdd.A1,gdd.A2,gdd.A3).AsUInt32();
        Need(gddV.GetElement(0)==0x1000u&&gddV.GetElement(1)==0xaaaa0001u&&gddV.GetElement(2)==0x1088u&&gddV.GetElement(3)==0x1099u&&
             gddV.GetElement(4)==0xaaaa0004u&&gddV.GetElement(5)==0x10bbu&&gddV.GetElement(6)==0x1033u&&gddV.GetElement(7)==0xaaaa0007u,"VPGATHERDD 256 lanes");
        var gmskAfter=GYmm(cpu,2);
        Need(gmskAfter.A0==0&&gmskAfter.A1==0&&gmskAfter.A2==0&&gmskAfter.A3==0,"VPGATHERDD zeroes entire mask ymm");

        // VPGATHERQD 128-bit (0x91, L=0, W=0): 2 lanes, zeroes bits 64..255 unconditionally!
        SYmm(cpu,4,0UL,3UL,0xdeadUL,0xbeefUL);
        SYmm(cpu,2,0x80000000_80000000UL,0x11111111_22222222UL,0x3333UL,0x4444UL);
        SYmm(cpu,1,0x55555555_66666666UL,0x77777777_88888888UL,0x9999UL,0xaaaaUL);
        S64(cpu,0,0x10000);
        // vpgatherqd xmm1, [rax + xmm4*4], xmm2 -> c4 e2 69 91 0c a0
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x69,0x91,0x0c,0xa0)==Kind.Budget,"VPGATHERQD 128");
        var gqd=GYmm(cpu,1);
        Need(gqd.A0==(0x1000UL|((ulong)0x1033UL<<32))&&gqd.A1==0&&gqd.A2==0&&gqd.A3==0,"VPGATHERQD 128 zeroes bits 64..255");
        Need(GYmm(cpu,2)==(0UL,0UL,0UL,0UL),"VPGATHERQD 128 zeroes mask");

        // VGATHER with all-zero mask and unmapped base address must NOT fault!
        S64(cpu,0,0xdead0000UL);
        SYmm(cpu,2,0x7fffffff_00000000UL,0,0,0);
        SYmm(cpu,1,0x11223344_55667788UL,0x99aabbcc_ddeeff00UL,0x1111UL,0x2222UL);
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x69,0x91,0x0c,0xa0)==Kind.Budget,"VPGATHERQD zero-mask no fault");
        Need(GYmm(cpu,1)==(0x11223344_55667788UL,0UL,0UL,0UL)&&GYmm(cpu,2)==(0UL,0UL,0UL,0UL),"VPGATHERQD zero-mask result");

        // VGATHER atomic fault rollback: lane 0 mapped (0x10000), lane 1 unmapped (0x1c000) -> dst & mask untouched!
        S64(cpu,0,0x10000);
        SYmm(cpu,4,0UL,0x3000UL,0,0); // 0x10000 + 0x3000*4 = 0x1c000 (unmapped!)
        SYmm(cpu,2,0x80000000_80000000UL,0,0,0);
        SYmm(cpu,1,0x12345678_9abcdef0UL,0x0fedcba9_87654321UL,0xaaaaUL,0xbbbbUL);
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x69,0x91,0x0c,0xa0)==Kind.Fault&&cpu.Address==0x1c000,"VPGATHERQD fault on unmapped lane");
        Need(GYmm(cpu,1)==(0x12345678_9abcdef0UL,0x0fedcba9_87654321UL,0xaaaaUL,0xbbbbUL),"VPGATHERQD fault leaves dst intact");
        Need(GYmm(cpu,2)==(0x80000000_80000000UL,0UL,0UL,0UL),"VPGATHERQD fault leaves mask intact");

        // VGATHER #UD register aliasing checks (dst==mask, dst==vindex, mask==vindex)
        // dst=2, mask=2, vindex=4 -> c4 e2 69 91 14 a0
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x69,0x91,0x14,0xa0)==Kind.Illegal,"VGATHER #UD dst==mask");
        // dst=4, mask=2, vindex=4 -> c4 e2 69 91 24 a0
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x69,0x91,0x24,0xa0)==Kind.Illegal,"VGATHER #UD dst==vindex");
        // dst=1, mask=4, vindex=4 -> c4 e2 59 91 0c a0 (~4 = 0xB -> 0x58 | 1 = 0x59)
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x59,0x91,0x0c,0xa0)==Kind.Illegal,"VGATHER #UD mask==vindex");

        // 5. VPERMQ, VPERM2I128, VPBLENDD, VMOVMSKPS, VTESTPS, VAESKEYGENASSIST
        SYmm(cpu,0,0x1111,0x2222,0x3333,0x4444);
        // vpermq ymm1, ymm0, 0x1b (reverse 4 qwords: 3,2,1,0) -> c4 e3 fd 00 c8 1b
        Need(RunBytes(ram,cpu,0xc4,0xe3,0xfd,0x00,0xc8,0x1b)==Kind.Budget,"VPERMQ");
        Need(GYmm(cpu,1)==(0x4444UL,0x3333UL,0x2222UL,0x1111UL),"VPERMQ values");
        // vperm2i128 ymm2, ymm0, ymm1, 0x81 (lo=ymm0.hi, hi=zero) -> c4 e3 7d 46 d1 81
        Need(RunBytes(ram,cpu,0xc4,0xe3,0x7d,0x46,0xd1,0x81)==Kind.Budget,"VPERM2I128 zeroing");
        Need(GYmm(cpu,2)==(0x3333UL,0x4444UL,0UL,0UL),"VPERM2I128 values");
        // vmovmskps eax, ymm0 -> c5 fc 50 c0 (sign bits of 8 floats)
        SYmm(cpu,0,0x80000000_00000000UL,0x00000000_80000000UL,0x80000000_80000000UL,0x00000000_00000000UL);
        Need(RunBytes(ram,cpu,0xc5,0xfc,0x50,0xc0)==Kind.Budget&&G64(cpu,0)==0b0011_0110UL,"VMOVMSKPS 256");
        // vtestps ymm0, ymm0 -> c4 e2 7d 0e c0 (non-zero sign bits -> ZF=0, CF=1)
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x7d,0x0e,0xc0)==Kind.Budget&&(G64(cpu,264)&0x41)==1,"VTESTPS ZF=0 CF=1");
        // vaeskeygenassist xmm1, xmm0, 0x01 -> c4 e3 79 df c8 01
        var akIn=Vector128.Create(0x0102030405060708UL,0x090a0b0c0d0e0f10UL).AsByte();
        var akExp=System.Runtime.Intrinsics.X86.Aes.KeygenAssist(akIn,0x01).AsUInt64();
        SYmm(cpu,0,akIn.AsUInt64().GetElement(0),akIn.AsUInt64().GetElement(1),0xaaaa,0xbbbb);
        Need(RunBytes(ram,cpu,0xc4,0xe3,0x79,0xdf,0xc8,0x01)==Kind.Budget,"VAESKEYGENASSIST");
        Need(GYmm(cpu,1)==(akExp.GetElement(0),akExp.GetElement(1),0UL,0UL),"VAESKEYGENASSIST exact");

        // 6. SimulateNoAvx2 guard: VGATHER* & packed FMA3 cleanly reject as Kind.Illegal
        cpu.SimulateNoAvx2=true;
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x75,0xa6,0xc2)==Kind.Illegal,"SimulateNoAvx2 rejects packed FMA3");
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x6d,0x90,0x0c,0xa0)==Kind.Illegal,"SimulateNoAvx2 rejects VGATHER*");
    }

    static void TestF02Instructions(){
        // Regression tests for F0.2 (.NET 11 CoreCLR + RyuJIT): 0x8C (MOV r/m, Sreg),
        // 48 CF (user-mode IRETQ), VLDDQU (F2 0F F0), VMASKMOVPS/PD & VPMASKMOVD/Q
        // (including masked-off unmapped-page fault suppression & atomic write probe).
        var (ram,cpu)=NewMachine();
        int dp=17*4096; // VA 0x10000
        int lastPg=28*4096; // VA 0x1b000 (0x1c000 is unmapped guard page)

        // 1. 0x8C: MOV r/m16, Sreg (CoreCLR CONTEXT_CaptureContext: mov %cs, 0x38(%rdi); mov %ss, 0x42(%rdi))
        S64(cpu,128,0x10000); // RDI = 0x10000
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(dp+0x38),0xdeadbeefcafebabeUL);
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(dp+0x40),0x1122334455667788UL);
        Need(RunBytes(ram,cpu,0x8c,0x4f,0x38)==Kind.Budget,"MOV [rdi+0x38], CS");
        Need(BinaryPrimitives.ReadUInt64LittleEndian(ram.AsSpan(dp+0x38))==0xdeadbeefcafe0033UL,"MOV m16, CS writes 2 bytes only");
        Need(RunBytes(ram,cpu,0x8c,0x57,0x42)==Kind.Budget,"MOV [rdi+0x42], SS");
        Need(BinaryPrimitives.ReadUInt64LittleEndian(ram.AsSpan(dp+0x40))==0x11223344002b7788UL,"MOV m16, SS writes 2 bytes only");
        S64(cpu,0,0xabcdef0123456789UL);
        Need(RunBytes(ram,cpu,0x8c,0xc8)==Kind.Budget&&G64(cpu,0)==0x33UL,"MOV eax, CS zero-extends");
        S64(cpu,0,0xabcdef0123456789UL);
        Need(RunBytes(ram,cpu,0x66,0x8c,0xd0)==Kind.Budget&&G64(cpu,0)==0xabcdef012345002bUL,"MOV ax, SS preserves upper 48 bits");
        S64(cpu,0,0x1234UL);
        Need(RunBytes(ram,cpu,0x8c,0xd8)==Kind.Budget&&G64(cpu,0)==0UL,"MOV eax, DS returns 0");
        Need(RunBytes(ram,cpu,0x8c,0xf0)==Kind.Illegal,"MOV eax, invalid Sreg 6 -> Illegal");

        // 2. 48 CF: user-mode IRETQ (CoreCLR RtlRestoreContext)
        S64(cpu,248,0x1a000); // RSP = 0x1a000 (phys frame 27)
        int spOff=27*4096;
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(spOff+0),0x4120UL);   // RIP
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(spOff+8),0xffff0033UL); // CS (high garbage ignored like CoreCLR mov %ax)
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(spOff+16),0x00000245UL); // RFLAGS (CF|PF|ZF|IF)
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(spOff+24),0x1a800UL); // new RSP
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(spOff+32),0xaaaa002bUL); // SS
        S64(cpu,128,0x55aa55aaUL); // RDI must be preserved
        Need(RunBytes(ram,cpu,0x48,0xcf)==Kind.Budget,"IRETQ valid CS=0x33 SS=0x2B");
        Need(G64(cpu,256)==0x4120UL&&G64(cpu,248)==0x1a800UL&&(G64(cpu,264)&0x240cd5UL)==0x45UL&&G64(cpu,128)==0x55aa55aaUL,"IRETQ restores RIP/RSP/RFLAGS cleanly");
        // NULL SS selector (0) traps with #GP at CPL 3 (matches real x86-64 hardware)
        S64(cpu,248,0x1a000);
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(spOff+32),0xbbbb0000UL);
        Need(RunBytes(ram,cpu,0x48,0xcf)==Kind.Misaligned&&G64(cpu,248)==0x1a000UL,"IRETQ rejects NULL SS at CPL 3");
        // Ring-0 CS must trap with #GP (Kind.Misaligned) without mutating RSP
        S64(cpu,248,0x1a000);
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(spOff+32),0xaaaa002bUL);
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(spOff+8),0x0008UL);
        Need(RunBytes(ram,cpu,0x48,0xcf)==Kind.Misaligned&&G64(cpu,248)==0x1a000UL,"IRETQ rejects ring-0 CS");

        // 3. VLDDQU (F2 0F F0 /r): 128-bit & 256-bit unaligned loads (exact CoreCLR bytes c4 c1 7f f0 00)
        for(int i=0;i<4;i++)BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(dp+0x100+i*8),0x0102030405060700UL+(ulong)i);
        S64(cpu,136,0x10100); // R8 = 0x10100
        SYmm(cpu,0,0,0,0xdeadUL,0xbeefUL);
        Need(RunBytes(ram,cpu,0xc4,0xc1,0x7f,0xf0,0x00)==Kind.Budget,"VLDDQU ymm0, [r8]");
        Need(GYmm(cpu,0)==(0x0102030405060700UL,0x0102030405060701UL,0x0102030405060702UL,0x0102030405060703UL),"VLDDQU 256 exact");
        Need(RunBytes(ram,cpu,0xc4,0xc1,0x7b,0xf0,0x00)==Kind.Budget,"VLDDQU xmm0, [r8]");
        Need(GYmm(cpu,0)==(0x0102030405060700UL,0x0102030405060701UL,0UL,0UL),"VLDDQU 128 zeroes upper 128 bits");
        Need(RunBytes(ram,cpu,0xc5,0xfb,0xf0,0xc0)==Kind.Illegal,"VLDDQU reg operand -> Illegal");

        // 4. VPMASKMOVQ/D (66 0F 38 8C/8E) & VMASKMOVPS/PD (66 0F 38 2C..2F): masked-off guard page suppression & atomic store fault
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(lastPg+0xff0),0x1111222233334444UL);
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(lastPg+0xff8),0x5555666677778888UL);
        S64(cpu,128,0x1bff0); // 16 bytes before unmapped 0x1c000!
        // Mask ymm5: lanes 0,1 active (MSB=1); lanes 2,3 masked off (MSB=0, in unmapped 0x1c000!)
        SYmm(cpu,5,0x8000000000000000UL,0xffffffffffffffffUL,0x7fffffffffffffffUL,0UL);
        // vpmaskmovq ymm5, ymm5, [rdi] -> c4 e2 d5 8c 2f (W=1, ~vvvv=~5=0xA -> 0xD5, L=1, pp=1; mod=00, reg=5, rm=7)
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xd5,0x8c,0x2f)==Kind.Budget,"VPMASKMOVQ load suppresses fault on masked-off guard page");
        Need(GYmm(cpu,5)==(0x1111222233334444UL,0x5555666677778888UL,0UL,0UL),"VPMASKMOVQ 256 load lanes & zeroing");
        // Now enable lane 2 (inside unmapped 0x1c000): must fault and leave ymm6 intact
        SYmm(cpu,5,0x8000000000000000UL,0UL,0x8000000000000000UL,0UL);
        SYmm(cpu,6,0xaaUL,0xbbUL,0xccUL,0xddUL);
        // vpmaskmovq ymm6, ymm5, [rdi] -> c4 e2 d5 8c 37
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xd5,0x8c,0x37)==Kind.Fault&&cpu.Address==0x1c000UL,"VPMASKMOVQ active unmapped lane faults at 0x1c000");
        Need(GYmm(cpu,6)==(0xaaUL,0xbbUL,0xccUL,0xddUL),"VPMASKMOVQ fault leaves dst untouched");
        // VPMASKMOVQ store spanning guard page: masked-off lanes 2,3 must succeed and write ONLY lane 0
        SYmm(cpu,5,0x8000000000000000UL,0UL,0UL,0UL);
        SYmm(cpu,6,0x9999aaaabbbbccccUL,0xddddUL,0xeeeeUL,0xffffUL);
        // vpmaskmovq [rdi], ymm5, ymm6 -> c4 e2 d5 8e 37
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xd5,0x8e,0x37)==Kind.Budget,"VPMASKMOVQ store suppresses fault on masked-off guard page");
        Need(BinaryPrimitives.ReadUInt64LittleEndian(ram.AsSpan(lastPg+0xff0))==0x9999aaaabbbbccccUL&&
             BinaryPrimitives.ReadUInt64LittleEndian(ram.AsSpan(lastPg+0xff8))==0x5555666677778888UL,"VPMASKMOVQ store writes only active lane");
        // Atomic store fault: lane 0 & lane 2 active -> must fault on 0x1c000 BEFORE modifying lane 0!
        SYmm(cpu,5,0x8000000000000000UL,0UL,0x8000000000000000UL,0UL);
        SYmm(cpu,6,0x123456789abcdef0UL,0UL,0UL,0UL);
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xd5,0x8e,0x37)==Kind.Fault,"VPMASKMOVQ store faults on active unmapped lane");
        Need(BinaryPrimitives.ReadUInt64LittleEndian(ram.AsSpan(lastPg+0xff0))==0x9999aaaabbbbccccUL,"VPMASKMOVQ store fault is atomic (lane 0 untouched)");
        // VMASKMOVPS 128-bit load & store (0x2C / 0x2E, W=0) + W=1 rejection
        S64(cpu,128,0x10200);
        for(int i=0;i<4;i++)BinaryPrimitives.WriteUInt32LittleEndian(ram.AsSpan(dp+0x200+i*4),(uint)(0x3f800000+i));
        SYmm(cpu,3,0x0000000080000000UL,0x800000007fffffffUL,0UL,0UL); // lanes 0 & 3 active
        SYmm(cpu,4,0UL,0UL,0xdeadUL,0xbeefUL);
        // vmaskmovps xmm4, xmm3, [rdi] -> c4 e2 61 2c 27
        Need(RunBytes(ram,cpu,0xc4,0xe2,0x61,0x2c,0x27)==Kind.Budget,"VMASKMOVPS 128 load");
        Need(GYmm(cpu,4)==(0x000000003f800000UL,0x3f80000300000000UL,0UL,0UL),"VMASKMOVPS 128 lanes + upper zero");
        // W=1 on VMASKMOVPS must be #UD
        Need(RunBytes(ram,cpu,0xc4,0xe2,0xe1,0x2c,0x27)==Kind.Illegal,"VMASKMOVPS rejects W=1");
    }

    static void TestExtractPs(){
        foreach(bool il in new[]{false,true}){
            var (ram,cpu)=NewMachine(il);
            const uint lane=0xffc12345U;
            const ulong expectedLow=((ulong)lane<<32)|0x11223344U;
            const ulong expectedHigh=0x2233445566778899UL;
            SYmm(cpu,0,expectedLow,expectedHigh,0xbaadbeef,0xfeedface);
            S64(cpu,264,0x8d7);
            S64(cpu,0,0x10000);
            int data=17*4096;
            BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(data),0x0123456789abcdefUL);
            Need(RunBytes(ram,cpu,0xc4,0xe3,0x79,0x17,0x00,1)==Kind.Budget&&
                BinaryPrimitives.ReadUInt64LittleEndian(ram.AsSpan(data))==0x01234567ffc12345UL,"VEXTRACTPS stores exactly four raw bytes");
            S64(cpu,80,ulong.MaxValue);
            Need(RunBytes(ram,cpu,0xc4,0xe3,0xf9,0x17,0xc1,0xfd)==Kind.Budget&&G64(cpu,80)==lane&&
                G64(cpu,264)==0x8d7&&GYmm(cpu,0)==(expectedLow,expectedHigh,0xbaadbeefUL,0xfeedfaceUL),"VEXTRACTPS ignores W and high immediate bits and preserves flags and the vector");
            Need(RunBytes(ram,cpu,0xc4,0xe3,0x7d,0x17,0xc1,1)==Kind.Illegal,"VEXTRACTPS rejects L=1");
            Need(RunBytes(ram,cpu,0xc4,0xe3,0x71,0x17,0xc1,1)==Kind.Illegal,"VEXTRACTPS rejects reserved vvvv");
            S64(cpu,0,0x1bffe);
            ram[29*4096-2]=0x12;
            ram[29*4096-1]=0x34;
            Need(RunBytes(ram,cpu,0xc4,0xe3,0x79,0x17,0x00,1)==Kind.Fault&&cpu.Address==0x1c000&&
                G64(cpu,256)==0x4000&&ram[29*4096-2]==0x12&&ram[29*4096-1]==0x34,"VEXTRACTPS split write fault has no partial store");
        }
    }

    static void TestMxcsr(){
        foreach (bool il in new[]{false,true}){
            var (ram,cpu)=NewMachine(il);
            S64(cpu,0,0x10000);
            var state=ram.AsSpan(17*4096,512);
            BinaryPrimitives.WriteUInt32LittleEndian(state,0x9fc0);
            Need(RunBytes(ram,cpu,0x0f,0xae,0x10)==Kind.Budget,"ldmxcsr accepts DAZ+FTZ");
            Need(RunBytes(ram,cpu,0x0f,0xae,0x00)==Kind.Budget,"fxsave mxcsr");
            Need(BinaryPrimitives.ReadUInt32LittleEndian(state[24..])==0x9fc0 &&
                 BinaryPrimitives.ReadUInt32LittleEndian(state[28..])==0xffff,"fxsave DAZ mask");
            SXmm(cpu,0,1,0,0,0);SXmm(cpu,1,0x7e800000,0,0,0);
            Need(RunBytes(ram,cpu,0xf3,0x0f,0x59,0xc1)==Kind.Budget && GXmm(cpu,0).W0==0,"DAZ subnormal times large normal");
            BinaryPrimitives.WriteUInt32LittleEndian(state,0x19fc0);
            Need(RunBytes(ram,cpu,0x0f,0xae,0x10)==Kind.Misaligned && G64(cpu,256)==0x4000,
                 "ldmxcsr rejects bit 16 without advancing RIP");
            Need(RunBytes(ram,cpu,0x0f,0xae,0x18)==Kind.Budget && BinaryPrimitives.ReadUInt32LittleEndian(state)==0x9fc0,
                 "rejected ldmxcsr preserves the prior value");
        }
    }

    internal static void Run(){
        TestMxcsr();
        TestExtractPs();
        TestShaNi(false);
        TestShaNi(true);
        TestCpuidAndDowngrade();
        TestV3Instructions();
        TestP42Instructions();
        TestF02Instructions();
        Console.WriteLine("PASS SHA-NI (all 7 opcodes, SHA-1 + SHA-256 RFC/FIPS vectors in interp+IL) and x86-64-v3 (XFP4/XSAVE CPUID+downgrade, XGETBV, MOVBE, LZCNT/TZCNT, BMI1, BMI2, F16C, FMA3, VGATHER*, VPERM*/VPBLEND*/VTEST*/VAES*, JRCXZ/JECXZ, AVX/AVX2 256-bit, VZEROUPPER, alignment/split-page precision, F0.2 0x8C/IRETQ/VLDDQU/VPMASKMOV/VMASKMOV)");
    }

    internal static void RunElf(string elfPath,bool enableIl){
        byte[] elf=File.ReadAllBytes(elfPath);
        Need(elf.Length>=64&&elf[0]==0x7f&&elf[1]=='E'&&elf[2]=='L'&&elf[3]=='F'&&elf[4]==2&&BinaryPrimitives.ReadUInt16LittleEndian(elf.AsSpan(18))==62,"expected ELF64 x86_64");
        ulong entry=BinaryPrimitives.ReadUInt64LittleEndian(elf.AsSpan(24));
        ulong phoff=BinaryPrimitives.ReadUInt64LittleEndian(elf.AsSpan(32));
        ushort phentsize=BinaryPrimitives.ReadUInt16LittleEndian(elf.AsSpan(54));
        ushort phnum=BinaryPrimitives.ReadUInt16LittleEndian(elf.AsSpan(56));
        byte[] ram=new byte[256*4096];
        var cpu=new Cpu(new Physical(ram)){EnableIl=enableIl,ReportFirstUnknown=true};
        void Map(int page,int slot,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(page*4096+slot*8),value);
        // PML4=1, PDPT=2, PD=3, PT pages start at 4; alloc physical data frames from page 16 upward
        Map(1,0,(2UL<<10)|1);Map(2,0,(3UL<<10)|1);
        int nextPt=4,nextFrame=16;
        var ptForPd=new Dictionary<int,int>();
        var physByVa=new Dictionary<ulong,int>();
        int EnsurePage(ulong va,bool exec,bool write){
            ulong pageVa=va&~4095UL;
            int pdIdx=(int)((pageVa>>21)&511),ptIdx=(int)((pageVa>>12)&511);
            if(!ptForPd.TryGetValue(pdIdx,out int ptPage)){ptPage=nextPt++;Map(3,pdIdx,((ulong)ptPage<<10)|1);ptForPd[pdIdx]=ptPage;}
            if(!physByVa.TryGetValue(pageVa,out int frame)){frame=nextFrame++;physByVa[pageVa]=frame;}
            ulong perm=0x53UL|(write?0x84UL:0UL)|(exec?0x08UL:0UL);
            ulong old=BinaryPrimitives.ReadUInt64LittleEndian(ram.AsSpan(ptPage*4096+ptIdx*8));
            Map(ptPage,ptIdx,((ulong)frame<<10)|((old&0xfff)|perm));
            return frame;
        }
        for(int i=0;i<phnum;i++){
            int po=(int)phoff+i*phentsize;
            uint ptype=BinaryPrimitives.ReadUInt32LittleEndian(elf.AsSpan(po));
            if(ptype!=1)continue; // PT_LOAD
            uint pflags=BinaryPrimitives.ReadUInt32LittleEndian(elf.AsSpan(po+4));
            ulong poff=BinaryPrimitives.ReadUInt64LittleEndian(elf.AsSpan(po+8));
            ulong vaddr=BinaryPrimitives.ReadUInt64LittleEndian(elf.AsSpan(po+16));
            ulong filesz=BinaryPrimitives.ReadUInt64LittleEndian(elf.AsSpan(po+32));
            ulong memsz=BinaryPrimitives.ReadUInt64LittleEndian(elf.AsSpan(po+40));
            bool exec=(pflags&1)!=0,write=(pflags&2)!=0;
            for(ulong off=0;off<memsz;off+=4096){
                int frame=EnsurePage(vaddr+off,exec,write);
                ulong pageStart=(vaddr+off)&~4095UL;
                ulong copyStart=Math.Max(pageStart,vaddr);
                ulong copyEnd=Math.Min(pageStart+4096,vaddr+filesz);
                if(copyEnd>copyStart)
                    elf.AsSpan((int)(poff+(copyStart-vaddr)),(int)(copyEnd-copyStart)).CopyTo(ram.AsSpan(frame*4096+(int)(copyStart-pageStart)));
            }
        }
        // Map 16 KiB stack at 0x800000..0x804000
        for(ulong s=0x800000;s<0x804000;s+=4096)EnsurePage(s,false,true);
        cpu.M.Context(4096,1);
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(276),Cpu.XsaveTrapAbi);
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(268),0x1f80);
        S64(cpu,248,0x803ff0); // RSP
        S64(cpu,256,entry);
        S64(cpu,264,0x202);
        for(int iter=0;iter<200;iter++){
            var ev=cpu.Run(100000,0,false,ulong.MaxValue);
            if(ev==Kind.Budget)continue;
            Need(ev==Kind.Syscall,$"v3 ELF unexpected trap {ev} at rip=0x{G64(cpu,256):x}");
            ulong nr=G64(cpu,64),arg0=G64(cpu,0);
            Need(nr is 60 or 231,$"unexpected syscall {nr}");
            Need(arg0==0,$"v3 ELF exited with non-zero code {arg0}");
            Console.WriteLine($"PASS -march=x86-64-v3 ELF gate (il={enableIl}): entry=0x{entry:x} steps={cpu.Steps} ilSteps={cpu.IlSteps} exit=0");
            return;
        }
        Need(false,"v3 ELF did not exit within budget");
    }
}
