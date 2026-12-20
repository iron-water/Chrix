// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Chrix.G2;
using Chrix.X64;

// W1 step 5 "执行层冻结": the IL block tier and the checked HostMath leaf helper stay as the
// frozen legacy-CPU fallback. One fixed guest scenario is executed once per forced tier and
// every run must prove both that it really retired the scenario in that tier and that the
// architectural result is identical to the software reference. Only existing switches:
//   interpreter  EnableBlocks=false                             -> One() only, software x87
//   il-blocks    EnableBlocks=true, EnableIl=true               -> IL-compiled blocks
//   legacy-cpu   EnableBlocks=true, EnableIl=false + HostMath   -> decoded blocks, old-CPU path
//   host-math    EnableBlocks=false + HostMath                  -> One() + paired HostMath leaves
// Scenario (64 bytes at 0x4000): a 16-iteration flag loop, one store, fld1/fld1/faddp/
// fstp qword, a 16-byte XMM load/store of that data and a syscall that stops the slice
// (rcx/rip follow the kernel handoff contract).
internal static class W1FallbackCases{
    static void Need(bool ok,string why){if(!ok)throw new InvalidDataException("W1 frozen fallback: "+why);}

    const ulong CodeVa=0x4000,StackTop=0x7ff0;
    const uint Xfp3Abi=0x58465033u,DefaultMxcsr=0x1f80u,InitialFlags=0x202u;
    const int Loop=16;
    const ulong ExpectedSum=1+(ulong)Loop*(Loop+1)/2;    // rdx after the loop: 137
    const ulong ExpectedDouble=0x4000000000000000UL;     // fld1, fld1, faddp -> fstp: 2.0
    const ulong AfterSyscall=CodeVa+0x40;                // rip/rcx after the 2-byte syscall
    const ulong ScenarioSteps=2+3*Loop+1+4+2+1;          // 58 retired instructions
    const ulong OneSteps=4+1;                            // x87 and syscall always leave the block tier
    static readonly byte[] Program=[
        0x48,0xc7,0xc1,0x10,0x00,0x00,0x00,             // mov rcx, 16
        0x48,0xc7,0xc2,0x01,0x00,0x00,0x00,             // mov rdx, 1
        0x48,0x01,0xca,                                 // loop: add rdx, rcx
        0x48,0x83,0xe9,0x01,                            // sub rcx, 1
        0x75,0xf7,                                      // jne loop
        0x48,0x89,0x14,0x25,0x00,0x70,0x00,0x00,        // mov [0x7000], rdx
        0xd9,0xe8,                                      // fld1
        0xd9,0xe8,                                      // fld1
        0xde,0xc1,                                      // faddp st(1), st(0)
        0xdd,0x1c,0x25,0x08,0x70,0x00,0x00,             // fstp qword [0x7008]
        0xf3,0x0f,0x6f,0x04,0x25,0x00,0x70,0x00,0x00,   // movdqu xmm0, [0x7000]
        0xf3,0x0f,0x7f,0x04,0x25,0x10,0x70,0x00,0x00,   // movdqu [0x7010], xmm0
        0x0f,0x05                                       // syscall
    ];

    static void Pte(byte[] ram,int frame,int index,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(frame*4096+index*8),value);

    sealed class Outcome{
        internal Kind Kind;internal ulong Steps,Count,BlockSteps,IlSteps,HostMathSteps;
        internal byte[] Packet=[];internal byte[] Data=[];
    }

    static Outcome Execute(bool blocks,bool il,bool hostMath){
        var ram=new byte[8*4096];
        for(int n=1;n<=3;n++)Pte(ram,n,0,(ulong)((n+1)<<10)|1);  // PML4[0] -> frame 2 -> 3 -> 4
        Pte(ram,4,4,(5UL<<10)|0x5b);                             // VA 0x4000 -> frame 5, RX code
        Pte(ram,4,7,(6UL<<10)|0xd7);                             // VA 0x7000 -> frame 6, RW data
        Program.CopyTo(ram,5*4096);
        var cpu=new Cpu(new Physical(ram)){EnableBlocks=blocks,BlockThreshold=1,IlPromotion=1};
        cpu.EnableIl=il;
        if(hostMath)Need(cpu.EnableHostMath(),"HostMath helper chrix-device-shim.dll is not loadable");
        cpu.M.Context(4096,1);
        BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(248),StackTop);       // rsp
        BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(256),CodeVa);         // rip
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(264),InitialFlags);   // rflags
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(268),DefaultMxcsr);   // mxcsr
        BinaryPrimitives.WriteUInt32LittleEndian(cpu.Packet.AsSpan(276),Xfp3Abi);        // paired #XM kernel
        BinaryPrimitives.WriteUInt16LittleEndian(cpu.Packet.AsSpan(544),0x037f);         // x87 control word
        var kind=cpu.Run(4096,0,false,ulong.MaxValue);
        return new Outcome{Kind=kind,Steps=cpu.Steps,Count=cpu.Count,BlockSteps=cpu.BlockSteps,IlSteps=cpu.IlSteps,
            HostMathSteps=cpu.HostMathSteps,Packet=cpu.Packet.ToArray(),Data=ram.AsSpan(6*4096,4096).ToArray()};
    }

    static void Verify(Outcome o,string tier){
        Need(o.Kind==Kind.Syscall,$"{tier}: the fixed scenario must stop at the syscall, got {o.Kind}");
        Need(o.Steps==ScenarioSteps&&o.Count==ScenarioSteps,$"{tier}: retired {o.Steps}/{o.Count} steps, expected {ScenarioSteps}");
        Need(BinaryPrimitives.ReadUInt64LittleEndian(o.Packet.AsSpan(88))==ExpectedSum,$"{tier}: rdx accumulation diverged");
        Need(BinaryPrimitives.ReadUInt64LittleEndian(o.Packet.AsSpan(80))==AfterSyscall,$"{tier}: rcx syscall return address diverged");
        Need(BinaryPrimitives.ReadUInt64LittleEndian(o.Packet.AsSpan(256))==AfterSyscall,$"{tier}: rip after the syscall diverged");
        Need(BinaryPrimitives.ReadUInt64LittleEndian(o.Data.AsSpan(0))==ExpectedSum,$"{tier}: stored loop result diverged");
        Need(BinaryPrimitives.ReadUInt64LittleEndian(o.Data.AsSpan(8))==ExpectedDouble,$"{tier}: stored x87 result diverged");
        Need(o.Data.AsSpan(0x10,16).SequenceEqual(o.Data.AsSpan(0,16)),$"{tier}: XMM copy of the data page diverged");
    }

    static bool HostMathLoadable()=>new Cpu(new Physical(new byte[8*4096])).EnableHostMath();

    // 0 = every tier really ran and agreed; 77 = the managed tiers passed but the HostMath
    // helper is absent (partial, same convention as tests/agent-ops); 1 = regression.
    internal static int Run(bool requireHostMath){
        var reference=Execute(blocks:false,il:false,hostMath:false);
        Verify(reference,"interpreter");
        Need(reference.BlockSteps==0&&reference.IlSteps==0&&reference.HostMathSteps==0,
            "interpreter: a compiled tier or HostMath ran with EnableBlocks=false");

        Need(RuntimeFeature.IsDynamicCodeSupported,"il-blocks: this runtime cannot emit DynamicMethod IL");
        var il=Execute(blocks:true,il:true,hostMath:false);
        Verify(il,"il-blocks");
        Need(il.IlSteps>=3*(ulong)Loop,$"il-blocks: only {il.IlSteps} steps retired in IL blocks, expected the loop body");
        Need(il.IlSteps<=il.BlockSteps,"il-blocks: IL steps are not a subset of the block tier");
        Need(il.BlockSteps==ScenarioSteps-OneSteps,
            $"il-blocks: block tier retired {il.BlockSteps} steps, expected the {ScenarioSteps-OneSteps} non-x87 steps");
        Need(il.HostMathSteps==0,"il-blocks: HostMath ran although it was never enabled");
        Same(il,reference,"il-blocks");

        if(!HostMathLoadable()){
            Console.WriteLine("SKIP W1 frozen fallback: HostMath helper chrix-device-shim.dll not loadable "+
                "(build native/g3 or point --shim / CHRIX_DEVICE_SHIM at it)");
            if(requireHostMath){Console.Error.WriteLine("FAIL W1 frozen fallback: --require-host-math without a HostMath helper");return 1;}
            return 77;
        }
        // The real old-CPU fallback: decoded blocks (no IL) plus the paired HostMath leaves.
        var legacy=Execute(blocks:true,il:false,hostMath:true);
        Verify(legacy,"legacy-cpu");
        Need(legacy.IlSteps==0,"legacy-cpu: IL blocks ran although EnableIl is off");
        Need(legacy.BlockSteps==ScenarioSteps-OneSteps,
            $"legacy-cpu: block tier retired {legacy.BlockSteps} steps, expected the {ScenarioSteps-OneSteps} non-x87 steps");
        Need(legacy.HostMathSteps==OneSteps-1,$"legacy-cpu: {legacy.HostMathSteps} HostMath leaves ran, expected the 4 x87 instructions");
        Same(legacy,reference,"legacy-cpu");

        var math=Execute(blocks:false,il:false,hostMath:true);
        Verify(math,"host-math");
        Need(math.HostMathSteps==OneSteps-1,$"host-math: {math.HostMathSteps} HostMath leaves ran, expected the 4 x87 instructions");
        Need(math.BlockSteps==0&&math.IlSteps==0,"host-math: a compiled tier ran in the interpreter-only configuration");
        Same(math,reference,"host-math");
        Console.WriteLine($"PASS W1 frozen fallback: {ScenarioSteps} steps; interpreter / il-blocks (il={il.IlSteps}) / "+
            $"legacy-cpu (block={legacy.BlockSteps}, leaves={legacy.HostMathSteps}) / host-math (leaves={math.HostMathSteps}); "+
            "identical state and memory");
        return 0;
    }

    static void Same(Outcome tier,Outcome reference,string name){
        Need(tier.Packet.AsSpan().SequenceEqual(reference.Packet),$"{name}: architectural state differs from the software reference");
        Need(tier.Data.AsSpan().SequenceEqual(reference.Data),$"{name}: guest memory differs from the software reference");
    }
}
