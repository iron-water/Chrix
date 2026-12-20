// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Reflection;
using System.Reflection.Emit;
using Chrix.G2;
namespace Chrix.X64;
internal sealed partial class Cpu
{
    internal bool EnableIl;internal ulong IlSteps;int liveIlCount,totalIlCount;long compileTicks;
    bool diagnoseStats;
    internal bool DiagnoseStats{get=>diagnoseStats;set{diagnoseStats=value;M.TrackStats=value;}}
    internal bool DiagnoseHotPages{get;set;}
    readonly Dictionary<ulong,(uint Gen,string Hash)> hotFrameHash=[];
    readonly Dictionary<string,long> hotPageSteps=[];
    void RecordHotPage(ulong frame,uint fgen,uint steps){
        if(!hotFrameHash.TryGetValue(frame,out var cur)||cur.Gen!=fgen){
            M.Ram.ReadPage(frame,pageBuf);
            string h=Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(pageBuf));
            cur=(fgen,h);hotFrameHash[frame]=cur;
        }
        hotPageSteps.TryGetValue(cur.Hash,out long prev);hotPageSteps[cur.Hash]=prev+steps;
    }
    internal void DumpHotPages(TextWriter w){
        long total=0;foreach(var kv in hotPageSteps)total+=kv.Value;
        w.WriteLine($"[x64-hotpages-summary] uniquePages={hotPageSteps.Count} trackedSteps={total} totalSteps={Steps}");
        foreach(var kv in hotPageSteps.OrderByDescending(x=>x.Value).Take(3000))
            w.WriteLine($"[x64-hotpage] {kv.Key} {kv.Value}");
    }
    long firstIlTicks,ilRunTicks,blkRunTicks,oneTicks,hostMathTicks,sliceSetupTicks,faultCatchTicks,decodeTicks;
    long ilCapSkipped,decodeCount,decodeZeroOps,faultCaught;
    readonly Dictionary<int,long> oneOpcodes=[],truncReasons=[];
    void RecordOneOp(int key){oneOpcodes.TryGetValue(key,out long c);oneOpcodes[key]=c+1;}
    void RecordTrunc(int key){truncReasons.TryGetValue(key,out long c);truncReasons[key]=c+1;}
    internal string StatsLine(){
        double ms(long t)=>Math.Round(t*1000.0/System.Diagnostics.Stopwatch.Frequency,1);
        static string Top(Dictionary<int,long> d,int n)=>string.Join(",",d.OrderByDescending(kv=>kv.Value).Take(n).Select(kv=>$"0x{kv.Key:x}:{kv.Value}"));
        return $"steps={Steps} block={BlockSteps} il={IlSteps} aot={AotSteps} aotEntries={AotEntries} aotFb={AotFallbacks} aotWalks={AotTlbWalks} aotMs={ms(aotRunTicks)} aotCalls={aotTryCalls} aotSkipNA={aotSkipNonAot} aotSkipRej={aotSkipReject} aotPosFb={aotPosDoneFb} aotZeroFb={aotZeroDoneFb} aotYields={aotYieldCount}{DynJitStatsFragment()} math={HostMathSteps} liveIl={liveIlCount} totalIl={totalIlCount} ilCapSkipped={ilCapSkipped} " +
               $"decodes={decodeCount} decodeZero={decodeZeroOps} decodeMs={ms(decodeTicks)} emitMs={ms(compileTicks)} jitFirstMs={ms(firstIlTicks)} ilMs={ms(ilRunTicks)} " +
               $"blkMs={ms(blkRunTicks)} oneMs={ms(oneTicks)} hostMathMs={ms(hostMathTicks)} sliceSetupMs={ms(sliceSetupTicks)} " +
               $"walks={M.WalkCount} walkMs={ms(M.WalkTicks)} faults={M.FaultCount}/{faultCaught} faultCatchMs={ms(faultCatchTicks)} " +
               $"fills={M.FillCount} fillMs={ms(M.FillTicks)} commits={M.CommitCount} commitMs={ms(M.CommitTicks)} " +
               $"codeChecks={M.CodeSliceChecks} codeCheckMs={ms(M.CodeSliceTicks)} codeReloads={M.CodeReloads} writesToCode={M.WritesToCode} slices={M.Slice} " +
               $"topAotFb=[{Top(aotFbOps,12)}] topOne=[{Top(oneOpcodes,16)}] topTrunc=[{Top(truncReasons,12)}]";
    }
    static class BlockIlMeta {
    internal const BindingFlags AllFlags=BindingFlags.Instance|BindingFlags.NonPublic|BindingFlags.Public;
    internal static readonly FieldInfo
        fM=typeof(Cpu).GetField(nameof(M),AllFlags)!,
        fFaulted=typeof(Mmu).GetField(nameof(Mmu.Faulted),AllFlags)!,
        fR=typeof(Cpu).GetField(nameof(r),AllFlags)!,
        fBlockPc=typeof(Cpu).GetField(nameof(blockPc),AllFlags)!;
    internal static readonly MethodInfo
        setRip=typeof(Cpu).GetProperty(nameof(rip),AllFlags)!.GetSetMethod(true)!,
        getFlags=typeof(Cpu).GetProperty(nameof(flags),AllFlags)!.GetGetMethod(true)!,
        getFs=typeof(Cpu).GetProperty(nameof(fs),AllFlags)!.GetGetMethod(true)!,
        getGs=typeof(Cpu).GetProperty(nameof(gs),AllFlags)!.GetGetMethod(true)!,
        mTryRead1=typeof(Mmu).GetMethod(nameof(Mmu.TryRead1),AllFlags)!,
        mTryRead2=typeof(Mmu).GetMethod(nameof(Mmu.TryRead2),AllFlags)!,
        mTryRead4=typeof(Mmu).GetMethod(nameof(Mmu.TryRead4),AllFlags)!,
        mTryRead8=typeof(Mmu).GetMethod(nameof(Mmu.TryRead8),AllFlags)!,
        mRead1NI=typeof(Mmu).GetMethod(nameof(Mmu.Read1NI),AllFlags)!,
        mRead2NI=typeof(Mmu).GetMethod(nameof(Mmu.Read2NI),AllFlags)!,
        mRead4NI=typeof(Mmu).GetMethod(nameof(Mmu.Read4NI),AllFlags)!,
        mRead8NI=typeof(Mmu).GetMethod(nameof(Mmu.Read8NI),AllFlags)!,
        mTryWrite1=typeof(Mmu).GetMethod(nameof(Mmu.TryWrite1),AllFlags)!,
        mTryWrite2=typeof(Mmu).GetMethod(nameof(Mmu.TryWrite2),AllFlags)!,
        mTryWrite4=typeof(Mmu).GetMethod(nameof(Mmu.TryWrite4),AllFlags)!,
        mTryWrite8=typeof(Mmu).GetMethod(nameof(Mmu.TryWrite8),AllFlags)!,
        mWrite1NI=typeof(Mmu).GetMethod(nameof(Mmu.Write1NI),AllFlags)!,
        mWrite2NI=typeof(Mmu).GetMethod(nameof(Mmu.Write2NI),AllFlags)!,
        mWrite4NI=typeof(Mmu).GetMethod(nameof(Mmu.Write4NI),AllFlags)!,
        mWrite8NI=typeof(Mmu).GetMethod(nameof(Mmu.Write8NI),AllFlags)!,
        mFastCmp8=typeof(Cpu).GetMethod(nameof(FastCmp8),AllFlags)!,
        mFastCmp16=typeof(Cpu).GetMethod(nameof(FastCmp16),AllFlags)!,
        mFastCmp32=typeof(Cpu).GetMethod(nameof(FastCmp32),AllFlags)!,
        mFastCmp64=typeof(Cpu).GetMethod(nameof(FastCmp64),AllFlags)!,
        mCmp8NI=typeof(Cpu).GetMethod(nameof(Cmp8NI),AllFlags)!,
        mCmp16NI=typeof(Cpu).GetMethod(nameof(Cmp16NI),AllFlags)!,
        mCmp32NI=typeof(Cpu).GetMethod(nameof(Cmp32NI),AllFlags)!,
        mCmp64NI=typeof(Cpu).GetMethod(nameof(Cmp64NI),AllFlags)!,
        mFastTest8=typeof(Cpu).GetMethod(nameof(FastTest8),AllFlags)!,
        mFastTest16=typeof(Cpu).GetMethod(nameof(FastTest16),AllFlags)!,
        mFastTest32=typeof(Cpu).GetMethod(nameof(FastTest32),AllFlags)!,
        mFastTest64=typeof(Cpu).GetMethod(nameof(FastTest64),AllFlags)!,
        mTest8NI=typeof(Cpu).GetMethod(nameof(Test8NI),AllFlags)!,
        mTest16NI=typeof(Cpu).GetMethod(nameof(Test16NI),AllFlags)!,
        mTest32NI=typeof(Cpu).GetMethod(nameof(Test32NI),AllFlags)!,
        mTest64NI=typeof(Cpu).GetMethod(nameof(Test64NI),AllFlags)!,
        mFastAdd32=typeof(Cpu).GetMethod(nameof(FastAdd32),AllFlags)!,
        mFastOr32=typeof(Cpu).GetMethod(nameof(FastOr32),AllFlags)!,
        mFastAnd32=typeof(Cpu).GetMethod(nameof(FastAnd32),AllFlags)!,
        mFastSub32=typeof(Cpu).GetMethod(nameof(FastSub32),AllFlags)!,
        mFastXor32=typeof(Cpu).GetMethod(nameof(FastXor32),AllFlags)!,
        mAdd32NI=typeof(Cpu).GetMethod(nameof(Add32NI),AllFlags)!,
        mOr32NI=typeof(Cpu).GetMethod(nameof(Or32NI),AllFlags)!,
        mAnd32NI=typeof(Cpu).GetMethod(nameof(And32NI),AllFlags)!,
        mSub32NI=typeof(Cpu).GetMethod(nameof(Sub32NI),AllFlags)!,
        mXor32NI=typeof(Cpu).GetMethod(nameof(Xor32NI),AllFlags)!,
        mFastAdd64=typeof(Cpu).GetMethod(nameof(FastAdd64),AllFlags)!,
        mFastOr64=typeof(Cpu).GetMethod(nameof(FastOr64),AllFlags)!,
        mFastAnd64=typeof(Cpu).GetMethod(nameof(FastAnd64),AllFlags)!,
        mFastSub64=typeof(Cpu).GetMethod(nameof(FastSub64),AllFlags)!,
        mFastXor64=typeof(Cpu).GetMethod(nameof(FastXor64),AllFlags)!,
        mAdd64NI=typeof(Cpu).GetMethod(nameof(Add64NI),AllFlags)!,
        mOr64NI=typeof(Cpu).GetMethod(nameof(Or64NI),AllFlags)!,
        mAnd64NI=typeof(Cpu).GetMethod(nameof(And64NI),AllFlags)!,
        mSub64NI=typeof(Cpu).GetMethod(nameof(Sub64NI),AllFlags)!,
        mXor64NI=typeof(Cpu).GetMethod(nameof(Xor64NI),AllFlags)!,
        mFastAlu8=typeof(Cpu).GetMethod(nameof(FastAlu8),AllFlags)!,
        mFastAlu16=typeof(Cpu).GetMethod(nameof(FastAlu16),AllFlags)!,
        mFastAlu32=typeof(Cpu).GetMethod(nameof(FastAlu32),AllFlags)!,
        mFastAlu64=typeof(Cpu).GetMethod(nameof(FastAlu64),AllFlags)!,
        mAlu8NI=typeof(Cpu).GetMethod(nameof(Alu8NI),AllFlags)!,
        mAlu16NI=typeof(Cpu).GetMethod(nameof(Alu16NI),AllFlags)!,
        mAlu32NI=typeof(Cpu).GetMethod(nameof(Alu32NI),AllFlags)!,
        mAlu64NI=typeof(Cpu).GetMethod(nameof(Alu64NI),AllFlags)!,
        mFastAluMem=typeof(Cpu).GetMethod(nameof(FastAluMem),AllFlags)!,
        mFastIncDec=typeof(Cpu).GetMethod(nameof(FastIncDec),AllFlags)!,
        mIncDecNI=typeof(Cpu).GetMethod(nameof(IncDecNI),AllFlags)!,
        mFastIncDecMem=typeof(Cpu).GetMethod(nameof(FastIncDecMem),AllFlags)!,
        mFastNeg=typeof(Cpu).GetMethod(nameof(FastNeg),AllFlags)!,
        mNegNI=typeof(Cpu).GetMethod(nameof(NegNI),AllFlags)!,
        mFastShift=typeof(Cpu).GetMethod(nameof(FastShift),AllFlags)!,
        mShiftNI=typeof(Cpu).GetMethod(nameof(ShiftNI),AllFlags)!,
        mFastImul=typeof(Cpu).GetMethod(nameof(FastImul),AllFlags)!,
        mImulNI=typeof(Cpu).GetMethod(nameof(ImulNI),AllFlags)!,
        mFastMulDiv=typeof(Cpu).GetMethod(nameof(FastMulDiv),AllFlags)!,
        mFastBtReg=typeof(Cpu).GetMethod(nameof(FastBtReg),AllFlags)!,
        mFastBtMem=typeof(Cpu).GetMethod(nameof(FastBtMem),AllFlags)!,
        mFastBsfBsr=typeof(Cpu).GetMethod(nameof(FastBsfBsr),AllFlags)!,
        mFastXchgMem=typeof(Cpu).GetMethod(nameof(FastXchgMem),AllFlags)!,
        mFastCmpxchg=typeof(Cpu).GetMethod(nameof(FastCmpxchg),AllFlags)!,
        mFastXadd=typeof(Cpu).GetMethod(nameof(FastXadd),AllFlags)!,
        mFastPopcnt=typeof(Cpu).GetMethod(nameof(FastPopcnt),AllFlags)!,
        mExecSimdMov=typeof(Cpu).GetMethod(nameof(ExecSimdMov),AllFlags)!,
        mExecSimdMovNI=typeof(Cpu).GetMethod(nameof(ExecSimdMovNI),AllFlags)!,
        mExecSimdOp=typeof(Cpu).GetMethod(nameof(ExecSimdOp),AllFlags)!,
        mExecCrc32=typeof(Cpu).GetMethod(nameof(ExecCrc32),AllFlags)!,
        mExecScalarFp=typeof(Cpu).GetMethod(nameof(ExecScalarFp),AllFlags)!,
        mExecVexFast=typeof(Cpu).GetMethod(nameof(ExecVexFast),AllFlags)!,
        mRevU32=typeof(BinaryPrimitives).GetMethod(nameof(BinaryPrimitives.ReverseEndianness),[typeof(uint)])!,
        mRevU64=typeof(BinaryPrimitives).GetMethod(nameof(BinaryPrimitives.ReverseEndianness),[typeof(ulong)])!;

    }
    static bool CanFault(Op op)=>op is Op.Load or Op.Store or Op.StoreImm or Op.Push or Op.PushImm or Op.PushMem or Op.Pop or Op.PopMem or Op.Leave
        or Op.AluLoad or Op.AluMemReg or Op.AluMemImm or Op.IncDecMem or Op.CmpMemReg or Op.CmpMemImm or Op.TestMemReg or Op.TestMemImm
        or Op.BtMem or Op.XchgMem or Op.MulDiv or Op.ScalarFp or Op.CallRel or Op.CallInd or Op.JmpInd or Op.Ret;
    static bool MayFault(in Micro o)=>CanFault(o.Op)||(o.Op is Op.Movzx or Op.Movsx or Op.Cmov or Op.ImulReg or Op.ImulImm or Op.BsfBsr or Op.Cmpxchg or Op.Xadd or Op.Popcnt or Op.SimdMov or Op.SimdOp or Op.Crc32 or Op.VexOp && (o.ScaleSeg&0x10)!=0);
    static bool ReadsFlags(in Micro o)=>o.Op is Op.Jcc or Op.Cmov or Op.Setcc
        ||(o.Op is Op.AluReg or Op.AluImm or Op.AluLoad or Op.AluMemReg or Op.AluMemImm && (o.Sub&7) is 2 or 3);
    static bool DefinesAllFlags(in Micro o)=>o.Op is Op.Neg or Op.TestReg or Op.TestImm
        ||(o.Op is Op.AluReg or Op.AluImm && o.Sub is 0 or 1 or 4 or 5 or 6 or 7)
        ||(o.Op==Op.Popcnt&&(o.ScaleSeg&0x10)==0)
        ||(o.Op==Op.BsfBsr&&o.Sub>=2&&(o.ScaleSeg&0x10)==0)
        ||(o.Op==Op.VexOp&&o.Sub is >=16 and <=19&&(o.ScaleSeg&0x10)==0)
        ||(o.Op==Op.SimdOp&&o.Sub==50&&(o.ScaleSeg&0x10)==0);
    static bool TouchesFlags(in Micro o)=>ReadsFlags(o)||DefinesAllFlags(o)||o.Op is Op.AluLoad or Op.AluMemReg or Op.AluMemImm
        or Op.CmpMemReg or Op.CmpMemImm or Op.TestMemReg or Op.TestMemImm or Op.Shift or Op.ShiftCl or Op.Inc or Op.Dec or Op.IncDecMem
        or Op.ImulReg or Op.ImulImm or Op.MulDiv or Op.BtReg or Op.BtMem or Op.BsfBsr or Op.Cmpxchg or Op.Xadd or Op.Popcnt
        ||(o.Op==Op.VexOp&&o.Sub is >=16 and <=19)
        ||(o.Op==Op.SimdOp&&o.Sub==50)||(o.Op==Op.ScalarFp&&o.Sub<=3);

    sealed class RegionNode
    {
        internal int Id,PageOff,RelOff,FallNode=-1,TargetNode=-1;
        internal uint LocalFallDelta;
        internal ulong LocalTargetDelta,FallDelta,TargetDelta;
        internal Micro[] Ops=[];
        internal int FuseKind,FuseWidth,FuseSub,FuseDst;
        internal bool FuseDedicatedLoc;
    }

    static bool TryMatchFusion(RegionNode u,out int kind,out int width,out int sub,out int dst){
        kind=width=sub=0;dst=-1;
        var ops=u.Ops;
        if(ops.Length<2||ops[^1].Op!=Op.Jcc)return false;
        ref readonly var prev=ref ops[^2];
        int c=ops[^1].Sub;
        if(prev.Width is 4 or 8 && prev.Op is Op.AluReg or Op.AluImm or Op.AluLoad or Op.CmpMemReg or Op.CmpMemImm && prev.Sub==7
           && c is 2 or 3 or 4 or 5 or 6 or 7 or 12 or 13 or 14 or 15){
            kind=1;width=prev.Width;return true;
        }
        if(prev.Width is 4 or 8 && prev.Op is Op.TestReg or Op.TestImm or Op.TestMemReg or Op.TestMemImm
           && c is 4 or 5 or 8 or 9 or 14 or 15){
            kind=2;width=prev.Width;return true;
        }
        if(prev.Width is 4 or 8 && prev.Op is Op.AluReg or Op.AluImm && prev.Sub is 0 or 1 or 4 or 5 or 6
           && c is 4 or 5 or 8 or 9){
            kind=3;width=prev.Width;sub=prev.Sub;dst=prev.Dst;return true;
        }
        if(prev.Width is 4 or 8 && prev.Op is Op.Inc or Op.Dec && c is 4 or 5 or 8 or 9){
            kind=4;width=prev.Width;sub=prev.Op==Op.Inc?0:5;dst=prev.Dst;return true;
        }
        return false;
    }

    // Lower validated hot x86-64 basic blocks — and tight intra-page loops (pruned to loop
    // nodes only, <= 4 blocks / <= 32 ops) — to position-independent safe managed IL. Keeping
    // every DynamicMethod <= 32 ops keeps RyuJIT fast (~1-2 ms) and stack-safe while running
    // multi-block inner loops with zero delegate transitions or redundant RFLAGS computation.
    Func<Cpu,int,int> CompileBlock(Block b){
        long t0=System.Diagnostics.Stopwatch.GetTimestamp();
        const int DiscoverNodes=6,DiscoverOps=48,MaxKeptNodes=4,MaxKeptOps=32;
        ulong frame=b.Paddr&~4095UL;
        int rootOff=(int)(b.Paddr&4095);
        M.Ram.ReadPage(frame,pageBuf);
        int winLo=Math.Max(0,rootOff-64);
        int winHi=Math.Min(4096,Math.Max(rootOff+256,rootOff+(int)b.FallDelta));

        var rawNodes=new List<RegionNode>(DiscoverNodes);
        var offToNode=new Dictionary<int,int>(8);
        var q=new Queue<int>(DiscoverNodes);
        var root=new RegionNode{Id=0,PageOff=rootOff,RelOff=0,Ops=b.Ops!,LocalFallDelta=b.FallDelta,LocalTargetDelta=b.TargetDelta};
        rawNodes.Add(root);offToNode[rootOff]=0;q.Enqueue(0);
        int totalOps=root.Ops.Length;

        int TryAddOrGet(int targetPageOff){
            if(targetPageOff<winLo||targetPageOff>=winHi)return -1;
            if(offToNode.TryGetValue(targetPageOff,out int existing))return existing;
            if(rawNodes.Count>=DiscoverNodes||totalOps>=DiscoverOps)return -1;
            DecodeSlice(pageBuf,targetPageOff,4096-targetPageOff,PairedMath||V3Active,V3Active,out var cOps,out uint cFall,out ulong cTgt,out _,null);
            if(cOps.Length==0||totalOps+cOps.Length>DiscoverOps||targetPageOff+(int)cFall>winHi)return -1;
            var nd=new RegionNode{Id=rawNodes.Count,PageOff=targetPageOff,RelOff=targetPageOff-rootOff,Ops=cOps,LocalFallDelta=cFall,LocalTargetDelta=cTgt};
            rawNodes.Add(nd);offToNode[targetPageOff]=nd.Id;totalOps+=cOps.Length;q.Enqueue(nd.Id);
            return nd.Id;
        }

        while(q.Count>0){
            var u=rawNodes[q.Dequeue()];
            ref readonly var last=ref u.Ops[^1];
            u.FallDelta=unchecked((ulong)(long)(u.RelOff+(int)u.LocalFallDelta));
            if(last.Op is Op.Jcc or Op.Jmp){
                u.TargetDelta=unchecked((ulong)((long)u.RelOff+(long)u.LocalTargetDelta));
                long tgtOffL=(long)u.PageOff+(long)u.LocalTargetDelta;
                if(tgtOffL>=winLo&&tgtOffL<winHi)u.TargetNode=TryAddOrGet((int)tgtOffL);
                if(last.Op==Op.Jcc)u.FallNode=TryAddOrGet(u.PageOff+(int)u.LocalFallDelta);
            }else if(last.Op==Op.CallRel){
                u.TargetDelta=unchecked((ulong)((long)u.RelOff+(long)u.LocalTargetDelta));
            }
        }

        // Keep ONLY nodes that participate in a loop back-edge (<= 4 nodes / <= 32 ops),
        // or a single unconditional JMP continuation (<= 2 nodes / <= 24 ops). All other
        // acyclic branches stay external exits so RyuJIT stays fast and never duplicates code.
        var keepFlags=new bool[rawNodes.Count];
        keepFlags[0]=true;
        bool foundLoop=false;
        for(int k=0;k<rawNodes.Count;k++){
            var u=rawNodes[k];
            if((u.TargetNode>=0&&u.TargetNode<=k)||(u.FallNode>=0&&u.FallNode<=k)){keepFlags[k]=true;foundLoop=true;}
        }
        if(foundLoop){
            bool prop=true;
            while(prop){
                prop=false;
                for(int k=0;k<rawNodes.Count;k++){
                    if(keepFlags[k])continue;
                    var u=rawNodes[k];
                    if((u.TargetNode>=0&&keepFlags[u.TargetNode])||(u.FallNode>=0&&keepFlags[u.FallNode])){keepFlags[k]=true;prop=true;}
                }
            }
        }else if(root.Ops[^1].Op==Op.Jmp&&root.TargetNode>0&&root.Ops.Length+rawNodes[root.TargetNode].Ops.Length<=24){
            keepFlags[root.TargetNode]=true;
        }

        var nodes=new List<RegionNode>(MaxKeptNodes);
        var remap=new int[rawNodes.Count];
        Array.Fill(remap,-1);
        int keptOps=0;
        for(int k=0;k<rawNodes.Count;k++){
            if(!keepFlags[k])continue;
            if(nodes.Count>=MaxKeptNodes||(k>0&&keptOps+rawNodes[k].Ops.Length>MaxKeptOps))continue;
            remap[k]=nodes.Count;
            rawNodes[k].Id=nodes.Count;
            nodes.Add(rawNodes[k]);
            keptOps+=rawNodes[k].Ops.Length;
        }
        for(int k=0;k<nodes.Count;k++){
            var u=nodes[k];
            u.TargetNode=u.TargetNode>=0?remap[u.TargetNode]:-1;
            u.FallNode=u.FallNode>=0?remap[u.FallNode]:-1;
        }

        int nNodes=nodes.Count;
        if(nNodes>1){
            int minOff=rootOff,maxOff=rootOff+(int)b.FallDelta;
            for(int k=1;k<nNodes;k++){
                int po=nodes[k].PageOff,pe=po+(int)nodes[k].LocalFallDelta;
                if(po<minOff)minOff=po;
                if(pe>maxOff)maxOff=pe;
            }
            b.RawShift=(short)(minOff-rootOff);
            b.RawLen=maxOff-minOff;
            b.RawWords=PackWords(pageBuf,minOff,b.RawLen);
        }

        bool hasLoop=false;
        for(int k=0;k<nNodes;k++){
            var u=nodes[k];
            if((u.FallNode>=0&&u.FallNode<=k)||(u.TargetNode>=0&&u.TargetNode<=k)){hasLoop=true;break;}
        }
        bool needRem=nNodes>1||hasLoop;
        b.HasBudget=needRem;

        // Cross-block register & MMU analysis
        ushort readMask=0,writeMask=0,directMask=0;
        bool usesMmu=false;
        for(int nk=0;nk<nNodes;nk++){
            var ops=nodes[nk].Ops;
            for(int i=0;i<ops.Length;i++){
                ref readonly var o=ref ops[i];
                if(o.Op is Op.Load or Op.Store or Op.StoreImm or Op.Push or Op.PushImm or Op.PushMem or Op.Pop or Op.PopMem or Op.Leave or Op.AluLoad or Op.CmpMemReg or Op.CmpMemImm or Op.TestMemReg or Op.TestMemImm or Op.CallRel or Op.CallInd or Op.JmpInd or Op.Ret
                   ||(o.Op is Op.Movzx or Op.Movsx or Op.ImulReg or Op.ImulImm or Op.Cmov or Op.BsfBsr or Op.Popcnt && (o.ScaleSeg&0x10)!=0))
                    usesMmu=true;
                if(o.Base>=0)readMask|=(ushort)(1<<o.Base);
                if(o.Index>=0)readMask|=(ushort)(1<<o.Index);
                if(o.Op==Op.XchgMem){
                    if(o.Src>=0)directMask|=(ushort)(1<<o.Src);
                    continue;
                }
                if(o.Op==Op.SimdMov){
                    if(o.Sub==10&&(o.ScaleSeg&0x10)==0&&o.Src>=0)directMask|=(ushort)(1<<o.Src);
                    if(o.Sub==11&&(o.ScaleSeg&0x10)==0&&o.Dst>=0)directMask|=(ushort)(1<<o.Dst);
                    continue;
                }
                if(o.Op==Op.SimdOp){
                    if(o.Sub is 37 or 38 or 39&&o.Dst>=0)directMask|=(ushort)(1<<o.Dst);
                    continue;
                }
                if(o.Op==Op.Crc32){
                    if(o.Dst>=0)directMask|=(ushort)(1<<o.Dst);
                    if((o.ScaleSeg&0x10)==0&&o.Src>=0)directMask|=(ushort)(1<<o.Src);
                    continue;
                }
                if(o.Op==Op.ScalarFp){
                    if(o.Sub==4&&(o.ScaleSeg&0x10)==0&&o.Src>=0)directMask|=(ushort)(1<<o.Src);
                    if(o.Sub==5&&o.Dst>=0)directMask|=(ushort)(1<<o.Dst);
                    continue;
                }
                if(o.Op==Op.VexOp){
                    bool isM=(o.ScaleSeg&0x10)!=0;
                    if(o.Sub==10&&!isM&&o.Src>=0)directMask|=(ushort)(1<<o.Src);
                    else if(o.Sub==11&&!isM&&o.Dst>=0)directMask|=(ushort)(1<<o.Dst);
                    else if(o.Sub is >=16 and <=23){
                        if(o.Dst>=0)directMask|=(ushort)(1<<o.Dst);
                        if(!isM&&o.Src>=0)directMask|=(ushort)(1<<o.Src);
                        if(o.Sub is 16 or 20 or 21 or 22)directMask|=(ushort)(1<<(int)(o.Imm2&15));
                    }
                    else if(o.Sub==24&&!isM&&o.Src>=0)directMask|=(ushort)(1<<o.Src);
                    else if(o.Sub==25&&o.Dst>=0)directMask|=(ushort)(1<<o.Dst);
                    continue;
                }
                if(o.Op==Op.Cmpxchg){
                    directMask|=(ushort)((1<<0)|(1<<o.Src));
                    if((o.ScaleSeg&0x10)==0&&o.Dst>=0)directMask|=(ushort)(1<<o.Dst);
                    continue;
                }
                if(o.Op==Op.Xadd){
                    directMask|=(ushort)(1<<o.Src);
                    if((o.ScaleSeg&0x10)==0&&o.Dst>=0)directMask|=(ushort)(1<<o.Dst);
                    continue;
                }
                if(o.Op==Op.MulDiv){
                    directMask|=(1<<0)|(1<<2);
                    if((o.ScaleSeg&0x10)==0&&o.Src>=0)directMask|=(ushort)(1<<o.Src);
                    continue;
                }
                if(o.Src>=0){readMask|=(ushort)(1<<o.Src);if(o.Op==Op.XchgReg)writeMask|=(ushort)(1<<o.Src);}
                if(o.Dst>=0){
                    if(o.Op is Op.BsfBsr or Op.Popcnt){directMask|=(ushort)(1<<o.Dst);}
                    else if(o.Op is Op.TestReg or Op.TestImm||(o.Op is Op.AluReg or Op.AluImm or Op.AluLoad && o.Sub==7)||(o.Op==Op.BtReg&&(o.Sub&7)==4)){
                        readMask|=(ushort)(1<<o.Dst);
                    }else{
                        writeMask|=(ushort)(1<<o.Dst);
                        if(o.Width<4||o.Op is Op.AluReg or Op.AluImm or Op.AluLoad or Op.Shift or Op.ShiftCl or Op.Not or Op.Neg or Op.Inc or Op.Dec or Op.ImulReg or Op.Cmov or Op.BtReg or Op.Bswap or Op.XchgReg)
                            readMask|=(ushort)(1<<o.Dst);
                    }
                }
                switch(o.Op){
                    case Op.Push:case Op.PushImm:case Op.PushMem:case Op.Pop:case Op.PopMem:case Op.CallRel:case Op.CallInd:case Op.Ret:
                        readMask|=1<<4;writeMask|=1<<4;break;
                    case Op.Leave:readMask|=1<<5;writeMask|=(1<<4)|(1<<5);break;
                    case Op.ShiftCl:readMask|=1<<1;break;
                    case Op.SignExt:readMask|=1<<0;if(o.Sub==0)writeMask|=1<<0;else{writeMask|=1<<2;if(o.Width<4)readMask|=1<<2;}break;
                }
            }
        }
        ushort cachedMask=(ushort)((readMask|writeMask)&~directMask);
        ushort flushMask=(ushort)(writeMask&~directMask);

        // Per-node entry RFLAGS liveness (every internal edge may exit when remLoc runs out)
        var flagsLiveIn=new bool[nNodes];
        for(int k=0;k<nNodes;k++){
            var u=nodes[k];
            bool live=true;
            for(int i=u.Ops.Length-1;i>=0;i--){
                ref readonly var o=ref u.Ops[i];
                if(DefinesAllFlags(o))live=false;
                if(ReadsFlags(o)||MayFault(o))live=true;
            }
            flagsLiveIn[k]=live;
        }

        // Detect single back-edge to node 0 eligible for deferred-across-fault flag materialization
        int backTo0Count=0,backTo0Node=-1;bool backTo0Taken=false;
        for(int k=0;k<nNodes;k++){
            var u=nodes[k];
            if(u.TargetNode==0){backTo0Count++;backTo0Node=k;backTo0Taken=true;}
            if(u.FallNode==0){backTo0Count++;backTo0Node=k;backTo0Taken=false;}
        }
        int deferLatchId=-1;bool deferLatchTaken=false;int firstDef0=-1;
        if(backTo0Count==1&&TryMatchFusion(nodes[backTo0Node],out _,out _,out _,out _)){
            var rOps=nodes[0].Ops;
            int scanEnd=backTo0Node==0?rOps.Length-2:rOps.Length;
            bool safe=true;int defAt=-1;
            for(int i=0;i<scanEnd;i++){
                if(DefinesAllFlags(rOps[i])){defAt=i;break;}
                if(TouchesFlags(rOps[i])){safe=false;break;}
            }
            if(safe&&(defAt>=0||backTo0Node==0)){
                deferLatchId=backTo0Node;deferLatchTaken=backTo0Taken;
                firstDef0=defAt>=0?defAt:rOps.Length-2;
            }
        }

        // Enable pred+Jcc fusion on every node where at least one outgoing edge skips flag materialization
        bool anySharedFuse=false;
        for(int k=0;k<nNodes;k++){
            var u=nodes[k];
            if(!TryMatchFusion(u,out int fk,out int fw,out int fs,out int fd))continue;
            bool tgtSkips=(u.TargetNode>=0&&!flagsLiveIn[u.TargetNode])||(k==deferLatchId&&deferLatchTaken);
            bool fallSkips=(u.FallNode>=0&&!flagsLiveIn[u.FallNode])||(k==deferLatchId&&!deferLatchTaken);
            if(tgtSkips||fallSkips){
                u.FuseKind=fk;u.FuseWidth=fw;u.FuseSub=fs;u.FuseDst=fd;
                if(k==deferLatchId)u.FuseDedicatedLoc=true;
                else anySharedFuse=true;
            }
        }

        var dm=new DynamicMethod("Chrix_amd64_region",typeof(int),[typeof(Cpu),typeof(int)],typeof(Cpu),false);
        var il=dm.GetILGenerator();

        var regsLoc=il.DeclareLocal(typeof(ulong[]));
        LocalBuilder? mmuLoc=usesMmu?il.DeclareLocal(typeof(Mmu)):null;
        var pcLoc=il.DeclareLocal(typeof(ulong));
        var tmpLoc=il.DeclareLocal(typeof(ulong));
        var tmp2Loc=il.DeclareLocal(typeof(ulong));
        var stLoc=il.DeclareLocal(typeof(int));
        var regLocs=new LocalBuilder?[16];
        for(int k=0;k<16;k++)if((cachedMask&(1<<k))!=0)regLocs[k]=il.DeclareLocal(typeof(ulong));
        LocalBuilder? remLoc=needRem?il.DeclareLocal(typeof(int)):null;
        LocalBuilder? cmpLhsLoc=anySharedFuse?il.DeclareLocal(typeof(ulong)):null;
        LocalBuilder? cmpRhsLoc=anySharedFuse?il.DeclareLocal(typeof(ulong)):null;
        LocalBuilder? latchLhsLoc=deferLatchId>=0?il.DeclareLocal(typeof(ulong)):null;
        LocalBuilder? latchRhsLoc=deferLatchId>=0?il.DeclareLocal(typeof(ulong)):null;
        var nodeLabels=new Label[nNodes];
        for(int k=0;k<nNodes;k++)nodeLabels[k]=il.DefineLabel();
        var coldFaults=new List<(Label Lbl,int NodeId,int Idx,int RelOff)>();
        var coldWrites=new List<(Label Lbl,int NodeId,int Idx,int RelOff,int RelNext,int RspMode)>();

        void self()=>il.Emit(OpCodes.Ldarg_0);
        void integer(int x)=>il.Emit(OpCodes.Ldc_I4,x);
        void imm(ulong x)=>il.Emit(OpCodes.Ldc_I8,unchecked((long)x));
        void rawSlot(int regIdx){il.Emit(OpCodes.Ldloc,regsLoc);integer(regIdx);}
        void reg(int regIdx){
            var rl=regLocs[regIdx];
            if(rl!=null)il.Emit(OpCodes.Ldloc,rl);
            else{rawSlot(regIdx);il.Emit(OpCodes.Ldelem_I8);}
        }
        void truncate(int w){if(w==4){il.Emit(OpCodes.Conv_U4);il.Emit(OpCodes.Conv_U8);}}
        void emitPcPlus(ulong delta){il.Emit(OpCodes.Ldloc,pcLoc);if(delta!=0){imm(delta);il.Emit(OpCodes.Add);}}
        void emitFlushRegs(){
            for(int k=0;k<16;k++)if((flushMask&(1<<k))!=0){rawSlot(k);il.Emit(OpCodes.Ldloc,regLocs[k]!);il.Emit(OpCodes.Stelem_I8);}
        }
        void emitEa(in Micro o,int nodeRelOff){
            bool has=false;
            ulong disp=o.Val;
            if(o.Base>=0){reg(o.Base);has=true;}
            else if(o.Base==-2){il.Emit(OpCodes.Ldloc,pcLoc);has=true;disp=unchecked(disp+(ulong)(long)nodeRelOff);}
            if(o.Index>=0){reg(o.Index);int sc=o.ScaleSeg&3;if(sc!=0){integer(sc);il.Emit(OpCodes.Shl);}if(has)il.Emit(OpCodes.Add);else has=true;}
            int seg=(o.ScaleSeg>>2)&3;
            if(seg==1){self();il.Emit(OpCodes.Call,BlockIlMeta.getFs);if(has)il.Emit(OpCodes.Add);else has=true;}
            else if(seg==2){self();il.Emit(OpCodes.Call,BlockIlMeta.getGs);if(has)il.Emit(OpCodes.Add);else has=true;}
            if(disp!=0||!has){imm(disp);if(has)il.Emit(OpCodes.Add);}
        }
        // Dual-tier inlining: tiny inner loops (<= 12 ops) inline MMU/ALU helpers for native-like
        // throughput, while larger loops and non-loop blocks call compact [NoInlining] helpers
        // (~8x faster RyuJIT compile, smaller L1I footprint, and guaranteed stack-safe in RyuJIT).
        bool inlineHot=hasLoop&&keptOps<=12;
        MethodInfo readMethod(int w)=>inlineHot
            ?(w switch{1=>BlockIlMeta.mTryRead1,2=>BlockIlMeta.mTryRead2,4=>BlockIlMeta.mTryRead4,_=>BlockIlMeta.mTryRead8})
            :(w switch{1=>BlockIlMeta.mRead1NI,2=>BlockIlMeta.mRead2NI,4=>BlockIlMeta.mRead4NI,_=>BlockIlMeta.mRead8NI});
        MethodInfo writeMethod(int w)=>inlineHot
            ?(w switch{1=>BlockIlMeta.mTryWrite1,2=>BlockIlMeta.mTryWrite2,4=>BlockIlMeta.mTryWrite4,_=>BlockIlMeta.mTryWrite8})
            :(w switch{1=>BlockIlMeta.mWrite1NI,2=>BlockIlMeta.mWrite2NI,4=>BlockIlMeta.mWrite4NI,_=>BlockIlMeta.mWrite8NI});
        MethodInfo cmpMethod(int w)=>inlineHot
            ?(w switch{1=>BlockIlMeta.mFastCmp8,2=>BlockIlMeta.mFastCmp16,4=>BlockIlMeta.mFastCmp32,_=>BlockIlMeta.mFastCmp64})
            :(w switch{1=>BlockIlMeta.mCmp8NI,2=>BlockIlMeta.mCmp16NI,4=>BlockIlMeta.mCmp32NI,_=>BlockIlMeta.mCmp64NI});
        MethodInfo testMethod(int w)=>inlineHot
            ?(w switch{1=>BlockIlMeta.mFastTest8,2=>BlockIlMeta.mFastTest16,4=>BlockIlMeta.mFastTest32,_=>BlockIlMeta.mFastTest64})
            :(w switch{1=>BlockIlMeta.mTest8NI,2=>BlockIlMeta.mTest16NI,4=>BlockIlMeta.mTest32NI,_=>BlockIlMeta.mTest64NI});
        MethodInfo aluMethod(int w)=>inlineHot
            ?(w switch{1=>BlockIlMeta.mFastAlu8,2=>BlockIlMeta.mFastAlu16,4=>BlockIlMeta.mFastAlu32,_=>BlockIlMeta.mFastAlu64})
            :(w switch{1=>BlockIlMeta.mAlu8NI,2=>BlockIlMeta.mAlu16NI,4=>BlockIlMeta.mAlu32NI,_=>BlockIlMeta.mAlu64NI});
        MethodInfo? fastSpecAlu(int sub,int w)=>inlineHot
            ?(w switch{4=>sub switch{0=>BlockIlMeta.mFastAdd32,1=>BlockIlMeta.mFastOr32,4=>BlockIlMeta.mFastAnd32,5=>BlockIlMeta.mFastSub32,6=>BlockIlMeta.mFastXor32,_=>null},8=>sub switch{0=>BlockIlMeta.mFastAdd64,1=>BlockIlMeta.mFastOr64,4=>BlockIlMeta.mFastAnd64,5=>BlockIlMeta.mFastSub64,6=>BlockIlMeta.mFastXor64,_=>null},_=>null})
            :(w switch{4=>sub switch{0=>BlockIlMeta.mAdd32NI,1=>BlockIlMeta.mOr32NI,4=>BlockIlMeta.mAnd32NI,5=>BlockIlMeta.mSub32NI,6=>BlockIlMeta.mXor32NI,_=>null},8=>sub switch{0=>BlockIlMeta.mAdd64NI,1=>BlockIlMeta.mOr64NI,4=>BlockIlMeta.mAnd64NI,5=>BlockIlMeta.mSub64NI,6=>BlockIlMeta.mXor64NI,_=>null},_=>null});
        MethodInfo incDecMethod=inlineHot?BlockIlMeta.mFastIncDec:BlockIlMeta.mIncDecNI;
        MethodInfo negMethod=inlineHot?BlockIlMeta.mFastNeg:BlockIlMeta.mNegNI;
        MethodInfo shiftMethod=inlineHot?BlockIlMeta.mFastShift:BlockIlMeta.mShiftNI;
        MethodInfo imulMethod=inlineHot?BlockIlMeta.mFastImul:BlockIlMeta.mImulNI;
        MethodInfo simdMovMethod=inlineHot?BlockIlMeta.mExecSimdMov:BlockIlMeta.mExecSimdMovNI;
        MethodInfo read8M=readMethod(8),write8M=writeMethod(8);

        void emitMaterializeFusedFlags(RegionNode fn){
            var lhsLoc=fn.FuseDedicatedLoc?latchLhsLoc!:cmpLhsLoc!;
            var rhsLoc=fn.FuseDedicatedLoc?latchRhsLoc!:cmpRhsLoc!;
            if(fn.FuseKind==1){self();il.Emit(OpCodes.Ldloc,lhsLoc);il.Emit(OpCodes.Ldloc,rhsLoc);il.Emit(OpCodes.Call,cmpMethod(fn.FuseWidth));}
            else if(fn.FuseKind==2){self();il.Emit(OpCodes.Ldloc,lhsLoc);il.Emit(OpCodes.Ldloc,rhsLoc);il.Emit(OpCodes.Call,testMethod(fn.FuseWidth));}
            else if(fn.FuseKind==3){
                var spec=fastSpecAlu(fn.FuseSub,fn.FuseWidth);
                self();if(spec==null)integer(fn.FuseSub);il.Emit(OpCodes.Ldloc,lhsLoc);il.Emit(OpCodes.Ldloc,rhsLoc);il.Emit(OpCodes.Call,spec??aluMethod(fn.FuseWidth));il.Emit(OpCodes.Pop);
            }
            else if(fn.FuseKind==4){self();integer(fn.FuseSub);integer(fn.FuseWidth);il.Emit(OpCodes.Ldloc,lhsLoc);il.Emit(OpCodes.Call,incDecMethod);il.Emit(OpCodes.Pop);}
        }
        void emitMaterializeDeferIfLooped(int nodeId,int idx){
            if(deferLatchId>=0&&nodeId==0&&idx<=firstDef0){
                var skip=il.DefineLabel();
                il.Emit(OpCodes.Ldloc,remLoc!);il.Emit(OpCodes.Ldarg_1);il.Emit(OpCodes.Beq,skip);
                emitMaterializeFusedFlags(nodes[deferLatchId]);
                il.MarkLabel(skip);
            }
        }
        void emitRetCount(int add){
            emitFlushRegs();
            if(!needRem){integer(add);il.Emit(OpCodes.Ret);return;}
            il.Emit(OpCodes.Ldarg_1);il.Emit(OpCodes.Ldloc,remLoc!);il.Emit(OpCodes.Sub);if(add!=0){integer(add);il.Emit(OpCodes.Add);}il.Emit(OpCodes.Ret);
        }
        void emitFaultRet(int idx){
            emitFlushRegs();
            if(!needRem){integer(-(idx+1));il.Emit(OpCodes.Ret);return;}
            il.Emit(OpCodes.Ldarg_1);il.Emit(OpCodes.Ldloc,remLoc!);il.Emit(OpCodes.Sub);integer(idx+1);il.Emit(OpCodes.Add);il.Emit(OpCodes.Neg);il.Emit(OpCodes.Ret);
        }
        void emitCheckReadFault(int nodeId,int i,int relOff){
            var fl=il.DefineLabel();
            coldFaults.Add((fl,nodeId,i,relOff));
            il.Emit(OpCodes.Ldloc,mmuLoc!);il.Emit(OpCodes.Ldfld,BlockIlMeta.fFaulted);il.Emit(OpCodes.Brtrue,fl);
        }
        void emitReadToTmp(in Micro o,int w,int nodeId,int i,int nodeRelOff){
            il.Emit(OpCodes.Ldloc,mmuLoc!);emitEa(o,nodeRelOff);il.Emit(OpCodes.Call,readMethod(w));il.Emit(OpCodes.Stloc,tmpLoc);
            emitCheckReadFault(nodeId,i,nodeRelOff+o.Off);
        }
        void emitWriteCheck(int nodeId,int i,int relOff,int relNext,int rspMode=0){
            var wl=il.DefineLabel();
            coldWrites.Add((wl,nodeId,i,relOff,relNext,rspMode));
            il.Emit(OpCodes.Dup);il.Emit(OpCodes.Stloc,stLoc);il.Emit(OpCodes.Brtrue,wl);
        }
        void storeRegVal(int dst){
            var rl=regLocs[dst];
            if(rl!=null)il.Emit(OpCodes.Stloc,rl);
            else{il.Emit(OpCodes.Stloc,tmpLoc);rawSlot(dst);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stelem_I8);}
        }
        void storeSubFromTmp(int dst,int w){
            ulong mask=w==1?0xffUL:0xffffUL;
            reg(dst);imm(~mask);il.Emit(OpCodes.And);
            il.Emit(OpCodes.Ldloc,tmpLoc);imm(mask);il.Emit(OpCodes.And);
            il.Emit(OpCodes.Or);storeRegVal(dst);
        }
        void storeRegFromTmp(int dst,int w){
            if(w<4)storeSubFromTmp(dst,w);
            else{il.Emit(OpCodes.Ldloc,tmpLoc);truncate(w);storeRegVal(dst);}
        }
        void emitCondValue(int c){
            int cc=c>>1;bool inv=(c&1)!=0;
            self();il.Emit(OpCodes.Call,BlockIlMeta.getFlags);
            if(cc<=5){
                int mask=cc switch{0=>2048,1=>1,2=>64,3=>65,4=>128,_=>4};
                integer(mask);il.Emit(OpCodes.And);
                il.Emit(OpCodes.Ldc_I4_0);il.Emit(inv?OpCodes.Ceq:OpCodes.Cgt_Un);
            }else if(cc==6){
                il.Emit(OpCodes.Stloc,stLoc);
                il.Emit(OpCodes.Ldloc,stLoc);integer(7);il.Emit(OpCodes.Shr_Un);
                il.Emit(OpCodes.Ldloc,stLoc);integer(11);il.Emit(OpCodes.Shr_Un);
                il.Emit(OpCodes.Xor);il.Emit(OpCodes.Ldc_I4_1);il.Emit(OpCodes.And);
                if(inv){il.Emit(OpCodes.Ldc_I4_1);il.Emit(OpCodes.Xor);}
            }else{
                il.Emit(OpCodes.Stloc,stLoc);
                il.Emit(OpCodes.Ldloc,stLoc);integer(7);il.Emit(OpCodes.Shr_Un);
                il.Emit(OpCodes.Ldloc,stLoc);integer(11);il.Emit(OpCodes.Shr_Un);
                il.Emit(OpCodes.Xor);il.Emit(OpCodes.Ldc_I4_1);il.Emit(OpCodes.And);
                il.Emit(OpCodes.Ldloc,stLoc);integer(6);il.Emit(OpCodes.Shr_Un);il.Emit(OpCodes.Ldc_I4_1);il.Emit(OpCodes.And);
                il.Emit(OpCodes.Or);
                if(inv){il.Emit(OpCodes.Ldc_I4_1);il.Emit(OpCodes.Xor);}
            }
        }
        void emitBranchIfFalse(int c,Label target){
            int cc=c>>1;bool inv=(c&1)!=0;
            if(cc<=5){
                int mask=cc switch{0=>2048,1=>1,2=>64,3=>65,4=>128,_=>4};
                self();il.Emit(OpCodes.Call,BlockIlMeta.getFlags);integer(mask);il.Emit(OpCodes.And);
                il.Emit(inv?OpCodes.Brtrue:OpCodes.Brfalse,target);
            }else{
                emitCondValue(c);il.Emit(OpCodes.Brfalse,target);
            }
        }
        void emitEdgeTransition(RegionNode u,int targetId,ulong exitDelta,bool isFused,bool isTakenEdge){
            int nOps=u.Ops.Length;
            if(targetId<0){
                if(isFused)emitMaterializeFusedFlags(u);
                self();emitPcPlus(exitDelta);il.Emit(OpCodes.Call,BlockIlMeta.setRip);
                emitRetCount(nOps);
                return;
            }
            bool isDeferEdge=isFused&&u.Id==deferLatchId&&isTakenEdge==deferLatchTaken;
            bool needMatOnInternal=isFused&&!isDeferEdge&&flagsLiveIn[targetId];
            int nextOps=nodes[targetId].Ops.Length;
            var exitLbl=il.DefineLabel();
            il.Emit(OpCodes.Ldloc,remLoc!);integer(nOps);il.Emit(OpCodes.Sub);il.Emit(OpCodes.Dup);il.Emit(OpCodes.Stloc,remLoc!);
            integer(nextOps);il.Emit(OpCodes.Blt,exitLbl);
            if(needMatOnInternal)emitMaterializeFusedFlags(u);
            il.Emit(OpCodes.Br,nodeLabels[targetId]);
            il.MarkLabel(exitLbl);
            if(isFused)emitMaterializeFusedFlags(u);
            self();emitPcPlus(exitDelta);il.Emit(OpCodes.Call,BlockIlMeta.setRip);
            emitFlushRegs();il.Emit(OpCodes.Ldarg_1);il.Emit(OpCodes.Ldloc,remLoc!);il.Emit(OpCodes.Sub);il.Emit(OpCodes.Ret);
        }

        // Prologue: load Cpu refs & cached GPRs once for the entire multi-block region
        self();il.Emit(OpCodes.Ldfld,BlockIlMeta.fR);il.Emit(OpCodes.Stloc,regsLoc);
        if(usesMmu){self();il.Emit(OpCodes.Ldfld,BlockIlMeta.fM);il.Emit(OpCodes.Stloc,mmuLoc!);}
        self();il.Emit(OpCodes.Ldfld,BlockIlMeta.fBlockPc);il.Emit(OpCodes.Stloc,pcLoc);
        for(int k=0;k<16;k++)if(regLocs[k]!=null){rawSlot(k);il.Emit(OpCodes.Ldelem_I8);il.Emit(OpCodes.Stloc,regLocs[k]!);}
        if(needRem){il.Emit(OpCodes.Ldarg_1);il.Emit(OpCodes.Stloc,remLoc!);}

        for(int nk=0;nk<nNodes;nk++){
            var u=nodes[nk];
            var ops=u.Ops;
            int relOff=u.RelOff;
            il.MarkLabel(nodeLabels[nk]);

            // Precompute per-op dead-flag flags within node u
            var deadFlags=new bool[ops.Length];
            bool liveAfter=true;
            for(int i=ops.Length-1;i>=0;i--){
                deadFlags[i]=!liveAfter;
                ref readonly var oi=ref ops[i];
                if(DefinesAllFlags(oi))liveAfter=false;
                if(ReadsFlags(oi)||MayFault(oi))liveAfter=true;
            }

            var fLhsLoc=u.FuseKind!=0?(u.FuseDedicatedLoc?latchLhsLoc!:cmpLhsLoc!):null;
            var fRhsLoc=u.FuseKind!=0?(u.FuseDedicatedLoc?latchRhsLoc!:cmpRhsLoc!):null;
            bool terminated=false;

            for(int i=0;i<ops.Length;i++){
                ref readonly var o=ref ops[i];int d=o.Dst,w=o.Width;
                bool isFusedPred=u.FuseKind!=0&&i==ops.Length-2;
                bool dead=deadFlags[i];
                switch(o.Op){
                    case Op.Nop:break;
                    case Op.Mov:
                        if(w<4){reg(o.Src);il.Emit(OpCodes.Stloc,tmpLoc);storeSubFromTmp(d,w);}
                        else{reg(o.Src);truncate(w);storeRegVal(d);}
                        break;
                    case Op.Imm:
                        if(w<4){ulong mask=w==1?0xffUL:0xffffUL;reg(d);imm(~mask);il.Emit(OpCodes.And);imm(o.Val&mask);il.Emit(OpCodes.Or);storeRegVal(d);}
                        else{imm(o.Val);truncate(w);storeRegVal(d);}
                        break;
                    case Op.Lea:
                        emitEa(o,relOff);truncate(w);storeRegVal(d);
                        break;
                    case Op.Load:
                        emitReadToTmp(o,w,nk,i,relOff);
                        storeRegFromTmp(d,w);
                        break;
                    case Op.Movzx:
                        if((o.ScaleSeg&0x10)!=0){emitReadToTmp(o,o.Sub,nk,i,relOff);storeRegFromTmp(d,w);}
                        else{
                            reg(o.Src);
                            if(o.Sub==0x81){integer(8);il.Emit(OpCodes.Shr_Un);imm(0xffUL);}
                            else imm(o.Sub==1?0xffUL:0xffffUL);
                            il.Emit(OpCodes.And);
                            if(w<4){il.Emit(OpCodes.Stloc,tmpLoc);storeSubFromTmp(d,w);}
                            else storeRegVal(d);
                        }
                        break;
                    case Op.Movsx:
                        if((o.ScaleSeg&0x10)!=0){emitReadToTmp(o,o.Sub,nk,i,relOff);il.Emit(OpCodes.Ldloc,tmpLoc);}
                        else{reg(o.Src);}
                        il.Emit(o.Sub==1?OpCodes.Conv_I1:o.Sub==2?OpCodes.Conv_I2:OpCodes.Conv_I4);
                        il.Emit(OpCodes.Conv_I8);il.Emit(OpCodes.Stloc,tmpLoc);
                        storeRegFromTmp(d,w);
                        break;
                    case Op.Store:
                        il.Emit(OpCodes.Ldloc,mmuLoc!);emitEa(o,relOff);reg(o.Src);
                        if(o.Sub!=0){integer(8);il.Emit(OpCodes.Shr_Un);}
                        il.Emit(OpCodes.Call,writeMethod(w));
                        emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next);
                        break;
                    case Op.StoreImm:
                        il.Emit(OpCodes.Ldloc,mmuLoc!);emitEa(o,relOff);imm(o.Imm2);il.Emit(OpCodes.Call,writeMethod(w));
                        emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next);
                        break;
                    case Op.Push:
                        reg(4);imm(8);il.Emit(OpCodes.Sub);il.Emit(OpCodes.Stloc,tmpLoc);
                        il.Emit(OpCodes.Ldloc,mmuLoc!);il.Emit(OpCodes.Ldloc,tmpLoc);reg(o.Src);il.Emit(OpCodes.Call,write8M);
                        emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next,rspMode:1);
                        il.Emit(OpCodes.Ldloc,tmpLoc);storeRegVal(4);
                        break;
                    case Op.PushImm:
                        reg(4);imm(8);il.Emit(OpCodes.Sub);il.Emit(OpCodes.Stloc,tmpLoc);
                        il.Emit(OpCodes.Ldloc,mmuLoc!);il.Emit(OpCodes.Ldloc,tmpLoc);imm(o.Val);il.Emit(OpCodes.Call,write8M);
                        emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next,rspMode:1);
                        il.Emit(OpCodes.Ldloc,tmpLoc);storeRegVal(4);
                        break;
                    case Op.PushMem:
                        emitReadToTmp(o,8,nk,i,relOff);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stloc,tmp2Loc);
                        reg(4);imm(8);il.Emit(OpCodes.Sub);il.Emit(OpCodes.Stloc,tmpLoc);
                        il.Emit(OpCodes.Ldloc,mmuLoc!);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Ldloc,tmp2Loc);il.Emit(OpCodes.Call,write8M);
                        emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next,rspMode:1);
                        il.Emit(OpCodes.Ldloc,tmpLoc);storeRegVal(4);
                        break;
                    case Op.Pop:
                        il.Emit(OpCodes.Ldloc,mmuLoc!);reg(4);il.Emit(OpCodes.Call,read8M);il.Emit(OpCodes.Stloc,tmpLoc);
                        emitCheckReadFault(nk,i,relOff+o.Off);
                        reg(4);imm(8);il.Emit(OpCodes.Add);storeRegVal(4);
                        il.Emit(OpCodes.Ldloc,tmpLoc);storeRegVal(d);
                        break;
                    case Op.PopMem:
                        reg(4);il.Emit(OpCodes.Stloc,tmpLoc);
                        il.Emit(OpCodes.Ldloc,mmuLoc!);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Call,read8M);il.Emit(OpCodes.Stloc,tmp2Loc);
                        emitCheckReadFault(nk,i,relOff+o.Off);
                        il.Emit(OpCodes.Ldloc,tmpLoc);imm(8);il.Emit(OpCodes.Add);storeRegVal(4);
                        il.Emit(OpCodes.Ldloc,mmuLoc!);emitEa(o,relOff);il.Emit(OpCodes.Ldloc,tmp2Loc);il.Emit(OpCodes.Call,write8M);
                        emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next,rspMode:2);
                        break;
                    case Op.Leave:
                        reg(5);il.Emit(OpCodes.Stloc,tmp2Loc);
                        il.Emit(OpCodes.Ldloc,mmuLoc!);il.Emit(OpCodes.Ldloc,tmp2Loc);il.Emit(OpCodes.Call,read8M);il.Emit(OpCodes.Stloc,tmpLoc);
                        emitCheckReadFault(nk,i,relOff+o.Off);
                        il.Emit(OpCodes.Ldloc,tmp2Loc);imm(8);il.Emit(OpCodes.Add);storeRegVal(4);
                        il.Emit(OpCodes.Ldloc,tmpLoc);storeRegVal(5);
                        break;
                    case Op.AluReg:case Op.AluImm:
                        if(o.Sub==7){
                            if(isFusedPred){
                                reg(d);truncate(w);il.Emit(OpCodes.Stloc,fLhsLoc!);
                                if(o.Op==Op.AluImm)imm(o.Val);else reg(o.Src);truncate(w);il.Emit(OpCodes.Stloc,fRhsLoc!);
                            }else if(!dead){self();reg(d);if(o.Op==Op.AluImm)imm(o.Val);else reg(o.Src);il.Emit(OpCodes.Call,cmpMethod(w));}
                        }else if(isFusedPred&&u.FuseKind==3){
                            reg(d);il.Emit(OpCodes.Stloc,fLhsLoc!);
                            if(o.Op==Op.AluImm)imm(o.Val);else reg(o.Src);il.Emit(OpCodes.Stloc,fRhsLoc!);
                            il.Emit(OpCodes.Ldloc,fLhsLoc!);il.Emit(OpCodes.Ldloc,fRhsLoc!);
                            il.Emit(o.Sub switch{0=>OpCodes.Add,1=>OpCodes.Or,4=>OpCodes.And,5=>OpCodes.Sub,_=>OpCodes.Xor});
                            truncate(w);storeRegVal(d);
                        }else if(w<4){
                            self();integer(o.Sub);reg(d);if(o.Op==Op.AluImm)imm(o.Val);else reg(o.Src);
                            il.Emit(OpCodes.Call,aluMethod(w));il.Emit(OpCodes.Stloc,tmpLoc);storeSubFromTmp(d,w);
                        }else if(o.Sub is 0 or 1 or 4 or 5 or 6 && dead){
                            reg(d);if(o.Op==Op.AluImm)imm(o.Val);else reg(o.Src);
                            il.Emit(o.Sub switch{0=>OpCodes.Add,1=>OpCodes.Or,4=>OpCodes.And,5=>OpCodes.Sub,_=>OpCodes.Xor});
                            truncate(w);storeRegVal(d);
                        }else{
                            var spec=fastSpecAlu(o.Sub,w);
                            self();if(spec==null)integer(o.Sub);reg(d);if(o.Op==Op.AluImm)imm(o.Val);else reg(o.Src);
                            il.Emit(OpCodes.Call,spec??aluMethod(w));storeRegVal(d);
                        }
                        break;
                    case Op.AluLoad:
                        emitReadToTmp(o,w,nk,i,relOff);
                        if(o.Sub==7){
                            if(isFusedPred){
                                reg(d);truncate(w);il.Emit(OpCodes.Stloc,fLhsLoc!);
                                il.Emit(OpCodes.Ldloc,tmpLoc);truncate(w);il.Emit(OpCodes.Stloc,fRhsLoc!);
                            }else if(!dead){self();reg(d);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Call,cmpMethod(w));}
                        }else if(w<4){
                            self();integer(o.Sub);reg(d);il.Emit(OpCodes.Ldloc,tmpLoc);
                            il.Emit(OpCodes.Call,aluMethod(w));il.Emit(OpCodes.Stloc,tmpLoc);storeSubFromTmp(d,w);
                        }else if(o.Sub is 0 or 1 or 4 or 5 or 6 && dead){
                            reg(d);il.Emit(OpCodes.Ldloc,tmpLoc);
                            il.Emit(o.Sub switch{0=>OpCodes.Add,1=>OpCodes.Or,4=>OpCodes.And,5=>OpCodes.Sub,_=>OpCodes.Xor});
                            truncate(w);storeRegVal(d);
                        }else{
                            var spec=fastSpecAlu(o.Sub,w);
                            self();if(spec==null)integer(o.Sub);reg(d);il.Emit(OpCodes.Ldloc,tmpLoc);
                            il.Emit(OpCodes.Call,spec??aluMethod(w));storeRegVal(d);
                        }
                        break;
                    case Op.AluMemReg:
                        self();integer(o.Sub);integer(w);emitEa(o,relOff);reg(o.Src);il.Emit(OpCodes.Call,BlockIlMeta.mFastAluMem);
                        emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next);
                        break;
                    case Op.AluMemImm:
                        self();integer(o.Sub);integer(w);emitEa(o,relOff);imm(o.Imm2);il.Emit(OpCodes.Call,BlockIlMeta.mFastAluMem);
                        emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next);
                        break;
                    case Op.CmpMemReg:
                        emitReadToTmp(o,w,nk,i,relOff);
                        if(isFusedPred){
                            il.Emit(OpCodes.Ldloc,tmpLoc);truncate(w);il.Emit(OpCodes.Stloc,fLhsLoc!);
                            reg(o.Src);truncate(w);il.Emit(OpCodes.Stloc,fRhsLoc!);
                        }else if(!dead){self();il.Emit(OpCodes.Ldloc,tmpLoc);reg(o.Src);il.Emit(OpCodes.Call,cmpMethod(w));}
                        break;
                    case Op.CmpMemImm:
                        emitReadToTmp(o,w,nk,i,relOff);
                        if(isFusedPred){
                            il.Emit(OpCodes.Ldloc,tmpLoc);truncate(w);il.Emit(OpCodes.Stloc,fLhsLoc!);
                            imm(o.Imm2);truncate(w);il.Emit(OpCodes.Stloc,fRhsLoc!);
                        }else if(!dead){self();il.Emit(OpCodes.Ldloc,tmpLoc);imm(o.Imm2);il.Emit(OpCodes.Call,cmpMethod(w));}
                        break;
                    case Op.TestReg:
                        if(isFusedPred){
                            reg(d);truncate(w);il.Emit(OpCodes.Stloc,fLhsLoc!);
                            reg(o.Src);truncate(w);il.Emit(OpCodes.Stloc,fRhsLoc!);
                        }else if(!dead){
                            self();reg(d);if((o.Sub&1)!=0){integer(8);il.Emit(OpCodes.Shr_Un);}
                            reg(o.Src);if((o.Sub&2)!=0){integer(8);il.Emit(OpCodes.Shr_Un);}
                            il.Emit(OpCodes.Call,testMethod(w));
                        }
                        break;
                    case Op.TestImm:
                        if(isFusedPred){
                            reg(d);truncate(w);il.Emit(OpCodes.Stloc,fLhsLoc!);
                            imm(o.Val);truncate(w);il.Emit(OpCodes.Stloc,fRhsLoc!);
                        }else if(!dead){self();reg(d);imm(o.Val);il.Emit(OpCodes.Call,testMethod(w));}
                        break;
                    case Op.TestMemReg:
                        emitReadToTmp(o,w,nk,i,relOff);
                        if(isFusedPred){
                            il.Emit(OpCodes.Ldloc,tmpLoc);truncate(w);il.Emit(OpCodes.Stloc,fLhsLoc!);
                            reg(o.Src);truncate(w);il.Emit(OpCodes.Stloc,fRhsLoc!);
                        }else if(!dead){
                            self();il.Emit(OpCodes.Ldloc,tmpLoc);
                            reg(o.Src);if((o.Sub&2)!=0){integer(8);il.Emit(OpCodes.Shr_Un);}
                            il.Emit(OpCodes.Call,testMethod(w));
                        }
                        break;
                    case Op.TestMemImm:
                        emitReadToTmp(o,w,nk,i,relOff);
                        if(isFusedPred){
                            il.Emit(OpCodes.Ldloc,tmpLoc);truncate(w);il.Emit(OpCodes.Stloc,fLhsLoc!);
                            imm(o.Imm2);truncate(w);il.Emit(OpCodes.Stloc,fRhsLoc!);
                        }else if(!dead){self();il.Emit(OpCodes.Ldloc,tmpLoc);imm(o.Imm2);il.Emit(OpCodes.Call,testMethod(w));}
                        break;
                    case Op.Shift:{
                        int cnt=(int)o.Val&(w==8?63:31);
                        if(cnt==0){if(w==4){reg(d);truncate(4);storeRegVal(d);}}
                        else if(w>=4 && o.Sub is 4 or 5 or 7 && dead){
                            reg(d);
                            if(w==4){
                                if(o.Sub==4){integer(cnt);il.Emit(OpCodes.Shl);truncate(4);}
                                else if(o.Sub==5){il.Emit(OpCodes.Conv_U4);integer(cnt);il.Emit(OpCodes.Shr_Un);il.Emit(OpCodes.Conv_U8);}
                                else{il.Emit(OpCodes.Conv_I4);integer(cnt);il.Emit(OpCodes.Shr);il.Emit(OpCodes.Conv_U4);il.Emit(OpCodes.Conv_U8);}
                            }else{
                                integer(cnt);il.Emit(o.Sub==4?OpCodes.Shl:o.Sub==5?OpCodes.Shr_Un:OpCodes.Shr);
                            }
                            storeRegVal(d);
                        }else{
                            self();integer(o.Sub);integer(w);reg(d);integer((int)o.Val);il.Emit(OpCodes.Call,shiftMethod);il.Emit(OpCodes.Stloc,tmpLoc);
                            storeRegFromTmp(d,w);
                        }
                        break;}
                    case Op.ShiftCl:
                        self();integer(o.Sub);integer(w);reg(d);reg(1);il.Emit(OpCodes.Conv_U1);il.Emit(OpCodes.Call,shiftMethod);il.Emit(OpCodes.Stloc,tmpLoc);
                        storeRegFromTmp(d,w);
                        break;
                    case Op.Not:
                        if(w<4){reg(d);il.Emit(OpCodes.Not);il.Emit(OpCodes.Stloc,tmpLoc);storeSubFromTmp(d,w);}
                        else{reg(d);il.Emit(OpCodes.Not);truncate(w);storeRegVal(d);}
                        break;
                    case Op.Neg:
                        if(w>=4&&dead){reg(d);il.Emit(OpCodes.Neg);truncate(w);storeRegVal(d);}
                        else{self();integer(w);reg(d);il.Emit(OpCodes.Call,negMethod);il.Emit(OpCodes.Stloc,tmpLoc);storeRegFromTmp(d,w);}
                        break;
                    case Op.Inc:case Op.Dec:
                        if(isFusedPred&&u.FuseKind==4){
                            reg(d);il.Emit(OpCodes.Stloc,fLhsLoc!);
                            il.Emit(OpCodes.Ldloc,fLhsLoc!);imm(1);il.Emit(o.Op==Op.Inc?OpCodes.Add:OpCodes.Sub);truncate(w);storeRegVal(d);
                        }else if(w>=4&&dead){reg(d);imm(1);il.Emit(o.Op==Op.Inc?OpCodes.Add:OpCodes.Sub);truncate(w);storeRegVal(d);}
                        else{self();integer(o.Op==Op.Inc?0:5);integer(w);reg(d);il.Emit(OpCodes.Call,incDecMethod);il.Emit(OpCodes.Stloc,tmpLoc);storeRegFromTmp(d,w);}
                        break;
                    case Op.IncDecMem:
                        self();integer(o.Sub);integer(w);emitEa(o,relOff);il.Emit(OpCodes.Call,BlockIlMeta.mFastIncDecMem);
                        emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next);
                        break;
                    case Op.ImulReg:
                        if((o.ScaleSeg&0x10)!=0){emitReadToTmp(o,w,nk,i,relOff);}
                        if(w>=4&&dead){reg(d);if((o.ScaleSeg&0x10)!=0)il.Emit(OpCodes.Ldloc,tmpLoc);else reg(o.Src);il.Emit(OpCodes.Mul);truncate(w);storeRegVal(d);}
                        else{self();integer(w);reg(d);if((o.ScaleSeg&0x10)!=0)il.Emit(OpCodes.Ldloc,tmpLoc);else reg(o.Src);il.Emit(OpCodes.Call,imulMethod);il.Emit(OpCodes.Stloc,tmpLoc);storeRegFromTmp(d,w);}
                        break;
                    case Op.ImulImm:
                        if((o.ScaleSeg&0x10)!=0){emitReadToTmp(o,w,nk,i,relOff);}
                        if(w>=4&&dead){if((o.ScaleSeg&0x10)!=0)il.Emit(OpCodes.Ldloc,tmpLoc);else reg(o.Src);imm(o.Imm2);il.Emit(OpCodes.Mul);truncate(w);storeRegVal(d);}
                        else{self();integer(w);if((o.ScaleSeg&0x10)!=0)il.Emit(OpCodes.Ldloc,tmpLoc);else reg(o.Src);imm(o.Imm2);il.Emit(OpCodes.Call,imulMethod);il.Emit(OpCodes.Stloc,tmpLoc);storeRegFromTmp(d,w);}
                        break;
                    case Op.MulDiv:{
                        bool isMem=(o.ScaleSeg&0x10)!=0;
                        self();integer(o.Sub);integer(w);integer(o.Src);
                        if(isMem)emitEa(o,relOff);else imm(0);
                        integer(isMem?1:0);
                        il.Emit(OpCodes.Call,BlockIlMeta.mFastMulDiv);
                        if(isMem||o.Sub>=6){var fl=il.DefineLabel();coldFaults.Add((fl,nk,i,relOff+o.Off));il.Emit(OpCodes.Brtrue,fl);}
                        else il.Emit(OpCodes.Pop);
                        break;}
                    case Op.Cmov:{
                        if((o.ScaleSeg&0x10)!=0){emitReadToTmp(o,w,nk,i,relOff);}
                        var skip=il.DefineLabel();var done=il.DefineLabel();
                        emitBranchIfFalse(o.Sub,skip);
                        if(w<4){if((o.ScaleSeg&0x10)==0){reg(o.Src);il.Emit(OpCodes.Stloc,tmpLoc);}storeSubFromTmp(d,w);}
                        else{if((o.ScaleSeg&0x10)!=0)il.Emit(OpCodes.Ldloc,tmpLoc);else reg(o.Src);truncate(w);storeRegVal(d);}
                        il.Emit(OpCodes.Br,done);
                        il.MarkLabel(skip);
                        if(w==4){reg(d);truncate(4);storeRegVal(d);}
                        il.MarkLabel(done);
                        break;}
                    case Op.Setcc:
                        emitCondValue(o.Sub);il.Emit(OpCodes.Conv_U8);il.Emit(OpCodes.Stloc,tmpLoc);
                        storeSubFromTmp(d,1);
                        break;
                    case Op.BtReg:{
                        int k=o.Sub&7;
                        self();integer(k);integer(w);reg(d);if((o.Sub&0x80)!=0)imm(o.Val);else reg(o.Src);
                        il.Emit(OpCodes.Call,BlockIlMeta.mFastBtReg);
                        if(k!=4){il.Emit(OpCodes.Stloc,tmpLoc);storeRegFromTmp(d,w);}
                        else il.Emit(OpCodes.Pop);
                        break;}
                    case Op.BtMem:{
                        int k=o.Sub&0x47;bool isImm=(o.Sub&0x80)!=0;
                        self();integer(k);integer(w);emitEa(o,relOff);if(isImm)imm(o.Imm2);else reg(o.Src);integer(isImm?1:0);
                        il.Emit(OpCodes.Call,BlockIlMeta.mFastBtMem);
                        emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next);
                        break;}
                    case Op.BsfBsr:
                        if((o.ScaleSeg&0x10)!=0){emitReadToTmp(o,w,nk,i,relOff);}
                        self();integer(o.Sub);integer(w);integer(d);if((o.ScaleSeg&0x10)!=0)il.Emit(OpCodes.Ldloc,tmpLoc);else reg(o.Src);
                        il.Emit(OpCodes.Call,BlockIlMeta.mFastBsfBsr);
                        break;
                    case Op.Bswap:
                        reg(d);
                        if(w==4){il.Emit(OpCodes.Conv_U4);il.Emit(OpCodes.Call,BlockIlMeta.mRevU32);il.Emit(OpCodes.Conv_U8);}
                        else{il.Emit(OpCodes.Call,BlockIlMeta.mRevU64);}
                        storeRegVal(d);
                        break;
                    case Op.SignExt:
                        if(o.Sub==0){
                            reg(0);
                            if(w==2){il.Emit(OpCodes.Conv_I1);il.Emit(OpCodes.Conv_I8);il.Emit(OpCodes.Stloc,tmpLoc);storeSubFromTmp(0,2);}
                            else if(w==4){il.Emit(OpCodes.Conv_I2);il.Emit(OpCodes.Conv_I4);il.Emit(OpCodes.Conv_U4);il.Emit(OpCodes.Conv_U8);storeRegVal(0);}
                            else{il.Emit(OpCodes.Conv_I4);il.Emit(OpCodes.Conv_I8);storeRegVal(0);}
                        }else{
                            reg(0);
                            if(w==2){il.Emit(OpCodes.Conv_I2);integer(15);il.Emit(OpCodes.Shr);il.Emit(OpCodes.Conv_I8);il.Emit(OpCodes.Stloc,tmpLoc);storeSubFromTmp(2,2);}
                            else if(w==4){il.Emit(OpCodes.Conv_I4);integer(31);il.Emit(OpCodes.Shr);il.Emit(OpCodes.Conv_U4);il.Emit(OpCodes.Conv_U8);storeRegVal(2);}
                            else{integer(63);il.Emit(OpCodes.Shr);storeRegVal(2);}
                        }
                        break;
                    case Op.XchgReg:
                        reg(d);il.Emit(OpCodes.Stloc,tmp2Loc);
                        reg(o.Src);il.Emit(OpCodes.Stloc,tmpLoc);
                        storeRegFromTmp(d,w);
                        il.Emit(OpCodes.Ldloc,tmp2Loc);il.Emit(OpCodes.Stloc,tmpLoc);
                        storeRegFromTmp(o.Src,w);
                        break;
                    case Op.XchgMem:
                        self();integer(w);integer(o.Src);emitEa(o,relOff);il.Emit(OpCodes.Call,BlockIlMeta.mFastXchgMem);
                        emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next);
                        break;
                    case Op.Cmpxchg:case Op.Xadd:{
                        bool isMem=(o.ScaleSeg&0x10)!=0;
                        self();integer(w);integer(d);integer(o.Src);
                        if(isMem)emitEa(o,relOff);else imm(0);
                        integer(isMem?1:0);
                        il.Emit(OpCodes.Call,o.Op==Op.Cmpxchg?BlockIlMeta.mFastCmpxchg:BlockIlMeta.mFastXadd);
                        if(isMem)emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next);
                        else il.Emit(OpCodes.Pop);
                        break;}
                    case Op.Popcnt:
                        if((o.ScaleSeg&0x10)!=0){emitReadToTmp(o,w,nk,i,relOff);}
                        self();integer(w);integer(d);if((o.ScaleSeg&0x10)!=0)il.Emit(OpCodes.Ldloc,tmpLoc);else reg(o.Src);
                        il.Emit(OpCodes.Call,BlockIlMeta.mFastPopcnt);
                        break;
                    case Op.SimdMov:{
                        bool isMem=(o.ScaleSeg&0x10)!=0;
                        self();integer(o.Sub);integer(d);integer(o.Src);integer(w);
                        if(isMem)emitEa(o,relOff);else imm(0);
                        integer(isMem?1:0);
                        il.Emit(OpCodes.Call,simdMovMethod);
                        if(isMem){
                            bool isStore=o.Sub is 1 or 3 or 5 or 7 or 9 or 11 or 13 or 15;
                            if(isStore)emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next);
                            else{var fl=il.DefineLabel();coldFaults.Add((fl,nk,i,relOff+o.Off));il.Emit(OpCodes.Brtrue,fl);}
                        }else il.Emit(OpCodes.Pop);
                        break;}
                    case Op.SimdOp:{
                        bool isMem=(o.ScaleSeg&0x10)!=0;
                        self();integer(o.Sub);integer(d);integer(o.Src);integer((byte)o.Imm2);
                        if(isMem)emitEa(o,relOff);else imm(0);
                        integer(isMem?1:0);
                        il.Emit(OpCodes.Call,BlockIlMeta.mExecSimdOp);
                        if(isMem){var fl=il.DefineLabel();coldFaults.Add((fl,nk,i,relOff+o.Off));il.Emit(OpCodes.Brtrue,fl);}
                        else il.Emit(OpCodes.Pop);
                        break;}
                    case Op.Crc32:{
                        bool isMem=(o.ScaleSeg&0x10)!=0;
                        self();integer(w);integer(d);integer(o.Src);
                        if(isMem)emitEa(o,relOff);else imm(0);
                        integer(isMem?1:0);
                        il.Emit(OpCodes.Call,BlockIlMeta.mExecCrc32);
                        if(isMem){var fl=il.DefineLabel();coldFaults.Add((fl,nk,i,relOff+o.Off));il.Emit(OpCodes.Brtrue,fl);}
                        else il.Emit(OpCodes.Pop);
                        break;}
                    case Op.ScalarFp:{
                        bool isMem=(o.ScaleSeg&0x10)!=0;
                        self();integer(o.Sub);integer(w);integer(d);integer(o.Src);
                        if(isMem)emitEa(o,relOff);else imm(0);
                        integer(isMem?1:0);
                        il.Emit(OpCodes.Call,BlockIlMeta.mExecScalarFp);
                        var fl=il.DefineLabel();coldFaults.Add((fl,nk,i,relOff+o.Off));il.Emit(OpCodes.Brtrue,fl);
                        break;}
                    case Op.VexOp:{
                        bool isMem=(o.ScaleSeg&0x10)!=0;
                        self();integer(o.Sub);integer(w);integer(d);integer(o.Src);integer((int)(uint)o.Imm2);
                        if(isMem)emitEa(o,relOff);else imm(0);
                        integer(isMem?1:0);
                        il.Emit(OpCodes.Call,BlockIlMeta.mExecVexFast);
                        if(isMem){
                            bool isStore=o.Sub is 1 or 3 or 5 or 7 or 9 or 11;
                            if(isStore)emitWriteCheck(nk,i,relOff+o.Off,relOff+o.Next);
                            else{var fl=il.DefineLabel();coldFaults.Add((fl,nk,i,relOff+o.Off));il.Emit(OpCodes.Brtrue,fl);}
                        }else il.Emit(OpCodes.Pop);
                        break;}
                    case Op.Jmp:
                        terminated=true;
                        emitEdgeTransition(u,u.TargetNode,u.TargetDelta,false,true);
                        break;
                    case Op.Jcc:{
                        terminated=true;
                        var fall=il.DefineLabel();
                        if(u.FuseKind==1){
                            bool signed=o.Sub>=12;
                            il.Emit(OpCodes.Ldloc,fLhsLoc!);if(signed&&u.FuseWidth==4)il.Emit(OpCodes.Conv_I4);
                            il.Emit(OpCodes.Ldloc,fRhsLoc!);if(signed&&u.FuseWidth==4)il.Emit(OpCodes.Conv_I4);
                            il.Emit(o.Sub switch{
                                2=>OpCodes.Bge_Un,3=>OpCodes.Blt_Un,4=>OpCodes.Bne_Un,5=>OpCodes.Beq,
                                6=>OpCodes.Bgt_Un,7=>OpCodes.Ble_Un,12=>OpCodes.Bge,13=>OpCodes.Blt,
                                14=>OpCodes.Bgt,_=>OpCodes.Ble
                            },fall);
                        }else if(u.FuseKind==2){
                            il.Emit(OpCodes.Ldloc,fLhsLoc!);il.Emit(OpCodes.Ldloc,fRhsLoc!);il.Emit(OpCodes.And);
                            if(o.Sub is 4 or 5){
                                il.Emit(o.Sub==4?OpCodes.Brtrue:OpCodes.Brfalse,fall);
                            }else{
                                if(u.FuseWidth==4){il.Emit(OpCodes.Conv_I4);il.Emit(OpCodes.Ldc_I4_0);}
                                else{imm(0);}
                                il.Emit(o.Sub switch{8=>OpCodes.Bge,9=>OpCodes.Blt,14=>OpCodes.Bgt,_=>OpCodes.Ble},fall);
                            }
                        }else if(u.FuseKind is 3 or 4){
                            reg(u.FuseDst);
                            if(o.Sub is 4 or 5){
                                il.Emit(o.Sub==4?OpCodes.Brtrue:OpCodes.Brfalse,fall);
                            }else{
                                if(u.FuseWidth==4){il.Emit(OpCodes.Conv_I4);il.Emit(OpCodes.Ldc_I4_0);}
                                else{imm(0);}
                                il.Emit(o.Sub==8?OpCodes.Bge:OpCodes.Blt,fall);
                            }
                        }else{
                            emitBranchIfFalse(o.Sub,fall);
                        }
                        emitEdgeTransition(u,u.TargetNode,u.TargetDelta,u.FuseKind!=0,true);
                        il.MarkLabel(fall);
                        emitEdgeTransition(u,u.FallNode,u.FallDelta,u.FuseKind!=0,false);
                        break;}
                    case Op.CallRel:{
                        terminated=true;
                        var fl=il.DefineLabel();coldFaults.Add((fl,nk,i,relOff+o.Off));
                        reg(4);imm(8);il.Emit(OpCodes.Sub);il.Emit(OpCodes.Stloc,tmpLoc);
                        il.Emit(OpCodes.Ldloc,mmuLoc!);il.Emit(OpCodes.Ldloc,tmpLoc);emitPcPlus(unchecked((ulong)(long)(relOff+o.Next)));il.Emit(OpCodes.Call,write8M);
                        integer(2);il.Emit(OpCodes.Beq,fl);
                        il.Emit(OpCodes.Ldloc,tmpLoc);storeRegVal(4);
                        self();emitPcPlus(u.TargetDelta);il.Emit(OpCodes.Call,BlockIlMeta.setRip);
                        emitRetCount(i+1);
                        break;}
                    case Op.CallInd:{
                        terminated=true;
                        if((o.ScaleSeg&0x10)!=0){emitReadToTmp(o,8,nk,i,relOff);il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Stloc,tmp2Loc);}
                        else{reg(o.Src);il.Emit(OpCodes.Stloc,tmp2Loc);}
                        var fl=il.DefineLabel();coldFaults.Add((fl,nk,i,relOff+o.Off));
                        reg(4);imm(8);il.Emit(OpCodes.Sub);il.Emit(OpCodes.Stloc,tmpLoc);
                        il.Emit(OpCodes.Ldloc,mmuLoc!);il.Emit(OpCodes.Ldloc,tmpLoc);emitPcPlus(unchecked((ulong)(long)(relOff+o.Next)));il.Emit(OpCodes.Call,write8M);
                        integer(2);il.Emit(OpCodes.Beq,fl);
                        il.Emit(OpCodes.Ldloc,tmpLoc);storeRegVal(4);
                        self();il.Emit(OpCodes.Ldloc,tmp2Loc);il.Emit(OpCodes.Call,BlockIlMeta.setRip);
                        emitRetCount(i+1);
                        break;}
                    case Op.JmpInd:
                        terminated=true;
                        if((o.ScaleSeg&0x10)!=0)emitReadToTmp(o,8,nk,i,relOff);
                        else{reg(o.Src);il.Emit(OpCodes.Stloc,tmpLoc);}
                        self();il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Call,BlockIlMeta.setRip);
                        emitRetCount(i+1);
                        break;
                    case Op.Ret:
                        terminated=true;
                        il.Emit(OpCodes.Ldloc,mmuLoc!);reg(4);il.Emit(OpCodes.Call,read8M);il.Emit(OpCodes.Stloc,tmpLoc);
                        emitCheckReadFault(nk,i,relOff+o.Off);
                        reg(4);imm(8+o.Val);il.Emit(OpCodes.Add);storeRegVal(4);
                        self();il.Emit(OpCodes.Ldloc,tmpLoc);il.Emit(OpCodes.Call,BlockIlMeta.setRip);
                        emitRetCount(i+1);
                        break;
                    default:throw new InvalidDataException("unexpected x64 block op");
                }
            }
            if(!terminated)emitEdgeTransition(u,u.FallNode,u.FallDelta,false,false);
        }

        // Out-of-line cold fault & SMC stubs (flush cached regs + materialize deferred loop flags if needed)
        foreach(var (lbl,nodeId,idx,relOff) in coldFaults){
            il.MarkLabel(lbl);
            emitMaterializeDeferIfLooped(nodeId,idx);
            self();emitPcPlus(unchecked((ulong)(long)relOff));il.Emit(OpCodes.Call,BlockIlMeta.setRip);
            emitFaultRet(idx);
        }
        foreach(var (lbl,nodeId,idx,relOff,relNext,rspMode) in coldWrites){
            il.MarkLabel(lbl);
            var isSmc=il.DefineLabel();
            il.Emit(OpCodes.Ldloc,stLoc);il.Emit(OpCodes.Ldc_I4_1);il.Emit(OpCodes.Beq,isSmc);
            emitMaterializeDeferIfLooped(nodeId,idx);
            if(rspMode==2){il.Emit(OpCodes.Ldloc,tmpLoc);storeRegVal(4);}
            self();emitPcPlus(unchecked((ulong)(long)relOff));il.Emit(OpCodes.Call,BlockIlMeta.setRip);
            emitFaultRet(idx);
            il.MarkLabel(isSmc);
            emitMaterializeDeferIfLooped(nodeId,idx);
            if(rspMode==1){il.Emit(OpCodes.Ldloc,tmpLoc);storeRegVal(4);}
            self();emitPcPlus(unchecked((ulong)(long)relNext));il.Emit(OpCodes.Call,BlockIlMeta.setRip);
            emitRetCount(idx+1);
        }

        liveIlCount++;totalIlCount++;var fn=dm.CreateDelegate<Func<Cpu,int,int>>();compileTicks+=System.Diagnostics.Stopwatch.GetTimestamp()-t0;return fn;
    }
}
