// SPDX-License-Identifier: GPL-2.0-or-later
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.CompilerServices;

namespace Chrix.G2;
internal sealed partial class Engine
{
    sealed class Block { internal ulong Pc,Revision;internal int Hits;internal uint First;internal Mmu.CodePage? Page;internal uint[]? Words;internal Action<Engine>? Code; }
    readonly Block?[] blocks=new Block[65536];readonly Dictionary<string,Action<Engine>> compiled=[];
    internal int Methods=>compiled.Count;internal int Specialized{get;private set;}internal long Stale;
    // Emitted IL is itself JIT-compiled by the CLR on first execution. Amortize that
    // cost over more visits before promotion; the first block still probes IL availability.
    const int Width=16;internal int Hot=8192;ulong blockStamp;
    Mmu.CodePage? blockPage;
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal bool Coherent()=>M.WritesToCode==blockStamp&&M.CodeCurrent(blockPage!);
    internal void FinishSimple(){S.Pc+=4;Left--;Count++;Steps++;}
    internal void Constant(int rd,ulong v){W(rd,v);FinishSimple();}
    internal void AddConstant(int rd,int rn,ulong imm,bool sf){ulong v=R(rn,true)+imm;W(rd,sf?v:(uint)v,true);FinishSimple();}
    internal void RegisterResult(int rd,ulong value,bool sf){W(rd,sf?value:(uint)value);FinishSimple();}
    internal void SelectRegister(int rd,int rn,int rm,int cond,bool sf)=>RegisterResult(rd,R(Cond(cond)?rn:rm),sf);
    internal void TestLowBits(int rn,ulong mask,bool sf){Flags(R(rn)&mask,sf,false,false);FinishSimple();}
    internal void FlagImmediate(uint word,int rn,ulong imm){Arith(word,R(rn,true),imm,true);FinishSimple();}
    internal void LoadConstant(int rd,int rn,ulong disp,int size){W(rd,M.Read(R(rn,true)+disp,size));FinishSimple();}
    internal void StoreConstant(int rd,int rn,ulong disp,int size){M.Write(R(rn,true)+disp,size,R(rd));FinishSimple();}
    internal void BranchConstant(ulong delta,bool link){if(link)W(30,S.Pc+4);S.Pc+=delta;Left--;Count++;Steps++;}
    internal void ConditionalConstant(ulong delta,int cond){S.Pc+=Cond(cond)?delta:4;Left--;Count++;Steps++;}
    internal void RegisterBranch(int rn,bool link){ulong target=R(rn);if(link)W(30,S.Pc+4);S.Pc=target;Left--;Count++;Steps++;}
    bool TryBlock(ulong pc){
        if(!RuntimeFeature.IsDynamicCodeSupported)return false;
        var page=M.Code(pc);int off=(int)(pc>>2)&1023;uint word=(uint)page.Words[off];
        ref var cache=ref blocks[(int)((pc>>2)^(pc>>17))&65535];var b=cache??=new Block();
        if(b.Pc!=pc || b.First!=word){b.Pc=pc;b.First=word;b.Code=null;b.Words=null;b.Hits=0;}
        if(b.Code!=null && (b.Page!=page||b.Revision!=page.Version)){
            var words=b.Words!;for(int i=0;i<words.Length;i++)if(words[i]!=(uint)page.Words[off+i]){b.Code=null;b.Words=null;b.Hits=0;Stale++;break;}
            b.Page=page;b.Revision=page.Version;
        }
        if(b.Code==null){if(Methods>=768 || (++b.Hits<Hot && Methods!=0))return false;
            var ws=new List<uint>(Width);for(int j=off;j<1024&&ws.Count<Width;j++){uint w=(uint)page.Words[j];ws.Add(w);if((w>>25&14)==10)break;}
            var key=Convert.ToHexString(System.Runtime.InteropServices.MemoryMarshal.AsBytes(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(ws)));
            if(!compiled.TryGetValue(key,out b.Code)){
                // Reserve rich lowering for a direct back-edge to this block's first instruction.
                // Full-width blocks also lower simple ALU operations in longer loops.
                bool rich=LoopsToStart(ws) && ws.Exists(MayLower);b.Code=Compile(ws,rich,M.Ram.IsSmp);compiled.Add(key,b.Code);if(rich)Specialized++;
            }
            b.Page=page;b.Revision=page.Version;b.Words=ws.ToArray();
        }
        if(Left-pollAt<(uint)b.Words!.Length)return false;
        ulong before=Steps;blockStamp=M.WritesToCode;blockPage=page;try{b.Code(this);}finally{CompiledSteps+=Steps-before;}
        return before!=Steps||Event!=Kind.Budget;
    }
    static bool LoopsToStart(List<uint> words){
        uint w=words[^1];long delta;
        if((w&0xfc000000)==0x14000000)delta=(long)Sx((ulong)(w&0x3ffffff)<<2,28);
        else if((w&0xff000010)==0x54000000 || (w&0x7e000000)==0x34000000)delta=(long)Sx((ulong)(w>>5&0x7ffff)<<2,21);
        else if((w&0x7e000000)==0x36000000)delta=(long)Sx((ulong)(w>>5&0x3fff)<<2,16);
        else return false;
        return words.Count>1 && delta==-4*(words.Count-1);
    }
    static bool LogicalShift(uint w)=>(w&0x1f200000)==0x0a000000 && (w>>29&3)<3;
    static bool SimpleShift(uint w)=>(w>>22&3)<2 && (w>>31!=0 || (w&(1<<15))==0);
    static bool MayLower(uint w)=>(w&0x3f800000)==0x31000000 ||
        (LogicalShift(w) && SimpleShift(w)) ||
        ((w&0x7fbf0000)==0x13000000 && (w>>22&1)==w>>31 && (w>>31!=0 || (w&(1<<15))==0));
    static Action<Engine> Compile(IReadOnlyList<uint> ws,bool rich,bool smp){
        var dm=new DynamicMethod("A64_basic_block",typeof(void),[typeof(Engine)],typeof(Engine).Module,false);var il=dm.GetILGenerator();var end=il.DefineLabel();
        void self()=>il.Emit(OpCodes.Ldarg_0);void integer(int x)=>il.Emit(OpCodes.Ldc_I4,x);void wide(ulong v)=>il.Emit(OpCodes.Ldc_I8,(long)v);
        void call(string method)=>il.Emit(OpCodes.Call,typeof(Engine).GetMethod(method,BindingFlags.Instance|BindingFlags.NonPublic)!);
        void reg(int n){self();integer(n);integer(0);call(nameof(R));}
        // A loop longer than Width has no back-edge in its first block. Allow
        // simple integer IL on full blocks too, without widening short blocks.
        bool full=ws.Count==Width;
        foreach(uint w in ws){
            // Another vCPU or DMA may rewrite an instruction after block selection.
            if(smp){self();call(nameof(Coherent));il.Emit(OpCodes.Brfalse,end);}
            self();if(Wide(w)&&(w>>29&3)!=3){int sh=(int)(w>>21&3)*16;ulong v=(ulong)(w>>5&65535)<<sh;if((w>>29&3)==0)v=~v;
                integer((int)w&31);wide(w>>31==0?(uint)v:v);call(nameof(Constant));
            }else if(AddI(w)){ulong v=w>>10&4095;if((w&(1<<22))!=0)v<<=12;if((w&(1<<30))!=0)v=0-v;
                integer((int)w&31);integer((int)(w>>5)&31);wide(v);integer((int)(w>>31));call(nameof(AddConstant));
            }else if(rich && (w&0x3f800000)==0x31000000){ // ADDS/SUBS immediate (including CMP): Rd=31 is ZR, Rn=31 is SP
                ulong v=w>>10&4095;if((w&(1<<22))!=0)v<<=12;integer((int)w);integer((int)(w>>5)&31);wide(v);call(nameof(FlagImmediate));
            }else if(SimpleShift(w) && (((rich||full) && LogicalShift(w)) || (full && (w&0x3f200000)==0x0b000000))){
                // AND/ORR/EOR or non-flag ADD/SUB with LSL/LSR; reg 31 is ZR.
                // Truncate a W source BEFORE a right shift.
                int shift=(int)(w>>10)&63;bool right=(w&(1<<22))!=0;integer((int)w&31);reg((int)(w>>5)&31);reg((int)(w>>16)&31);
                if(shift!=0){if(right && w>>31==0){il.Emit(OpCodes.Conv_U4);il.Emit(OpCodes.Conv_U8);}integer(shift);il.Emit(right?OpCodes.Shr_Un:OpCodes.Shl);}
                if((w&(1<<24))!=0)il.Emit((w&(1<<30))!=0?OpCodes.Sub:OpCodes.Add);
                else il.Emit((w>>29&3) switch{0=>OpCodes.And,1=>OpCodes.Or,_=>OpCodes.Xor});
                integer((int)(w>>31));call(nameof(RegisterResult));
            }else if(full && (w&0x7fe00c00)==0x1a800000){ // CSEL; not CSINC/CSINV/CSNEG
                integer((int)w&31);integer((int)(w>>5)&31);integer((int)(w>>16)&31);integer((int)(w>>12)&15);
                integer((int)(w>>31));call(nameof(SelectRegister));
            }else if(full && (w&0x7fbf001f)==0x7200001f && (w>>22&1)==w>>31 && (w>>10&63)<(w>>31!=0?63u:31u)){
                // TST immediate: one element, no rotation, 1..width-1 low bits.
                integer((int)(w>>5)&31);wide(Ones((int)(w>>10&63)+1));integer((int)(w>>31));call(nameof(TestLowBits));
            }else if(rich && (w&0x7fbf0000)==0x13000000 && (w>>22&1)==w>>31 && (w>>31!=0 || (w&(1<<15))==0)){
                // SBFM from bit zero, including SXTB/SXTH/SXTW. Rotated and reserved forms fall through.
                int shift=63-(int)(w>>10&63);integer((int)w&31);reg((int)(w>>5)&31);
                if(shift!=0){integer(shift);il.Emit(OpCodes.Shl);integer(shift);il.Emit(OpCodes.Shr);}integer((int)(w>>31));call(nameof(RegisterResult));
            }else if((w&0x3f000000)==0x39000000 && (w>>22&3)<2){int n=1<<(int)(w>>30);integer((int)w&31);integer((int)(w>>5)&31);wide((ulong)(w>>10&4095)*(uint)n);integer(n);call((w&(1<<22))==0?nameof(StoreConstant):nameof(LoadConstant));
            }else if((w&0x7c000000)==0x14000000){wide(Sx((ulong)(w&0x03ffffff)<<2,28));integer((int)(w>>31));call(nameof(BranchConstant));
            }else if((w&0xff000010)==0x54000000){wide(Sx((ulong)(w>>5&0x7ffff)<<2,21));integer((int)w&15);call(nameof(ConditionalConstant));
            }else if((w&0xfffffc1f) is 0xd61f0000 or 0xd63f0000 or 0xd65f0000){integer((int)(w>>5)&31);integer((w&0xfffffc1f)==0xd63f0000?1:0);call(nameof(RegisterBranch));
            }else {integer((int)w);call(nameof(Step));il.Emit(OpCodes.Brfalse,end);}
            // Only a load/store class or a system instruction can modify executable bytes.
            if(!smp&&((w&0x0a000000)==0x08000000||(w&0xffc00000)==0xd5000000)){self();call(nameof(Coherent));il.Emit(OpCodes.Brfalse,end);}
        }
        il.MarkLabel(end);il.Emit(OpCodes.Ret);return dm.CreateDelegate<Action<Engine>>();
    }
}
