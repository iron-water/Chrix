// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.CompilerServices;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Chrix.G2;
internal sealed partial class Engine
{
    internal readonly Semantics S; internal readonly Mmu M;internal readonly bool Jit;
    internal ulong Count,Left,Address,Instruction,Steps,CompiledSteps;internal uint Direction;internal Kind Event;
    internal Engine(Physical ram,bool jit){ M=new Mmu(ram);S=new Semantics(M);Jit=jit; }
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal ulong R(int n,bool sp=false)=>n!=31||sp?S.U64((uint)(Semantics.Regs+n*8)):0;
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal void W(int n,ulong v,bool sp=false){if(n!=31||sp)S.Put8((uint)(Semantics.Regs+n*8),v);}
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal void MoveWide(uint word){
        int op=(int)(word>>29)&3,rd=(int)word&31,shift=(int)(word>>21&3)*16;ulong mask=word>>31!=0?ulong.MaxValue:uint.MaxValue;
        ulong v=(ulong)(word>>5&65535)<<shift;v=op switch {0=>~v,3=>(R(rd)&~(65535UL<<shift))|v,_=>v};W(rd,v&mask);S.Pc+=4;
    }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]internal void AddImmediate(uint word){
        ulong v=R((int)(word>>5)&31,true),imm=(word>>10)&4095;if((word&(1<<22))!=0)imm<<=12;
        v=(word&(1<<30))==0?v+imm:v-imm;W((int)word&31,word>>31!=0?v:(uint)v,true);S.Pc+=4;
    }
    static bool Wide(uint w)=>(w&0x1f800000)==0x12800000 && (w>>29&3)!=1 && ((w>>31)!=0||(w&(1<<22))==0);
    static bool AddI(uint w)=>(w&0x3f800000)==0x11000000;
    // One instruction, always from the current executable mapping. A trap is not an early retirement.
    [MethodImpl(MethodImplOptions.AggressiveInlining)] internal bool Step(uint w){
        // Common literal register moves and unsigned-offset scalar LDR/STR do
        // not set flags. Keep the checked MMU access and retire only after it succeeds.
        if((w&0x7fe0ffe0U)==0x2a0003e0U){
            ulong value=R((int)(w>>16)&31);W((int)w&31,w>>31==0?(uint)value:value);S.Pc+=4;
        }else if((w&0x3f800000U)==0x39000000U){
            int n=1<<(int)(w>>30),rt=(int)w&31;
            ulong addr=R((int)(w>>5)&31,true)+(ulong)(w>>10&4095)*(uint)n;
            if((w&0x400000U)!=0)W(rt,M.Read(addr,n));else M.Write(addr,n,R(rt));
            S.Pc+=4;
        }else if(Wide(w))MoveWide(w);else if(AddI(w))AddImmediate(w);else if(!Fast(w)) {
            if(((w&0x3f000000U)==0x08000000U || (w&0x3f200c00U)==0x38200000U || (w&0xfffff000U)==0xd5033000U)
               && M.Ram.Arm64 is {} ram && StepArm64Atomic(w,ram)){
                if(Event!=Kind.Budget)return false;
            }else{
                ulong e=S.Word(w);S.FinishRmw();
                if(e==2){uint why=(uint)S.U32(Semantics.Hart+8);ulong val=S.U64(Semantics.Hart+16);
                    if(why==0x100){W((int)val,Count);S.Pc+=4;}
                    else if(why==(uint)Kind.Syscall){S.Pc+=4;Event=Kind.Syscall;Left--;Count++;Steps++;return false;}
                    else {Event=(Kind)why;Address=Event==Kind.Misaligned?val:S.Pc;Instruction=Event is Kind.Illegal or Kind.Breakpoint?val:0; return false;}
                }
            }
        }
        Left--;Count++;Steps++;return true;
    }
    ulong pollAt;
    internal Kind Run(ulong budget,ulong count,bool pending,ulong deadline=ulong.MaxValue,nint irqWord=0){
        M.BeginSlice();Count=count;Left=budget;Address=Instruction=0;Direction=0;Event=Kind.Budget;
        pollAt=deadline==ulong.MaxValue&&irqWord==0?0:budget;
        bool smp=M.Ram.IsSmp;
        try{
            if(pending||irqWord!=0&&Marshal.ReadInt32(irqWord)!=0)return Event=Kind.Interrupt;
            while(Left!=0){ulong pc=S.Pc;if((pc&3)!=0){Address=pc;return Event=Kind.Misaligned;}
                if(Left<=pollAt){
                    if(deadline!=ulong.MaxValue&&(ulong)Stopwatch.GetTimestamp()>=deadline||irqWord!=0&&Marshal.ReadInt32(irqWord)!=0)return Event=Kind.Interrupt;
                    ulong interval=deadline!=ulong.MaxValue?64UL:4096UL;
                    pollAt=Left>interval?Left-interval:0;
                }
                if(Jit && TryBlock(pc)){if(Event!=Kind.Budget)break;continue;}
                var page=M.Code(pc);int index=(int)(pc>>2)&1023;
                int n=(int)Math.Min(Left-pollAt,(uint)Math.Min(16,1024-index));var stamp=M.WritesToCode;
                for(int i=0;i<n;i++){
                    if(smp&&!M.CodeCurrent(page))break;
                    uint w=(uint)page.Words[index+i];if(!Step(w))return Event;
                    if((w>>25&14)==10||stamp!=M.WritesToCode)break;
                }
            }
        }catch(PageFault f){S.DiscardScratch();Event=Kind.Fault;Direction=(uint)f.Access;Address=f.Va;}
        finally{if(Event!=Kind.Budget)ClearArm64Reservation();M.EndSlice();}
        return Event;
    }
}
