// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.G2;

internal sealed partial class Engine
{
    // A vCPU-local monitor. It is not part of the architectural register packet or a
    // live image: clearing it at an exception, context switch, or restore is legal.
    const ulong FeatureLse=1UL<<5; // Shared with the generated G2 decoder and the CPU packet.
    Arm64Ram.Reservation exclusive;
    internal void ClearArm64Reservation()=>exclusive=default;

    bool AtomicAlignment(ulong va,int width,Access access){
        if((va&((uint)width-1))==0)return true;
        Event=Kind.Misaligned;Direction=(uint)access;Address=va;return false;
    }
    bool IllegalAtomic(uint w){Event=Kind.Illegal;Address=S.Pc;Instruction=w;return true;}
    bool AtomicDone(){S.Pc+=4;return true;}

    // G3 uses checked physical RAM atomics instead of the generator's historical UP
    // read/modify/write scratch. Interlocked CAS is stronger than A64's acquire/release
    // variants; ordered plain accesses and barriers still need explicit host fences.
    bool StepArm64Atomic(uint w,Arm64Ram ram){
        uint system=w&0xfffff0ffU;
        if(system==0xd503305fU){ClearArm64Reservation();return AtomicDone();} // CLREX
        if(system is 0xd503309fU or 0xd50330bfU or 0xd50330dfU){ // DSB/DMB/ISB
            Thread.MemoryBarrier();return AtomicDone();
        }
        int rt=(int)(w&31),rn=(int)(w>>5&31),rs=(int)(w>>16&31),width=1<<(int)(w>>30);
        if((w&0x3f200c00U)==0x38200000U){ // LD{ADD,CLR,EOR,SET,SMAX,SMIN,UMAX,UMIN}, SWP
            int op=(int)(w>>12&15);
            if(op>8)return false; // other atomics-class encodings, e.g. LDAPR
            if((S.U64(Semantics.Cpu)&FeatureLse)==0)return IllegalAtomic(w);
            ulong a=R(rn,true);
            if(!AtomicAlignment(a,width,Access.Write))return true;
            ulong p=M.TranslateWrite(a);
            ulong old=ram.Rmw(p,width,op,R(rs));
            M.Modified(p);W(rt,old);return AtomicDone();
        }
        if((w&0x3f000000U)!=0x08000000U)return false;
        bool o2=(w&0x00800000U)!=0,load=(w&0x00400000U)!=0,o1=(w&0x00200000U)!=0,order=(w&0x8000U)!=0;
        int rt2=(int)(w>>10&31);
        ulong va=R(rn,true);

        if(o1&&(o2||width<4)){ // CAS[B/H/W/X] or CASP[W/X]
            if((S.U64(Semantics.Cpu)&FeatureLse)==0||rt2!=31||!o2&&((rs|rt)&1)!=0)return IllegalAtomic(w);
            int n=o2?width:width*8; // CASP uses size=0 for 2x32, size=1 for 2x64.
            if(!AtomicAlignment(va,n,Access.Write))return true;
            ulong p=M.TranslateWrite(va);
            ulong lo=R(rs),hi=0,next=R(rt),nextHi=0;
            if(!o2){
                if(n==16){hi=R(rs+1);nextHi=R(rt+1);}
                else{lo=(uint)lo|(R(rs+1)<<32);next=(uint)next|(R(rt+1)<<32);}
            }
            var old=ram.CompareExchange(p,n,lo,hi,next,nextHi,out bool stored);
            if(stored)M.Modified(p);
            if(o2)W(rs,old.Lo);
            else if(n==16){W(rs,old.Lo);W(rs+1,old.Hi);}
            else{W(rs,(uint)old.Lo);W(rs+1,old.Lo>>32);}
            return AtomicDone();
        }
        if(o2){ // LDAR/STLR and limited-order LDLAR/STLLR (we give them full barriers).
            if(rs!=31||rt2!=31)return IllegalAtomic(w);
            if(!AtomicAlignment(va,width,load?Access.Read:Access.Write))return true;
            if(load){ulong value=M.Read(va,width);Thread.MemoryBarrier();W(rt,value);}
            else{Thread.MemoryBarrier();M.Write(va,width,R(rt));}
            return AtomicDone();
        }

        // LDXR/STXR or LDXP/STXP, with optional acquire/release.
        if(load&&rs!=31||!o1&&rt2!=31)return IllegalAtomic(w);
        int size=o1?width*2:width;
        if(!AtomicAlignment(va,size,load?Access.Read:Access.Write))return true;
        if(load){
            exclusive=ram.LoadExclusive(M.TranslateRead(va),size);
            if(order)Thread.MemoryBarrier();
            if(!o1)W(rt,exclusive.Lo);
            else if(size==16){W(rt,exclusive.Lo);W(rt2,exclusive.Hi);}
            else{W(rt,(uint)exclusive.Lo);W(rt2,exclusive.Lo>>32);}
        }else{
            var r=exclusive;ClearArm64Reservation();
            bool stored=false;
            if(r.Width==size){
                ulong p=M.TranslateWrite(va),lo=R(rt),hi=0;
                if(o1){if(size==16)hi=R(rt2);else lo=(uint)lo|(R(rt2)<<32);}
                stored=ram.StoreExclusive(r,p,size,lo,hi);
                if(stored)M.Modified(p);
            }
            W(rs,stored?0UL:1UL);
        }
        return AtomicDone();
    }
}
