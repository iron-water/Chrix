// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text.Json;

namespace Chrix.G2;
internal static class Selftest
{
    static void Need(bool yes,string message){if(!yes)throw new InvalidDataException(message);}
    static void Pte(byte[] ram,int page,int index,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(page*4096+index*8),value);
    static void Wort(byte[] ram,int p,int n,uint value)=>BinaryPrimitives.WriteUInt32LittleEndian(ram.AsSpan(p*4096+n*4),value);
    static void CheckDefaultPromotion(){
        var ram=new byte[7*4096];for(int i=1;i<=3;i++)Pte(ram,i,0,(ulong)((i+1)<<10)|1);
        Pte(ram,4,4,(5UL<<10)|0x5b);Pte(ram,4,6,(5UL<<10)|0xd7);
        Wort(ram,5,0,0x14000004);Wort(ram,5,4,0x91000400);Wort(ram,5,5,0x17ffffff); // b loop; loop: add x0,x0,#1; b loop
        var e=new Engine(new Physical(ram),true);e.M.Context(4096,1);e.S.Pc=0x4000;
        Need(e.Run(1,0,false)==Kind.Budget&&e.Methods==1&&e.CompiledSteps==1,"first IL block");
        ulong cold=(uint)e.Hot-1;Need(e.Run(cold*2,1,false)==Kind.Budget&&e.Methods==1&&e.CompiledSteps==1&&e.R(0)==cold,"premature promotion");
        Need(e.Run(2,e.Count,false)==Kind.Budget&&e.Methods==2&&e.CompiledSteps==3&&e.S.Pc==0x4010&&e.R(0)==cold+1,"hot loop not promoted");
        e.M.Write(0x6010,4,0x91000c00);Need(e.Run(2,e.Count,false)==Kind.Budget&&e.R(0)==cold+4&&e.Left==0,"stale promoted code");
    }
    internal static void CheckHotAlu(){
        Engine Create(bool jit){var ram=new byte[7*4096];for(int i=1;i<=3;i++)Pte(ram,i,0,(ulong)((i+1)<<10)|1);
            Pte(ram,4,4,(5UL<<10)|0x5b);Pte(ram,4,6,(5UL<<10)|0xd7);Wort(ram,5,1,0x17ffffff);
            var e=new Engine(new Physical(ram),jit){Hot=1};e.M.Context(4096,1);return e;}
        int count=0;
        foreach(uint sf in new uint[]{0,1})foreach(uint dest in new uint[]{0,31})foreach(uint reg in new uint[]{1,31}){
            var plain=Create(false);var hot=Create(true);
            var words=new List<uint>();uint fields=(sf<<31)|(reg<<5)|dest,width=sf==0?32u:64u;
            foreach(uint op in new uint[]{0,1,2,3})foreach(uint ofs in new uint[]{0,1,width-1})foreach(uint kind in new uint[]{0,1,2,3})
                words.Add(0x0a020000|fields|(op<<29)|(kind<<22)|(ofs<<10)); // includes untouched ASR/ROR/ANDS
            foreach(uint ofs in new uint[]{0,7,15,width-1})words.Add(0x13000000|fields|(sf<<22)|(ofs<<10));
            foreach(uint sh in new uint[]{0,1})foreach(uint sub in new uint[]{0,1})words.Add(0x31000000|fields|(sub<<30)|(sh<<22)|(1u<<10));
            if(sf==0)words.Add(0x0a028000|fields); // reserved shift-32 form: neither path may retire it
            foreach(uint word in words){
                foreach(var e in new[]{plain,hot}){e.M.Write(0x6000,4,word);e.S.Pc=0x4000;e.S.Put4(Semantics.Regs+264,0x90000000);
                    e.W(0,0xd83757eec38b72a4);e.W(1,0xa00000008000a681);e.W(2,0xffffffff80000001);e.W(31,0x8000000000000000,true);}
                ulong before=hot.CompiledSteps;var expected=plain.Run(2,0,false);var actual=hot.Run(2,0,false);
                Need(actual==expected && hot.Count==plain.Count && hot.S.Pc==plain.S.Pc && hot.Instruction==plain.Instruction &&
                     hot.S.U32(Semantics.Regs+264)==plain.S.U32(Semantics.Regs+264),$"hot ALU state {word:x8}");
                for(int r=0;r<32;r++)Need(hot.R(r,true)==plain.R(r,true),$"hot ALU reg {word:x8} X{r}");
                if(actual==Kind.Budget)Need(hot.CompiledSteps-before==2,$"uncompiled block {word:x8}");count++;
            }
            Need(hot.Specialized==26,"expected distinct specialized ALU loops, not ordinary-block fallback");
        }
        foreach(var (branch,rich) in new (uint,bool)[]{(0x17ffffff,true),(0x54ffffe1,true),(0x34ffffe0,true),(0x3707ffe0,true),
                (0x54000021,false),(0x14000000,false),(0x97ffffff,false),(0xd65f03c0,false)}){
            var plain=Create(false);var hot=Create(true);
            foreach(var e in new[]{plain,hot}){e.M.Write(0x6000,4,0x4a020020);e.M.Write(0x6004,4,branch);e.S.Pc=0x4000;e.W(1,1);e.W(2,1);e.W(30,0x4008);}
            Need(plain.Run(2,0,false)==Kind.Budget && hot.Run(2,0,false)==Kind.Budget && plain.S.Pc==hot.S.Pc &&
                 plain.R(30)==hot.R(30) && hot.Specialized==(rich?1:0),$"wrong loop eligibility {branch:x8}");
        }
        Console.WriteLine($"PASS {count} checked hot ALU blocks and 8 branch shapes: widths, shifts, NZCV, SP/ZR, reserved encodings, retirement and rewritten executable mappings");
        CheckFullAlu();
    }
    // A loop can span several block widths. Exercise a full block without a
    // local back-edge, changing its middle via a writable alias between cases.
    static void CheckFullAlu(){
        Engine Create(bool jit,bool smp){
            var ram=new byte[7*4096];for(int i=1;i<=3;i++)Pte(ram,i,0,(ulong)((i+1)<<10)|1);
            Pte(ram,4,4,(5UL<<10)|0x5b);Pte(ram,4,6,(5UL<<10)|0xd7);
            for(int i=0;i<16;i++)Wort(ram,5,i,0x910007bd); // add x29,x29,#1
            var e=new Engine(new Physical(ram){IsSmp=smp},jit){Hot=1};e.M.Context(4096,1);return e;
        }
        int count=0;
        foreach(bool smp in new[]{false,true})foreach(uint sf in new uint[]{0,1}){
            var plain=Create(false,smp);var hot=Create(true,smp);uint width=sf==0?32u:64u;
            var words=new HashSet<uint>();
            foreach(var (d,n,m) in new (uint,uint,uint)[]{(0,1,2),(1,1,2),(2,1,2),(31,1,2),(0,31,2),(0,1,31)}){
                uint fields=(sf<<31)|(m<<16)|(n<<5)|d;
                foreach(uint op in new uint[]{0x0a000000,0x2a000000,0x4a000000,0x0b000000,0x4b000000})
                    foreach(uint shift in new uint[]{0,1,width-1})foreach(uint kind in new uint[]{0,1})
                        words.Add(op|fields|(kind<<22)|(shift<<10));
                for(uint cond=0;cond<16;cond++)words.Add(0x1a800000|fields|(cond<<12));
                for(uint s=0;s<width;s++)words.Add(0x7200001f|(sf<<31)|(sf<<22)|(s<<10)|(n<<5));
            }
            // Near misses: shifted flags, ASR, ROR, reserved, CSINC/INV/NEG,
            // rotated and repeated logical immediate masks, W shift by 32.
            foreach(uint op in new uint[]{0x2b020020,0x0b820420,0x0ac20420,0x0bc20020,0x1a820420,0x5a820020,0x5a820420,
                                         0x7201043f,0x7200803f,0x7240003f,0x0b028020,0x4a028020})words.Add(op|(sf<<31));
            foreach(uint word in words){
                foreach(var e in new[]{plain,hot})e.M.Write(0x601c,4,word);
                for(uint f=0;f<16;f++){
                    foreach(var e in new[]{plain,hot}){
                        e.S.Pc=0x4000;e.S.Put4(Semantics.Regs+264,f<<28);
                        e.W(0,0xffeee00080000000);e.W(1,(f&1)==0?0xffffffff00000000:0x8000000080001687);
                        e.W(2,(f&2)==0?0xffffffff80000001:1);e.W(31,0x123456789abcdef0,true);
                    }
                    ulong before=hot.CompiledSteps;var expected=plain.Run(16,100,false);var actual=hot.Run(16,100,false);
                    hot.S.SavePc();plain.S.SavePc();
                    Need(actual==expected && hot.Count==plain.Count && hot.Left==plain.Left && hot.Steps==plain.Steps &&
                         hot.CompiledSteps-before==16-hot.Left && hot.Instruction==plain.Instruction && hot.Address==plain.Address &&
                         hot.S.Registers.SequenceEqual(plain.S.Registers),$"full block {word:x8} flags={f} smp={smp}");
                    count++;
                }
            }
        }
        Console.WriteLine($"PASS {count} full-width ALU differential cases: UP/SMP, all NZCV, SP/ZR, alias, reserved, retirement");
    }
    internal static void CheckPhysical(bool jit){
        const ulong boundary=1UL<<32,first=boundary-2*4096,code=boundary+3*4096,data=code+4096;
        const ulong textVa=0x4000,codeAlias=0x6000,dataVa=0x7000,dataAlias=0x8000;
        const uint add=0xf8e10043,cas=0xc8e0fc41,casp=0x4860fc44,ldxr=0xc85ffc45,stxr=0xc806fc47;
        const uint ldxp=0xc87f0440,stxp=0xc8261444,clrex=0xd5033f5f;
        var ram=new Physical(new byte[12*4096],first){IsSmp=true};ram.EnableArm64();
        ulong Leaf(ulong p,ulong flags)=>((p>>12)<<10)|flags;
        ulong table=first+3*4096;
        for(int i=0;i<3;i++)ram.Write(first+(uint)i*4096,8,Leaf(first+(uint)(i+1)*4096,1));
        ram.Write(table+4*8,8,Leaf(code,0x5b));ram.Write(table+6*8,8,Leaf(code,0xd7));
        ram.Write(table+7*8,8,Leaf(data,0xd7));ram.Write(table+8*8,8,Leaf(data,0xd7));
        ram.Write(table+9*8,8,Leaf(first,0xd7));
        Engine Cpu(){var cpu=new Engine(ram,jit){Hot=1};cpu.M.Context(first,1);cpu.W(2,dataVa);cpu.S.Put8(Semantics.Cpu,255);return cpu;}
        var e=Cpu();var peer=Cpu();
        Need(e.M.TranslateRead(dataVa)==data&&e.M.TranslateExec(textVa)==code,"64-bit high PA walk");
        // One CPU is using a cached high executable page while the other stores via a writable alias.
        ram.Write(code,4,0xd2800020); // mov x0,#1
        var page=e.M.Code(textVa);uint gen=e.M.FrameGen(code);
        Need(e.M.IsCodeFrame(code)&&!e.M.IsCodeFrame(code|(1UL<<44)),"full PFN checked before bitmap index");
        peer.M.Write(codeAlias,4,0xd2800040); // mov x0,#2
        Need(!e.M.CodeCurrent(page)&&e.M.FrameGen(code)==gen+1&&e.M.Fetch(textVa)==0xd2800040,"remote high code-frame store");
        gen=e.M.FrameGen(code);
        ram.Write(code,4,0xd2800060);ram.InvalidateCodeRange(code,4);
        Need(e.M.FrameGen(code)==gen+1&&e.M.Fetch(textVa)==0xd2800060,"DMA code-frame generation");
        gen=e.M.FrameGen(code);e.S.InvalidateCode(textVa);
        Need(e.M.FrameGen(code)==gen+1,"IC IVAU through RX alias");

        void Retire(Engine cpu,uint word){
            peer.M.Write(codeAlias+0x100,4,word);
            cpu.S.Pc=textVa+0x100;
            Need(cpu.Run(1,cpu.Count,false)==Kind.Budget&&cpu.Left==0,$"atomic opcode {word:x8}");
        }
        ram.Write(data,8,41);ram.Write(first+64,8,0x123456789abcdef0UL);
        e.W(1,1);Retire(e,add);
        Need(e.R(3)==41&&ram.Read(data,8)==42&&e.M.Read(0x9040,8)==0x123456789abcdef0UL,"high LDADD and distinct low frame");
        e.W(0,41);e.W(1,66);Retire(e,cas);
        Need(e.R(0)==42&&ram.Read(data,8)==42,"failed CAS cannot write");
        Retire(e,cas);Need(ram.Read(data,8)==66,"successful CAS");
        ram.Write(data+8,8,77);e.W(0,66);e.W(1,77);e.W(4,88);e.W(5,99);Retire(e,casp);
        Need(ram.Read(data,8)==88&&ram.Read(data+8,8)==99&&e.R(0)==66&&e.R(1)==77,"CASP X pair order");
        Retire(e,casp);Need(ram.Read(data,8)==88&&ram.Read(data+8,8)==99&&e.R(0)==88&&e.R(1)==99,"failed CASP is all-or-nothing");
        Retire(e,ldxp);e.W(4,77);e.W(5,66);Retire(e,stxp);
        Need(e.R(6)==0&&ram.Read(data,8)==77&&ram.Read(data+8,8)==66,"LDXP/STXP pair");

        e.W(7,100);Retire(e,ldxr);peer.M.Write(dataAlias,8,10);peer.M.Write(dataAlias,8,77);Retire(e,stxr);
        Need(e.R(6)==1&&ram.Read(data,8)==77,"STXR rejects inter-vCPU ABA through alias");
        Retire(e,ldxr);ram.InvalidateCodeRange(data,8);Retire(e,stxr);
        Need(e.R(6)==1&&ram.Read(data,8)==77,"STXR rejects completed DMA even on unmarked data");
        Retire(e,ldxr);Retire(e,clrex);Retire(e,stxr);
        Need(e.R(6)==1&&ram.Read(data,8)==77,"CLREX clears the local monitor");
        Retire(e,ldxr);Retire(e,stxr);Need(e.R(6)==0&&ram.Read(data,8)==100,"uncontended STXR");
        Retire(e,stxr);Need(e.R(6)==1,"STXR consumes its monitor");

        e.W(2,dataVa+1);peer.M.Write(codeAlias+0x100,4,add);e.S.Pc=textVa+0x100;
        Need(e.Run(1,123,false)==Kind.Misaligned&&e.Count==123&&e.Left==1&&e.Address==dataVa+1&&ram.Read(data,8)==100,"precise misaligned RMW");
        e.W(2,dataVa);e.S.Put8(Semantics.Cpu,255-32);
        Need(e.Run(1,123,false)==Kind.Illegal&&e.Instruction==add&&e.Count==123&&e.Left==1&&ram.Read(data,8)==100,"LSE feature downgrade is precise");
        e.S.Put8(Semantics.Cpu,255);ram.Write(table+7*8,8,Leaf(data,0x53));e.M.Context(first,2);
        Need(e.Run(1,123,false)==Kind.Fault&&e.Direction==1&&e.Count==123&&e.Left==1&&e.Address==dataVa&&ram.Read(data,8)==100,"precise RMW write permission");
        ram.Write(table+7*8,8,Leaf(data,0xd7));

        // The single-vCPU path must also invalidate a reservation on the second
        // granule of an unaligned store, including an ABA write of the same value.
        var single=new Physical(new byte[8192],first);single.EnableArm64();var one=single.Arm64!;
        var r1=one.LoadExclusive(first+16,8);one.Write(first+13,8,0);
        Need(!one.StoreExclusive(r1,first+16,8,1,0),"UP unaligned write invalidates second granule");
        var r2=one.LoadExclusive(first,8);one.Write(first+32,4,0);
        Need(one.StoreExclusive(r2,first,8,42,0),"UP unrelated granule preserves reservation");
        var r3=one.LoadExclusive(first,8);one.Write(first+15,1,0);
        Need(!one.StoreExclusive(r3,first,8,42,0),"UP ABA on same granule");

        // Four simultaneous vCPUs, one high physical operand, exact retirement and total.
        peer.M.Write(codeAlias+0x200,4,add);peer.M.Write(codeAlias+0x204,4,0x17ffffff);
        ram.Write(data,8,0);
        using var start=new Barrier(4);
        var failures=new Exception?[4];
        var threads=Enumerable.Range(0,4).Select(id=>new Thread(()=>{
            try{
                var cpu=Cpu();cpu.S.Pc=textVa+0x200;cpu.W(1,1);
                Need(start.SignalAndWait(5000),"SMP start barrier timed out");
                Need(cpu.Run(4000,0,false)==Kind.Budget&&cpu.Count==4000&&(!jit||cpu.CompiledSteps>0),"SMP atomic loop retirement");
            }catch(Exception ex){failures[id]=ex;}
        }){IsBackground=true}).ToArray();
        foreach(var t in threads)t.Start();
        foreach(var t in threads)Need(t.Join(5000),"SMP test vCPU timed out");
        if(failures.FirstOrDefault(x=>x!=null) is {} failure)throw new InvalidDataException("SMP test vCPU",failure);
        Need(ram.Read(data,8)==8000,"lost update in contended ARM64 RMW");
        Console.WriteLine($"PASS ARM64 physical mode={(jit?"jit":"interp")} highPA={data:x} atomicTotal=8000 CASP=true ABA=true DMA=true SMC=true");
    }
    internal static void Run(string oracle,bool jit){
        byte[] ram=new byte[12*4096];for(int i=1;i<=3;i++)Pte(ram,i,0,(ulong)((i+1)<<10)|1);
        Pte(ram,4,4,(5UL<<10)|0x5b);Pte(ram,4,6,(5UL<<10)|0xd7);Pte(ram,4,7,(7UL<<10)|0xd7);
        uint[] ws=[0xd28000e0,0x91001400,0xd2801588,0xd4000001,0xd1009400,0xd2800ba8,0xd4000001];for(int i=0;i<ws.Length;i++)Wort(ram,5,i,ws[i]);
        var e=new Engine(new Physical(ram),jit){Hot=4};var s=e.S;s.Pc=0x4000;e.W(31,0xb000,true);s.Put8(Semantics.Regs+280,0x3450);s.Put8(Semantics.Cpu,255);e.M.Context(4096,1);
        var rows=File.ReadLines(oracle).Select(x=>JsonDocument.Parse(x).RootElement).Where(r=>r.TryGetProperty("seq",out _)).ToArray();Need(rows.Length==8,"oracle length");
        foreach(var r in rows){string kind=r.GetProperty("kind").GetString()!;ulong before=s.Pc;var ev=e.Run(1,e.Count,kind=="irq");Need(ev==(kind=="irq"?Kind.Interrupt:kind=="syscall"?Kind.Syscall:Kind.Budget)&&r.GetProperty("before").GetUInt64()==before&&r.GetProperty("pc").GetUInt64()==s.Pc&&r.GetProperty("x0").GetUInt64()==e.R(0)&&r.GetProperty("x8").GetUInt64()==e.R(8)&&r.GetProperty("icount").GetUInt64()==e.Count,"native oracle divergence: "+r);if(ev==Kind.Syscall && e.R(8)==172)e.W(0,37);}
        // Hot single-page loop, then rewrite it via another virtual alias and then remap its VA.
        Wort(ram,5,0,0x91000400);Wort(ram,5,1,0x17ffffff);s.Pc=0x4000;e.W(0,0);Need(e.Run(200,0,false)==Kind.Budget&&e.R(0)==100,"hot loop");
        e.M.Write(0x6000,4,0x91000c00);Need(e.Run(100,0,false)==Kind.Budget&&e.R(0)==250,"SMC alias");
        Wort(ram,8,0,0x91001400);Pte(ram,4,4,(8UL<<10)|0x5b);e.M.Context(4096,2);Need(e.Run(1,0,false)==Kind.Budget&&e.R(0)==255,"remap");
        Pte(ram,4,7,(7UL<<10)|0x53);e.M.Context(4096,3);var snapshot=ram.ToArray();
        try{e.M.Write(0x6ffe,4,1234);throw new InvalidOperationException("cross-page partial store");}catch(PageFault f){Need(f.Access==Access.Write&&f.Va==0x7000&&ram.SequenceEqual(snapshot),"precise cross-page store");}
        foreach(ulong bits in new[]{0x1bUL,0x4bUL,0x53UL}){Pte(ram,4,4,(5UL<<10)|bits);e.M.Context(4096,bits);s.Pc=0x4000;Need(e.Run(1,0,false)==Kind.Fault&&e.Address==0x4000&&e.Direction==2&&s.Pc==0x4000&&e.Left==1,"U/X/A protection");}
        Pte(ram,4,4,(5UL<<10)|0x5b);e.M.Context(4096,77);Wort(ram,5,0,0);Need(e.Run(1,0,false)==Kind.Illegal&&s.Pc==0x4000&&e.Count==0,"precise illegal");
        s.Pc+=1;Need(e.Run(1,0,false)==Kind.Misaligned&&e.Count==0,"misaligned PC");Need(e.Run(0,0,false)==Kind.Budget,"zero budget");
        // Rewrite the *next* instruction via a writable alias while a translated block is active.
        Pte(ram,4,4,(5UL<<10)|0x5b);Pte(ram,4,7,(7UL<<10)|0xd7);e.M.Context(4096,81);
        Wort(ram,5,0,0xb9000022);Wort(ram,5,1,0x91000463);Wort(ram,5,2,0x17fffffe);
        s.Pc=0x4000;e.W(1,0x7000);e.W(2,0x91000c63);e.W(3,0);Need(e.Run(90,0,false)==Kind.Budget&&e.R(3)==30,"initial code");
        e.W(1,0x6004);Need(e.Run(6,0,false)==Kind.Budget&&e.R(3)==36&&s.Pc==0x4000,"in-block alias modification");
        // Same virtual address, different root and physical leaf, without a native instruction handler.
        Pte(ram,9,0,(10UL<<10)|1);Pte(ram,10,0,(11UL<<10)|1);Pte(ram,11,0,(8UL<<10)|1);Pte(ram,8,4,(7UL<<10)|0x5b);Wort(ram,7,0,0xd2800f03);
        e.M.Context(9*4096,82);Need(e.Run(1,0,false)==Kind.Budget&&e.R(3)==120,"distinct PGD");
        Pte(ram,4,7,(7UL<<10)|0x57);e.M.Context(4096,83);
        try{e.M.Write(0x7000,1,13);throw new Exception("missing D accepted");}catch(PageFault f){Need(f.Access==Access.Write,"D fault");}
        Pte(ram,4,7,(7UL<<10)|0xd5);e.M.Context(4096,84);
        try{e.M.Write(0x7000,1,13);throw new Exception("W without R accepted");}catch(PageFault f){Need(f.Va==0x7000,"reserved PTE");}
        Pte(ram,4,7,(0xffffffUL<<10)|0x53);e.M.Context(4096,85);try{e.M.Read(0x7000,1);throw new Exception("out of aperture");}catch(PageFault){}
        // Repair a precise cross-page store and retry the same instruction, committing exactly once.
        Pte(ram,4,7,(7UL<<10)|0x53);e.M.Context(4096,86);Wort(ram,5,0,0xf8000022);s.Pc=0x4000;e.W(1,0x6ffd);e.W(2,0x123456789abcdef0UL);snapshot=ram.ToArray();
        Need(e.Run(1,45,false)==Kind.Fault&&e.Address==0x7000&&e.Count==45&&s.Pc==0x4000&&ram.SequenceEqual(snapshot),"faulting STR partially retired");
        Pte(ram,4,7,(7UL<<10)|0xd7);e.M.Context(4096,87);Need(e.Run(1,45,false)==Kind.Budget&&e.Count==46&&e.M.Read(0x6ffd,8)==0x123456789abcdef0UL,"fault retry");
        Need(e.Run(7,46,false,0)==Kind.Interrupt&&e.Count==46&&e.Left==7,"due timer retired instructions");
        Need(jit?e.Methods>0&&e.CompiledSteps>0:e.Methods==0&&e.CompiledSteps==0,"mode proof");
        if(jit)CheckDefaultPromotion();
        Console.WriteLine(JsonSerializer.Serialize(new{mode=jit?"jit":"interp",oracle=rows.Length,retired=e.Steps,methods=e.Methods,compiled=e.CompiledSteps,alias=true,precise=true,inBlockRewrite=true,pgdSwitch=true,retry=true,deadline=true}));
    }
}
