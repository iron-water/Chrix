// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using Chrix.G2;
using Chrix.X64;

internal static class BitTestCases
{
    internal static void Run(){
        byte[] ram=new byte[9*4096];var cpu=new Cpu(new Physical(ram));
        void Pte(int frame,int slot,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(frame*4096+8*slot),value);
        void Set(int off,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(off),value);
        ulong Get(int off)=>BinaryPrimitives.ReadUInt64LittleEndian(cpu.Packet.AsSpan(off));
        void Need(bool ok,string why){if(!ok)throw new InvalidDataException("BT: "+why);}
        for(int i=1;i<4;i++)Pte(i,0,(ulong)((i+1)<<10)|1);Pte(4,4,(5UL<<10)|0x5b);cpu.M.Context(4096,1);
        void Arm(byte[] ins,ulong ax,ulong flags){ins.CopyTo(ram,5*4096);Set(0,ax);Set(256,0x4000);Set(264,flags);}
        foreach(int width in new[]{2,4,8})foreach(byte bit in new byte[]{0,1,15,26,31,32,63,255})foreach(ulong value in new[]{0UL,0xa000000084008001UL}){
            byte[] ins=(width==2?new byte[]{0x66}:width==8?new byte[]{0x48}:[]).Concat(new byte[]{0x0f,0xba,0xe0,bit}).ToArray();
            Arm(ins,value,0x8d7);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&cpu.Count==1&&Get(0)==value&&Get(256)==0x4000UL+(uint)ins.Length&&
                (Get(264)&1)==((value>>(bit%(width*8)))&1),"width, masked index or unexpected write");
        }
        // RIP-relative address must use the end of the immediate. A failed read leaves CF/RIP unchanged.
        byte[] mem=[0x0f,0xba,0x25,0xf8,0x1f,0,0,3];Arm(mem,0,0x202);var ev=cpu.Run(1,0,false,ulong.MaxValue);
        Need(ev==Kind.Fault&&cpu.Address==0x6000&&cpu.Count==0&&Get(264)==0x202&&Get(256)==0x4000,"precise missing operand");
        Pte(4,6,(7UL<<10)|0x53);ram[7*4096]=8;cpu.M.Context(4096,2);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&(Get(264)&1)==1&&ram[7*4096]==8,"read-only retry");
        Arm([0xf0,0x0f,0xba,0xe0,0],1,0x202);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Illegal&&cpu.Count==0,"LOCK BT must not retire");
        // BT [RAX],RCX: signed -1 selects bit 63 of the previous qword, not bit 63 of this one.
        Arm([0x48,0x0f,0xa3,0x08],0x6008,0x202);Set(80,ulong.MaxValue);ram[7*4096+7]=0x80;
        Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&(Get(264)&1)==1&&Get(0)==0x6008,"negative memory bit index");
        Arm([0x48,0x0f,0xa3,0x08],0x6000,0x247);Set(80,ulong.MaxValue);
        Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Fault&&cpu.Address==0x5ff8&&Get(264)==0x247&&Get(256)==0x4000,"indexed read fault must not retire");
        Arm([0x66,0xc1,0xc8,8],0x123456789abcde01,0x202);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&Get(0)==0x123456789abc01de,"16-bit rotate must preserve the upper register");
        Arm([0xf0,0x48,0x09,0x08],0x6000,0x247);Set(80,0x81);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Fault&&cpu.Direction==(uint)Access.Write&&Get(264)==0x247,"locked OR on read-only operand");
        Pte(4,6,(7UL<<10)|0xd7);cpu.M.Context(4096,3);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&ram[7*4096]==0x89,"locked register-to-memory OR");
        Arm([0xf0,0x48,0x09,0xc0],1,0x202);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Illegal&&Get(0)==1,"LOCK OR register-only must fault");
        Arm([0xfe,0xc4],0x1212ff37,0x203);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&Get(0)==0x12120037&&(Get(264)&0x41)==0x41,"INC AH wraps without changing CF");
        Arm([0x48,0x0f,0xba,0xe8,45],1,0x203);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&Get(0)==(1UL<<45|1)&&(Get(264)&1)==0,"BTS immediate must read old bit");
        Arm([0x0f,0xc1,0xc0],0x80000001,0x202);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&Get(0)==2&&(Get(264)&0x801)==0x801,"XADD same register retains sum");
        Arm([0xf0,0x0f,0xc1,0x08],0x6000,0x202);Set(80,7);BinaryPrimitives.WriteUInt32LittleEndian(ram.AsSpan(7*4096),12);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&ram[7*4096]==19&&Get(80)==12,"XADD memory returns old value");
        Arm([0x0f,0x18,0x08],0x8000,0x202);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&Get(264)==0x202,"prefetch is not a faulting load");
        Arm([0x67,0xe8,2,0,0,0],0,0x202);Set(248,0x6020);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&Get(256)==0x4008&&Get(248)==0x6018&&cpu.M.Read(0x6018,8)==0x4006,"address-size prefixed call");
        Arm([0xf3,0xc3],0,0x202);Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&Get(256)==0x4006&&Get(248)==0x6020,"REP RET returns on the same stack");

        // The native GTK image loader uses F0 48 F7 10 on an atomic bitset.
        const ulong pattern=0x123456789abcdef0UL, savedFlags=0x8d7;
        foreach(bool blocks in new[]{false,true}){
            cpu.EnableBlocks=blocks;
            foreach(int width in new[]{1,2,4,8}){
                byte[] ins=width switch{1=>[0xf0,0xf6,0x10],2=>[0xf0,0x66,0xf7,0x10],4=>[0xf0,0xf7,0x10],_=>[0xf0,0x48,0xf7,0x10]};
                ulong mask=width==8?ulong.MaxValue:(1UL<<(width*8))-1;
                Arm(ins,0x6008,savedFlags);
                BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(7*4096+8),pattern);
                Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&cpu.Count==1&&Get(256)==0x4000UL+(uint)ins.Length&&
                    Get(264)==savedFlags&&Get(0)==0x6008&&BinaryPrimitives.ReadUInt64LittleEndian(ram.AsSpan(7*4096+8))==(pattern^mask),"LOCK NOT preserves flags and adjacent bytes");
            }
        }
        Arm([0xf0,0x48,0xf7,0xd0],1,savedFlags);
        Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Illegal&&cpu.Count==0&&Get(0)==1&&Get(264)==savedFlags,"register LOCK NOT must fault");
        Pte(4,7,(8UL<<10)|0x53);cpu.M.Context(4096,4);
        Arm([0xf0,0x48,0xf7,0x10],0x6ffc,savedFlags);
        BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(8*4096-4),pattern);
        Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Fault&&cpu.Direction==(uint)Access.Write&&Get(256)==0x4000&&
            Get(264)==savedFlags&&BinaryPrimitives.ReadUInt64LittleEndian(ram.AsSpan(8*4096-4))==pattern,"split LOCK NOT must not write before a page fault");
        Pte(4,7,(8UL<<10)|0xd7);cpu.M.Context(4096,5);
        Need(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Budget&&Get(264)==savedFlags&&
            BinaryPrimitives.ReadUInt64LittleEndian(ram.AsSpan(8*4096-4))==~pattern,"split LOCK NOT retry");
    }
}
