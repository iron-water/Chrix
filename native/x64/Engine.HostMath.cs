// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;
using System.Security.Cryptography;
using System.Text;
using Chrix.G2;

namespace Chrix.X64;
internal sealed partial class Cpu
{
    sealed record Form(int Id,int Imm,int Reg,int Rm,int Size,int Access,int Align,uint Flags,int Implicit,int Isa,bool Mmx,bool NoWait);
    sealed class Catalog {
        readonly Lazy<(Dictionary<int,Form> Simd,Dictionary<int,Form> X87,uint Cookie)> lazyTables;
        internal uint Cookie=>0x35fed398u;
        internal Dictionary<int,Form> Simd=>lazyTables.Value.Simd;
        internal Dictionary<int,Form> X87=>lazyTables.Value.X87;
        internal readonly int Isa;
        internal readonly (int A,int B,int C,int D) Vendor,Model;
        internal Catalog(){
            Vendor=X86Base.CpuId(0,0);Model=X86Base.CpuId(1,0);Isa=Sse3.IsSupported?(Ssse3.IsSupported?(Sse41.IsSupported?(Sse42.IsSupported?4:3):2):1):0;
            lazyTables=new(()=>{
                using var stream=typeof(Cpu).Assembly.GetManifestResourceStream("Chrix.X64.math-forms.tsv")??throw new InvalidDataException("missing x64 source catalog");using var rd=new StreamReader(stream,Encoding.ASCII);string text=rd.ReadToEnd().Replace("\r\n","\n");
                uint ck=BinaryPrimitives.ReadUInt32LittleEndian(SHA256.HashData(Encoding.ASCII.GetBytes("CHRXMAT1\n"+text)));
                if(ck!=0x35fed398u)throw new InvalidDataException("math-forms cookie mismatch");
                Dictionary<int,Form> simd=[],x87=[];Dictionary<string,int> s=[],x=[];int si=0,xi=0;
                foreach(var line in text.Split('\n')){if(line==""||line.StartsWith('#'))continue;var f=line.Split(' ');int N(int i)=>int.Parse(f[i],CultureInfo.InvariantCulture);int key=Convert.ToInt32(f[1],16);
                    if(f[0]=="s"){string leaf=f[3]+":"+f[4];if(!s.TryGetValue(leaf,out int id)){id=si;s.Add(leaf,id);si+=N(4)==0?1:256;}
                        simd.Add(key,new(id,N(4),N(5),N(6),N(7),N(8),N(9),(uint)N(10),N(11),N(12),N(13)!=0,false));}
                    else{if(!x.TryGetValue(f[3],out int id)){id=xi++;x.Add(f[3],id);}x87.Add(key,new(id,0,0,0,N(4),N(5),0,(uint)N(6),0,N(8),false,N(7)!=0));}}
                return (simd,x87,ck);
            });
        }
    }
    [DllImport("chrix-device-shim",ExactSpelling=true)]static extern uint g5_math_version();
    [DllImport("chrix-device-shim",ExactSpelling=true)]static extern int g5_math_vec(int index,[In,Out]byte[] input,int bytes);
    [DllImport("chrix-device-shim",ExactSpelling=true)]static extern int g5_math_x87(int index,[In,Out]byte[] input,int bytes);
    static readonly Lazy<Catalog> CatalogData=new(()=>new());Catalog? hostMath;
    readonly byte[] vectorScratch=new byte[128],fpuScratch=new byte[656];
    internal bool EnableHostMath(){if(!OperatingSystem.IsWindows()||!Sse2.IsSupported||!X86Base.IsSupported)return false;
        try{var c=CatalogData.Value;if(g5_math_version()!=c.Cookie)return false;hostMath=c;return true;}catch(EntryPointNotFoundException){return false;}catch(DllNotFoundException){return false;}}
    internal bool UsingHostMath=>hostMath!=null;
    bool PairedMath=>hostMath!=null&&trapAbi is SimdTrapAbi or XsaveTrapAbi;
    internal ulong HostMathSteps;

    static uint U32(byte[] d,int o)=>BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(o));
    static ulong U64(byte[] d,int o)=>BinaryPrimitives.ReadUInt64LittleEndian(d.AsSpan(o));
    static void S32(byte[] d,int o,uint v)=>BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(o),v);
    static void S64(byte[] d,int o,ulong v)=>BinaryPrimitives.WriteUInt64LittleEndian(d.AsSpan(o),v);
    ulong MathAddress(Operand rm,int size,bool write,int align,int ac){ulong a=segment+Addr(rm);Access access=write?Access.Write:Access.Read;
        static bool Canon(ulong v)=>((long)v>>47) is 0 or -1;
        if(!Canon(a)||!Canon(a+(uint)size-1)){if(rm.Stack&&segPrefix is not (0x64 or 0x65))throw new AddressTrap(12);throw new VectorAlignment(a,access);}
        if(align>0&&(a&(uint)(align-1))!=0)throw new VectorAlignment(a,access);
        if(ac>1&&(flags&0x40000)!=0&&(a&(uint)(ac-1))!=0)throw new AddressTrap(17);
        M.Translate(a,access);if((a&4095)+(uint)size>4096)M.Translate((a|4095UL)+1,access);return a;}
    void CopyMath(ulong a,byte[] buf,int start,int n,bool write){for(int i=0;i<n;){int k=n-i>=8?8:n-i>=4?4:n-i>=2?2:1;var s=buf.AsSpan(start+i,k);if(write){ulong v=k switch{8=>BinaryPrimitives.ReadUInt64LittleEndian(s),4=>BinaryPrimitives.ReadUInt32LittleEndian(s),2=>BinaryPrimitives.ReadUInt16LittleEndian(s),_=>s[0]};M.Write(a+(uint)i,k,v);}
            else{ulong v=M.Read(a+(uint)i,k);switch(k){case 8:BinaryPrimitives.WriteUInt64LittleEndian(s,v);break;case 4:BinaryPrimitives.WriteUInt32LittleEndian(s,(uint)v);break;case 2:BinaryPrimitives.WriteUInt16LittleEndian(s,(ushort)v);break;default:s[0]=(byte)v;break;}}i+=k;}}
    bool HostSimd(int prefix){ulong at=cur;int op=Next(),map=0;if(op is 0x38 or 0x3a){map=op==0x38?1:2;op=Next();}
        if(map==0&&op==0xae){byte spec=Next();if(prefix==0&&spec>=0xe8)return true;if(prefix==0&&(spec&0x38)==0x38&&spec<0xc0){var o=Mod(spec);_=MathAddress(o,1,false,0,0);return true;}cur=at;return false;}
        if(map==0&&op==0x77&&prefix==0){EnsureVec(true);WaitX87();Packet[FxEnv+4]=0;ZeroTop();return true;}
        if(map==0&&op==0xf7&&prefix is 0 or 1){EnsureVec(true);byte b=Next();if(b<192)throw new Unsupported();int n=prefix==0?8:16;var src=prefix==0?(Mm((b>>3)&7),0UL):ReadXmm(new(Ext(b),0));var mask=prefix==0?(Mm(b&7),0UL):ReadXmm(Mod(b));if(prefix==0)WaitX87();ulong a=segment+(addr32?(uint)r[7]:r[7]);
            for(int i=0;i<n;i++)if(((i<8?mask.Item1:mask.Item2)>>(8*(i&7))&128)!=0)M.Translate(a+(uint)i,Access.Write);
            for(int i=0;i<n;i++)if(((i<8?mask.Item1:mask.Item2)>>(8*(i&7))&128)!=0)M.Write(a+(uint)i,1,(i<8?src.Item1:src.Item2)>>(8*(i&7)));if(prefix==0)FinishMmx(-1,0);return true;}
        // Only fetch ModR/M when an allowed form has this opcode. A two-byte
        // SYSCALL at a page end must not fault fetching a non-operand.
        int head=(prefix<<20)|(map<<18)|(op<<10)|((rex&8)<<6);
        if(!hostMath!.Simd.ContainsKey(head|16)&&!hostMath.Simd.ContainsKey(head|17)&&!(map==0&&op is >=0x71 and <=0x73)){cur=at;return false;}
        byte specifier=Next();int mem=specifier<192?1:0;var table=hostMath.Simd;
        if(!table.TryGetValue(head|16|mem,out var f)&&!table.TryGetValue(head|(specifier>>3&7)<<1|mem,out f)){cur=at;return false;}if(f.Isa>hostMath.Isa)throw new Unsupported();
        int reg=Ext(specifier);var rm=Mod(specifier);int index=f.Id+(f.Imm==0?0:Next());ulong a0=0;var s=vectorScratch;Array.Clear(s);EnsureVec(true);
        if(f.Mmx)WaitX87();if(mem!=0){bool wr=(f.Access&8)!=0;a0=MathAddress(rm,f.Size,wr,f.Align,f.Mmx?f.Size:0);if((f.Access&4)!=0)CopyMath(a0,s,112,f.Size,false);}
        void Input(int kind,int rr,int g,int v,int mm){if(kind==16)Packet.AsSpan(XmmSlot(rr),16).CopyTo(s.AsSpan(v));else if(kind==17)S64(s,mm,Mm(rr&7));else if(kind>0)S64(s,g,kind==1&&!hasRex&&rr is >=4 and <8?(r[rr-4]>>8)&255:r[rr]&Mask(kind));}
        void Output(int kind,int rr,int g,int v,int mm){if(kind==16)s.AsSpan(v,16).CopyTo(Packet.AsSpan(XmmSlot(rr)));else if(kind==17)FinishMmx(rr&7,U64(s,mm));else if(kind>0){width=kind;Set(new(rr,0),U64(s,g));}}
        Packet.AsSpan(288,16).CopyTo(s.AsSpan(32));S64(s,88,r[0]);S64(s,56,r[2]);Input(f.Reg,reg,48,0,64);if(mem==0)Input(f.Rm,rm.Reg,56,16,72);S32(s,84,GetMxcsr());
        if(g5_math_vec(index,s,s.Length)!=1)throw new InvalidDataException("mismatched x64 arithmetic helper");SimdFlags((int)(U32(s,84)&63));
        if(mem!=0&&(f.Access&8)!=0)CopyMath(a0,s,112,f.Size,true);
        if(f.Mmx&&(f.Access&2)==0||f.Mmx&&f.Reg!=17)FinishMmx(-1,0);
        if((f.Access&2)!=0)Output(f.Reg,reg,48,0,64);if(mem==0&&(f.Access&8)!=0)Output(f.Rm,rm.Reg,56,16,72);
        if(f.Implicit==1)s.AsSpan(32,16).CopyTo(Packet.AsSpan(288));else if(f.Implicit==2)r[1]=U64(s,48);flags=flags&~f.Flags|U32(s,80)&f.Flags;HostMathSteps++;return true;}
    int X87Tag(){int tag=0;for(int i=0;i<8;i++){int physical=(Top+i)&7;var v=St(i);int t=!Occupied(i)?3:v.Sig==0&&v.Exp==0?1:v.Exp is 0 or 32767||(v.Sig&IntBit)==0?2:0;tag|=t<<(2*physical);}return tag;}
    void X87Environment(byte op,int group,Operand rm,bool small){var s=fpuScratch;bool write=group>=6,stack=op==0xdd;int env=small?14:28,n=env+(stack?80:0);ulong addr=MathAddress(rm,n,write,0,2);
        ushort Get16(int i)=>BinaryPrimitives.ReadUInt16LittleEndian(s.AsSpan(i));void Set16(int i,int v)=>BinaryPrimitives.WriteUInt16LittleEndian(s.AsSpan(i),(ushort)v);
        if(write){Array.Fill(s,(byte)255,0,n);Set16(0,Cw);Set16(small?2:4,Fsw);Set16(small?4:8,X87Tag());if(small){Set16(6,(int)Field(FxEnv+8));Set16(8,0);Set16(10,(int)Field(FxEnv+16));Set16(12,0);}else{S32(s,12,(uint)Field(FxEnv+8));S32(s,16,(uint)(BinaryPrimitives.ReadUInt16LittleEndian(Packet.AsSpan(FxEnv+6))&2047)<<16);S32(s,20,(uint)Field(FxEnv+16));Set16(24,0);}
            if(stack)for(int i=0;i<8;i++)Packet.AsSpan(FxStack+16*i,10).CopyTo(s.AsSpan(env+10*i));CopyMath(addr,s,0,n,true);
            if(stack){ZeroTop();Packet.AsSpan(FxEnv,24).Clear();BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(FxEnv),0x37f);}else{BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(FxEnv),(ushort)(Cw|63));Fsw&=0x7f7f;}}
        else{WaitX87();CopyMath(addr,s,0,n,false);BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(FxEnv),(ushort)((Get16(0)&0x1f3f)|0x40));Fsw=Get16(small?2:4);int tag=Get16(small?4:8);Packet[FxEnv+4]=0;for(int i=0;i<8;i++)if((tag>>(i*2)&3)!=3)Packet[FxEnv+4]|=(byte)(1<<i);
            Put(FxEnv+8,small?Get16(6):U32(s,12));Put(FxEnv+16,small?Get16(10):U32(s,20));BinaryPrimitives.WriteUInt16LittleEndian(Packet.AsSpan(FxEnv+6),small? (ushort)0:(ushort)(Get16(18)&2047));
            if(stack)for(int i=0;i<8;i++)s.AsSpan(env+i*10,10).CopyTo(Packet.AsSpan(FxStack+i*16));}}
    void HostX87(byte op,bool small){EnsureVec(true);byte spec=Next();bool mem=spec<192;int group=spec>>3&7;var rm=Mod(spec);if(mem&&op is 0xd9 or 0xdd&&group is 4 or 6){X87Environment(op,group,rm,small);return;}
        int key=(op<<8)|(mem?(spec&56)|7:spec);if(!hostMath!.X87.TryGetValue(key,out var f)||f.Isa>hostMath.Isa)throw new Unsupported();if(!f.NoWait)WaitX87();var s=fpuScratch;Array.Clear(s);Packet.AsSpan(FxEnv,24).CopyTo(s);Packet.AsSpan(FxStack,128).CopyTo(s.AsSpan(32));S32(s,640,flags);S64(s,648,r[0]);ulong addr=0;
        if(mem){addr=MathAddress(rm,f.Size,(f.Access&2)!=0,0,f.Size==10?2:f.Size);if((f.Access&1)!=0)CopyMath(addr,s,512,f.Size,false);}
        if(g5_math_x87(f.Id,s,s.Length)!=1)throw new InvalidDataException("mismatched x87 helper");int pending=(s[2]&~s[0]&63);if(mem&&(f.Access&2)!=0&&(f.NoWait||pending==0))CopyMath(addr,s,512,f.Size,true);
        s.AsSpan(0,5).CopyTo(Packet.AsSpan(FxEnv));s.AsSpan(32,128).CopyTo(Packet.AsSpan(FxStack));if(op==0xdf&&spec==0xe0)r[0]=(r[0]&~65535UL)|(U64(s,648)&65535);
        if(op==0xdb&&spec==0xe3)Packet.AsSpan(FxEnv+5,19).Clear();else if(!(op==0xdb&&spec==0xe2||op==0xdf&&spec==0xe0||op==0xd9&&mem&&group is 5 or 7||op==0xdd&&mem&&group==7)){Track87(op,spec,mem?addr:null);if(!mem)Put(FxEnv+16,0);}
        flags=flags&~f.Flags|U32(s,640)&f.Flags;HostMathSteps++;}
}
