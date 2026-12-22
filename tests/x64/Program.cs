// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using Chrix.G2;
using Chrix.X64;
if(args is ["--v3-cases"]){V3Cases.Run();return;}
if(args is ["--v3-elf",var elfPath]){V3Cases.RunElf(elfPath,false);V3Cases.RunElf(elfPath,true);return;}
if(args is ["--w1-fallback"]||args is ["--w1-fallback","--require-host-math"]){int code=W1FallbackCases.Run(args.Length>1);if(code!=0)Environment.Exit(code);return;}
if(args is ["--host-math",var fixture]){XmmCases.Run(Path.ChangeExtension(fixture,"xmm.tsv"),true);foreach(var bk in new[]{"mmx","sse2i","x87env"})PackedCases.Run(Path.ChangeExtension(fixture,bk+".tsv"),bk,true);PortableFpCases.Run(Path.ChangeExtension(fixture,"fp64.tsv"),true);HostMathCases.Run();Console.WriteLine("PASS fixed-leaf native arithmetic and architectural state");return;}
byte[] ram=new byte[12*4096];var cpu=new Cpu(new Physical(ram));
void Pte(int frame,int entry,ulong value)=>BinaryPrimitives.WriteUInt64LittleEndian(ram.AsSpan(frame*4096+entry*8),value);
void Set(int off,ulong v)=>BinaryPrimitives.WriteUInt64LittleEndian(cpu.Packet.AsSpan(off),v);
ulong Get(int off)=>BinaryPrimitives.ReadUInt64LittleEndian(cpu.Packet.AsSpan(off));
void Check(bool v,string why){if(!v)throw new InvalidDataException(why);}
for(int i=1;i<4;i++)Pte(i,0,(ulong)((i+1)<<10)|1);Pte(4,4,(5UL<<10)|0x5b);cpu.M.Context(4096,1);
int n=0;foreach(string line in File.ReadLines(args[0])){var s=line.Split(' ');int width=int.Parse(s[0]);ulong H(int i)=>Convert.ToUInt64(s[i],16);byte op=(byte)H(1);Set(0,H(2));Set(80,H(3));Set(256,0x4000);Set(264,0x202);
    byte[] ins=width==8?[(byte)0x48,op,(byte)0xc8]:[op,(byte)0xc8];ins.CopyTo(ram,5*4096);var ev=cpu.Run(1,0,false,ulong.MaxValue);Check(ev==Kind.Budget&&Get(0)==H(4)&&(Get(264)&H(6))==H(5)&&Get(256)==0x4000UL+(uint)ins.Length&&cpu.Count==1,"x86 divergence row "+n);n++;}Check(n==512,"missing vectors");
Set(256,0x4fff);ram[6*4096-1]=0x0f;Set(0,39);var fault=cpu.Run(1,21,false,ulong.MaxValue);Check(fault==Kind.Fault&&cpu.Direction==2&&cpu.Address==0x5000&&Get(256)==0x4fff&&Get(0)==39&&cpu.Count==21,"precise split fetch");
Pte(4,5,(6UL<<10)|0x5b);cpu.M.Context(4096,2);ram[6*4096]=5;Check(cpu.Run(1,21,false,ulong.MaxValue)==Kind.Syscall&&Get(256)==0x5001&&Get(64)==39&&cpu.Count==22,"split syscall retry");
Set(256,0x4000);Set(0,0x12345678);Set(80,0x6ffc);new byte[]{0x48,0x89,0x01}.CopyTo(ram,5*4096);Pte(4,6,(7UL<<10)|0xd7);Pte(4,7,(8UL<<10)|0x53);cpu.M.Context(4096,3);var before=ram.ToArray();Check(cpu.Run(1,8,false,ulong.MaxValue)==Kind.Fault&&cpu.Direction==1&&cpu.Address==0x7000&&Get(256)==0x4000&&cpu.Count==8&&ram.SequenceEqual(before),"partial cross-page store");
Pte(4,7,(8UL<<10)|0xd7);cpu.M.Context(4096,4);Check(cpu.Run(1,8,false,ulong.MaxValue)==Kind.Budget&&cpu.M.Read(0x6ffc,8)==0x12345678,"cross-page retry");Set(256,0x4000);ram[5*4096]=0xf4;Check(cpu.Run(1,0,false,ulong.MaxValue)==Kind.Illegal&&Get(256)==0x4000&&cpu.Count==0,"unsupported instruction retired");Check(cpu.Run(32,9,false,0)==Kind.Interrupt&&cpu.Count==9&&cpu.Left==32,"preemption before first instruction");Console.WriteLine("PASS 512 native x86-64 vectors (32/64-bit ALU, defined flags), split execute/store faults and retries, unknown instruction and IRQ precision");
ScalarTestCases.Run(Path.ChangeExtension(args[0],"test.tsv"));
BitTestCases.Run();
BlockCases.Run();
BlockCases.Run(true);
NopCases.Run(Path.ChangeExtension(args[0],"nop.tsv"));
XmmCases.Run(Path.ChangeExtension(args[0],"xmm.tsv"));
LoaderCases.Run(Path.ChangeExtension(args[0],"loader.tsv"));
foreach(string bank in new[]{"mmx","sse2i","x87env"})PackedCases.Run(Path.ChangeExtension(args[0],bank+".tsv"),bank);
var fp=args.Length>1?args[1]:Path.ChangeExtension(args[0],"fp64.tsv");PortableFpCases.Run(fp);
Console.WriteLine("PASS 288 native scalar binary64 vectors; oracle.fp64.tsv sha256="+Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(fp))));
var rot=args.Length>2?args[2]:Path.ChangeExtension(args[0],"rotate.tsv");RotateCases.Run(rot);
V3Cases.Run();
