// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
namespace Chrix.G2;
internal static class Worker
{
    [DllImport("chrix-g2-shim",ExactSpelling=true)]static extern int g2_boot(IntPtr initrd,uint size,string cmdline,uint memoryMiB,IntPtr ro,IntPtr rw);
    [DllImport("chrix-g2-shim",ExactSpelling=true)]static extern uint g2_version();
    [DllImport("chrix-g2-shim",ExactSpelling=true)]static extern IntPtr g2_packet();
    [DllImport("chrix-g2-shim",ExactSpelling=true)]static extern int g2_resume(Kind ev,uint access,ulong addr,ulong insn,ulong budget,ulong count);
    [DllImport("kernel32",ExactSpelling=true)]static extern uint GetCurrentThreadId();
    internal static int Run(string[] a){
        if(a.Length is not (5 or 8)||!uint.TryParse(a[3],out var ram)||ram<128||ram>1536||a[4] is not ("interp" or "jit")||a[2].Length>450||a[2].Any(c=>c<' '||c>'~'))return 2;
        var f=new FileInfo(a[0]);if(!f.Exists||f.Length>(long)ram*1024*1024/2)return 2;var b=File.ReadAllBytes(f.FullName);
        if(!Convert.ToHexString(SHA256.HashData(b)).Equals(a[1],StringComparison.OrdinalIgnoreCase)){Console.Error.WriteLine("initramfs hash mismatch; kernel not entered");return 3;}
        using var ro=a.Length==8?new FileStream(a[5],FileMode.Open,FileAccess.Read,FileShare.Read):null;
        if(ro!=null && !Convert.ToHexString(SHA256.HashData(ro)).Equals(a[6],StringComparison.OrdinalIgnoreCase))return 3;
        if(a.Length==8&&(Path.GetFileName(a[7])!="overlay.ext4"||File.GetAttributes(a[7]).HasFlag(FileAttributes.ReparsePoint)))return 2;
        using var rw=a.Length==8?new FileStream(a[7],FileMode.Open,FileAccess.ReadWrite,FileShare.None):null;
        if(g2_version()!=1)return 252; bool jit=a[4]=="jit"&&System.Runtime.CompilerServices.RuntimeFeature.IsDynamicCodeSupported;IntPtr box=g2_packet();Engine? cpu=null;
        if(a[4]=="jit"&&!jit)Console.Error.WriteLine("[g2] dynamic code unavailable: selecting managed interpreter");
        uint tid=GetCurrentThreadId();ulong expectedEnd=(ulong)ram<<20;ulong old=0,calls=0,illegal=0;var pinned=GCHandle.Alloc(b,GCHandleType.Pinned);
        ulong Field(int off)=>(ulong)Marshal.ReadInt64(box,off);
        try{
            int rc=g2_boot(pinned.AddrOfPinnedObject(),(uint)b.Length,a[2],ram,ro?.SafeFileHandle.DangerousGetHandle()??0,rw?.SafeFileHandle.DangerousGetHandle()??0);
            while(rc==256){
                if(Marshal.ReadInt32(box)!=1||Marshal.ReadInt32(box,4) is not (920 or 1184 or 1336 or 1624)||Field(48)>uint.MaxValue||Field(56)!=0x18000000||Field(72)!=expectedEnd||tid!=GetCurrentThreadId())throw new InvalidDataException("bad G2 handoff");
                cpu??=new Engine(new Physical((IntPtr)Field(56),Field(64),expectedEnd,Field(80)),jit);
                var s=cpu.S;ulong serial=Field(16);cpu.M.Context(Field(8),(uint)serial);if((serial>>32)!=(old>>32))s.ClearReservation();old=serial;s.Put8(Semantics.Cpu,Field(40));
                Marshal.Copy(box+120,s.Buf,Semantics.Regs,800);s.LoadPc();var ev=cpu.Run(Field(24),Field(32),Field(48)!=0,Field(88));calls++;
                if(ev==Kind.Illegal && illegal++<4)Console.Error.WriteLine($"[g2] illegal pc={s.Pc:x} word={cpu.Instruction:x8}");
                s.SavePc();Marshal.Copy(s.Buf,Semantics.Regs,box+120,800);rc=g2_resume(ev,cpu.Direction,cpu.Address,cpu.Instruction,cpu.Left,cpu.Count);
            }
            Console.Error.WriteLine($"[g2] mode={(jit?"jit":"interp")} retired={cpu?.Steps} handoffs={calls} ilMethods={cpu?.Methods} ilRetired={cpu?.CompiledSteps} nativeCpu=0");
            if(rc==0 && (calls==0||cpu!.Steps==0||jit&&cpu.CompiledSteps==0))return 251;return rc;
        }finally{pinned.Free();GC.KeepAlive(ro);GC.KeepAlive(rw);}
    }
}
