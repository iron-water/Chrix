// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Chrix.Devices;

internal static partial class Program
{
    [DllImport("kernel32.dll", ExactSpelling=true)]
    static extern bool DuplicateHandle(nint source, ulong handle, nint target, out ulong copy, uint rights, bool inherit, uint options);

    static ulong[] WorkerHandles(ResourceRing server)
    {
        ulong[] handles=server.Handles, child=new ulong[3];
        uint[] rights=[6,2,0x100000]; // data section RW, signal request, wait for response
        for(int i=0;i<3;i++)Check(DuplicateHandle(-1,handles[i],-1,out child[i],rights[i],false,0),"private ring grant");
        return child;
    }
    static void DataRing(string root)
    {
        if(!OperatingSystem.IsWindows()||Environment.GetEnvironmentVariable("CHRIX_NO_DATA_RING")=="1")return;
        string pipe="chrix-ring-test-"+Guid.NewGuid().ToString("N");
        using var server=new NamedPipeServerStream(pipe,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);
        using var endpoint=new NamedPipeClientStream(".",pipe,PipeDirection.InOut,PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);
        var connected=server.WaitForConnectionAsync();endpoint.Connect(5000);connected.GetAwaiter().GetResult();
        var epoch=Guid.NewGuid();
        using var ring=ResourceRing.TryCreate()??throw new IOException("data ring unavailable");
        var file=new FileStream(Path.Join(root,"ring.bin"),FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
        file.SetLength(4<<20);
        using var disk=new FileBlock(file,false);
        using var share=new NinePShare(Directory.CreateDirectory(Path.Join(root,"ring-share")).FullName,true);
        string? native=Environment.GetEnvironmentVariable("CHRIX_TEST_IORING_DLL");
        if(native!=null)NativeLibrary.SetDllImportResolver(typeof(Program).Assembly,(name,_,_)=>name=="chrix-job"?NativeLibrary.Load(Path.GetFullPath(native)):0);
        using var io=native==null?null:IoRingDisk.TryCreate()??throw new IOException("native I/O ring required");
        var session=new ResourceSession(null,disk,share,epoch,b=>b){DiskRing=io};
        session.OfferRing(ring,WorkerHandles(ring));
        var serve=Task.Run(()=>session.Serve(server,server));
        using(var client=new ResourceClient(endpoint,endpoint,epoch)){
            var limits=client.Call(1);
            Check(ResourceRing.TryOpen(limits.AsSpan(0,26))==null,"legacy limits do not activate transport");
            Check(client.TryCallDenied(0xfffe),"ungranted resource");
            client.EnableData(limits);
            Check(session.RingActive && client.TryCallDenied(ResourceRing.Activate),"exactly one upgrade");
            Check(client.Call(7,payload:[1,3]).AsSpan().SequenceEqual(new byte[]{1,3}) && ring.Sends==0,"control stays on pipe");
            using var nine=new Client(share,b=>client.Call(6,payload:b));
            nine.Attach();session.Revoke("share");nine.Version(13);
            Check(client.TryCallDenied(2),"cannot read absent lower");
            var block=new RemoteBlock(client,1,disk.Length);
            var a=new byte[2<<20];new Random(634).NextBytes(a);var b=new byte[a.Length];
            for(int i=0;i<5;++i){a[i]++;block.Write(0,a);block.ReadArray(0,b,b.Length);Check(b.AsSpan().SequenceEqual(a),"wrapped 2MiB frame");}
            Check(ring.Sent>10<<20 && ring.Received>10<<20,"both lanes wrapped");
            using var ms=new MemoryStream();using var w=new BinaryWriter(ms);
            w.Write(11u);
            void Entry(byte op,int sector,byte fill=0){
                w.Write((uint)op);w.Write(op==5?0:512);w.Write((long)sector*512);
                if(op==4)w.Write(Enumerable.Repeat(fill,512).ToArray());
            }
            Entry(4,0,11);Entry(4,8,21);Entry(4,12,41);Entry(4,14,51);Entry(4,0,31);Entry(5,0);
            Entry(3,8);Entry(3,0);Entry(3,14);Entry(3,12);Entry(3,8192);
            using var result=new BinaryReader(new MemoryStream(block.Batch(ms.ToArray())));
            Check(result.ReadUInt32()==11,"batch count");
            for(int i=0;i<6;i++)Check(result.ReadUInt64()==0,"write/flush status");
            foreach(byte expected in new byte[]{21,31,51,41})
                Check(result.ReadUInt32()==0 && result.ReadInt32()==512 && result.ReadBytes(512).AsSpan().IndexOfAnyExcept(expected)<0,"read-after-write order");
            Check(result.ReadUInt64()==13 && result.BaseStream.Position==result.BaseStream.Length,"out of bounds entry denied");
            Check(disk.WriteSeq==10 && (io==null||io.Submitted==8 && io.MaxBatch==4),"conflict and flush split, no duplicate write");
            Parallel.For(0,128,new ParallelOptions{MaxDegreeOfParallelism=4},i=>{
                if(i%5==0)Check(client.Call(7,payload:[42]) is [42],"concurrent control");
                else Check(client.Call(3,0,512) is { Length:512 } sector && sector[0]==31,"multiplexed reply");
            });
        }
        Check(serve.Wait(5000),"worker EOF wakes blocked data loop");
        Console.WriteLine($"PASS private data ring: dual wrap, grants/revoke, independent control, write barriers, shutdown; frames={ring.Sends} ioSubmitted={io?.Submitted??0}");
    }
}
