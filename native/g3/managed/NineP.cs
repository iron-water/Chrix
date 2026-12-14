// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace Chrix.Devices;

internal sealed class NinePDevice(Func<byte[],byte[]> serve):Virtio(9,1,1)
{
    static readonly byte[] Tag=[4,0,(byte)'h',(byte)'o',(byte)'s',(byte)'t'];internal long Requests;
    protected override uint Config(uint off,int width){uint v=0;for(int i=0;i<width&&off+i<Tag.Length;i++)v|=(uint)Tag[off+i]<<(8*i);return v;}
    // Don't dispatch a mutation when its success reply cannot fit the already validated receive chain.
    static int CommitReplySize(ReadOnlySpan<byte> p)=>p[4] switch{
        12 or 14=>24,16 or 72 or 104=>20,118=>11,
        100=>p.Length==21&&p[13..].SequenceEqual("9P2000.L"u8)?21:20,
        110 when p.Length>=17=>9+13*Math.Min((int)BinaryPrimitives.ReadUInt16LittleEndian(p[15..]),16),_=>7};
    protected override int? Handle(int index,Chain c){int capacity=c.Count(true);if(c.Count(false)<7||c.Count(false)>NinePShare.MaxMsize||capacity<7)throw new InvalidDataException("9P framing");
        var p=c.Read();byte[] r;if(capacity<CommitReplySize(p)){if(capacity<11)throw new InvalidDataException("short 9P reply buffer");
            r=[11,0,0,0,7,p[5],p[6],90,0,0,0];}else r=serve(p);
        if(r.Length>capacity)throw new InvalidDataException("short 9P reply buffer");c.Write(r);Requests++;return r.Length;}
}

// Deliberately small 9P2000.L host sharing profile: regular files, directories, and strictly
// share-root-contained relative symlinks (never junctions, absolute symlinks, escaping '..',
// or host-side special files). Uses KTM transactions on NTFS and FileRenameInformationEx on ReFS.
internal sealed class NinePShare:IDisposable
{
    sealed class Fid(string name,DirectoryId bound){internal string Name=name;internal DirectoryId Bound=bound;internal bool Stale;internal SafeFileHandle? File;internal FileAccess Access;}
    readonly Dictionary<uint,Fid> fids=[];readonly Dictionary<string,ulong> ids=new(StringComparer.Ordinal),pendingIds=new(StringComparer.Ordinal);
    ulong nextQid=1; // removing a path after rename must never recycle a still-observable QID
    readonly string root;readonly bool writable;readonly UTF8Encoding utf=new(false,true);uint msize=65536;
    // Largest msize the server will negotiate. Linux clamps its request to the virtio transport maximum
    // (~500 KB with 128-entry queues) and the RPC frame limit is 2 MiB, so a 1 MiB cap leaves headroom
    // for Twrite/Rread headers on both sides. Kernels >= 5.15 ask for 128 KiB unless mounted with msize=.
    internal const uint MaxMsize=1024*1024;
    readonly object gate=new();readonly SafeFileHandle? rootAnchor;readonly DirectoryId grantedId;readonly int bindError;readonly bool supportsTransactions;bool disposed;
    readonly Dictionary<string,SafeFileHandle> pins=new(StringComparer.Ordinal);
    [DllImport("kernel32",EntryPoint="CreateFileW",SetLastError=true,CharSet=CharSet.Unicode)]static extern SafeFileHandle OpenPath(string name,uint access,FileShare share,nint sa,uint creation,uint flags,nint template);
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true,CharSet=CharSet.Unicode)]static extern bool CreateDirectoryW(string path,nint security);
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true,CharSet=CharSet.Unicode)]static extern bool CreateSymbolicLinkW(string symlinkFileName,string targetFileName,uint flags);
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true,CharSet=CharSet.Unicode)]static extern bool DeleteFileW(string path);
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true,CharSet=CharSet.Unicode)]static extern bool RemoveDirectoryW(string path);
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true,CharSet=CharSet.Unicode)]static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder path,uint size,uint flags);
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true,CharSet=CharSet.Unicode)]static extern bool GetVolumeInformationByHandleW(SafeFileHandle h,nint volName,uint volSize,out uint serial,out uint maxComp,out uint fsFlags,nint fsName,uint fsSize);
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true)]static extern bool DeviceIoControl(SafeFileHandle h,uint ioControlCode,nint inBuf,uint inSize,[Out] byte[] outBuf,uint outSize,out uint bytesReturned,nint overlapped);
    [StructLayout(LayoutKind.Sequential)]struct FileInfoWin{internal uint Attr;internal System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;internal uint Volume,High,Low,Links,IdH,IdL;}
    [DllImport("kernel32",SetLastError=true)]static extern bool GetFileInformationByHandle(SafeFileHandle f,out FileInfoWin info);
    [StructLayout(LayoutKind.Sequential)]readonly record struct DirectoryId(ulong Volume,ulong Low,ulong High);
    [DllImport("kernel32",SetLastError=true)]static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int infoClass,out DirectoryId id,uint size);
    [DllImport("kernel32",EntryPoint="SetFileInformationByHandle",SetLastError=true)]static extern bool SetEndOfFileInfo(SafeFileHandle h,int infoClass,in long length,uint size);
    static DirectoryId Identity(SafeFileHandle h){const int FileIdInfo=18;
        Need(GetFileInformationByHandleEx(h,FileIdInfo,out var id,(uint)Marshal.SizeOf<DirectoryId>())&&id.Volume!=0&&(id.Low|id.High)!=0,13);
        return id;}
    static P9Exception FileError(int e)=>new(e switch{
        2 or 3=>2,5 or 32 or 33 or 1314=>13,19=>30,39 or 112=>28,80 or 183=>17,123 or 161=>22,145=>39,206=>36,223=>27,267=>20,1224=>16,1295=>122,_=>5});

    // Validates that a relative POSIX symlink target stays strictly inside the granted share root
    // from `parentDir`. Rejects absolute paths, drive letters, backslashes, NUL/control chars,
    // invalid filename chars, and any '..' prefix that climbs above `root`.
    bool ValidateRelativeSymlinkTarget(string parentDir,string posixTarget,out string resolvedHostTarget){
        resolvedHostTarget="";
        if(string.IsNullOrEmpty(posixTarget)||posixTarget.Length>1024)return false;
        if(posixTarget[0]=='/'||posixTarget[0]=='\\'||posixTarget.Contains('\\')||posixTarget.Contains('\0')||posixTarget.Contains(':'))return false;
        string relParent=Path.GetRelativePath(root,parentDir);
        if(Path.IsPathRooted(relParent)||relParent==".."||relParent.StartsWith(".."+Path.DirectorySeparatorChar,StringComparison.Ordinal))return false;
        var stack=new List<string>();
        if(relParent!=".")foreach(var seg in relParent.Split(Path.DirectorySeparatorChar,StringSplitOptions.RemoveEmptyEntries))stack.Add(seg);
        foreach(var seg in posixTarget.Split('/')){
            if(seg.Length==0||seg==".")continue;
            if(seg==".."){if(stack.Count==0)return false;stack.RemoveAt(stack.Count-1);continue;}
            if(seg.Length>=256||seg.EndsWith('.')||seg.EndsWith(' ')||seg.IndexOfAny(Path.GetInvalidFileNameChars())>=0)return false;
            stack.Add(seg);
        }
        resolvedHostTarget=stack.Count==0?root:Path.Combine([root,..stack]);
        return true;
    }

    bool TryReadSafeRelativeSymlink(SafeFileHandle h,string symlinkPath,out string posixTarget){
        posixTarget="";
        const uint fsctlGetReparsePoint=0x000900A8u;
        const uint ioReparseTagSymlink=0xA000000Cu;
        const uint symlinkFlagRelative=1u;
        var buf=new byte[16384];
        if(!DeviceIoControl(h,fsctlGetReparsePoint,0,0,buf,(uint)buf.Length,out uint got,0)||got<20)return false;
        uint tag=BinaryPrimitives.ReadUInt32LittleEndian(buf);
        if(tag!=ioReparseTagSymlink)return false; // Rejects junctions (0xA0000003), mount points, Cloud Files, etc.
        ushort subOff=BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(8));
        ushort subLen=BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(10));
        uint flags=BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(16));
        if((flags&symlinkFlagRelative)==0)return false; // Rejects absolute host symlinks.
        int start=20+subOff;
        if(subLen==0||start+subLen>(int)got||(subLen&1)!=0)return false;
        string raw=Encoding.Unicode.GetString(buf,start,subLen);
        if(raw.StartsWith(@"\??\",StringComparison.Ordinal)||raw.StartsWith(@"\\",StringComparison.Ordinal))return false;
        string posix=raw.Replace('\\','/');
        string? parent=Path.GetDirectoryName(symlinkPath);
        if(string.IsNullOrEmpty(parent)||!ValidateRelativeSymlinkTarget(parent,posix,out _))return false;
        posixTarget=posix;
        return true;
    }

    bool TryIsSafeSymlinkPath(string path,out string posixTarget){
        posixTarget="";
        var h=OpenPath(path,0x80u,FileShare.ReadWrite|FileShare.Delete,0,3u,0x02200000u,0);
        if(h.IsInvalid){h.Dispose();return false;}
        using(h){
            if(!GetFileInformationByHandle(h,out var inf)||(inf.Attr&1024)==0||inf.Links!=1)return false;
            return TryReadSafeRelativeSymlink(h,path,out posixTarget);
        }
    }

    SafeFileHandle OpenChecked(string path,bool directory,FileShare sharing,uint access=128,bool create=false,bool allowSafeSymlink=false){
        // A metadata-only open need not participate in the Windows share-access check. Request
        // FILE_TRAVERSE for directory pins so their deny-write/delete sharing pins the namespace.
        bool needBackup=directory||allowSafeSymlink;
        var h=OpenPath(path,directory?access|0x20u:access,sharing,0,create?1u:3u,needBackup?0x02200000u:0x00200000u,0); // OPEN_REPARSE_POINT
        if(h.IsInvalid){var e=Marshal.GetLastWin32Error();h.Dispose();throw access==128?new P9Exception(e is 2 or 3?2:13):FileError(e);}
        if(!GetFileInformationByHandle(h,out var inf)){h.Dispose();throw new P9Exception(13);}
        if((inf.Attr&1024)!=0){
            if(allowSafeSymlink&&!directory&&inf.Links==1&&TryReadSafeRelativeSymlink(h,path,out _))return h;
            h.Dispose();throw new P9Exception(13);
        }
        if(((inf.Attr&16)!=0)!=directory||!directory&&inf.Links!=1){h.Dispose();throw new P9Exception(13);}
        return h;}
    SafeFileHandle Guard(string path,bool directory,bool allowSafeSymlink=false)=>pins.TryGetValue(path,out var h)?h:pins[path]=OpenChecked(path,directory,directory?FileShare.Read:FileShare.ReadWrite,allowSafeSymlink:allowSafeSymlink);
    void PinParents(){var parents=new Stack<string>();for(var d=Directory.GetParent(root);d!=null;d=d.Parent)parents.Push(d.FullName);
        while(parents.Count>0)Guard(parents.Pop(),true);}
    void ReleasePins(){foreach(var h in pins.Values)h.Dispose();pins.Clear();}
    internal NinePShare(string directory,bool writable){
        root=Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));this.writable=writable;
        try{
            PinParents();
            // Keep the granted object alive (its file ID cannot be recycled), but allow host renames
            // between requests. Never adopt a later occupant, not even on the first attach or Tversion.
            rootAnchor=OpenChecked(root,true,FileShare.ReadWrite|FileShare.Delete);
            grantedId=Identity(rootAnchor);
            const uint fileSupportsTransactions=0x00200000u;
            supportsTransactions=GetVolumeInformationByHandleW(rootAnchor,0,0,out _,out _,out uint fsFlags,0,0)&&(fsFlags&fileSupportsTransactions)!=0;
        }catch(P9Exception ex){rootAnchor?.Dispose();bindError=ex.Err;} // An unbindable root stays denied.
        finally{ReleasePins();}}
    void PinGrantedRoot(){Need(bindError==0,bindError);PinParents();
        // This is the ordinary no-write/no-delete pin. Keep it and the parents until all I/O is done.
        Need(Identity(Guard(root,true))==grantedId,116); /* ESTALE */ }
    static void Need(bool ok,int error){if(!ok)throw new P9Exception(error);}sealed class P9Exception(int error):Exception{internal int Err=error;}
    static bool IsRealDirectory(string path){
        try{var a=File.GetAttributes(path);return (a&FileAttributes.Directory)!=0&&(a&FileAttributes.ReparsePoint)==0;}
        catch{return false;}
    }
    string Safe(string path,bool allowLeafSymlink=false){string rel=Path.GetRelativePath(root,path);Need(!Path.IsPathRooted(rel)&&rel!=".."&&!rel.StartsWith(".."+Path.DirectorySeparatorChar,StringComparison.Ordinal),13);
        // Serve already pinned the verified root and its parents. Pin every remaining component.
        // Intermediate components must NEVER be symlinks; only the final leaf may be a checked relative symlink.
        string p=root;
        if(rel!="."){
            var segs=rel.Split(Path.DirectorySeparatorChar);
            for(int i=0;i<segs.Length;i++){
                p=Path.Combine(p,segs[i]);
                bool isLast=i==segs.Length-1;
                bool isDir=IsRealDirectory(p);
                Guard(p,isDir,allowSafeSymlink:isLast&&allowLeafSymlink&&!isDir);
            }
        }
        return path;}
    string Leaf(string parent,string name){if(name==".")return Safe(parent);if(name=="..")return Safe(parent==root?root:Path.GetDirectoryName(parent)!);
        Need(name.Length is >0 and <256&&!name.EndsWith('.')&&!name.EndsWith(' ')&&name.IndexOfAny(Path.GetInvalidFileNameChars())<0&&!name.Contains('/')&&!name.Contains('\\'),22);
        var stem=name.Split('.')[0].TrimEnd(' ').ToUpperInvariant();Need(stem is not ("CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$")&&!(stem.Length==4&&(stem.StartsWith("COM",StringComparison.Ordinal)||stem.StartsWith("LPT",StringComparison.Ordinal))&&(char.IsDigit(stem[3])||stem[3] is '¹' or '²' or '³')),13);
        return Path.Combine(Safe(parent),name);}
    ulong Id(string name){if(ids.TryGetValue(name,out var id)||pendingIds.TryGetValue(name,out id))return id;
        Need(ids.Count+pendingIds.Count<65536,28);return pendingIds[name]=nextQid+(ulong)pendingIds.Count;}
    // QID keys only, never paths used to open anything. Windows decides case sensitivity; use its
    // normalized spelling so aliases agree with readdir, without folding distinct host entries.
    static string QidKey(SafeFileHandle h){const uint volumeNameNone=4;var b=new StringBuilder(260);
        uint n=GetFinalPathNameByHandleW(h,b,(uint)b.Capacity,volumeNameNone);
        if(n>=b.Capacity){b.EnsureCapacity(checked((int)n));n=GetFinalPathNameByHandleW(h,b,(uint)b.Capacity,volumeNameNone);}
        Need(n>0&&n<b.Capacity,5);return b.ToString();}
    void Qid(BinaryWriter w,bool dir,string key){w.Write((byte)(dir?128:0));w.Write(0u);w.Write(Id(key));}
    void Qid(BinaryWriter w,string path,bool allowSafeSymlink=false){bool dir=IsRealDirectory(path);Qid(w,dir,QidKey(Guard(path,dir,allowSafeSymlink)));}
    static bool EntryExists(string path){
        using var h=OpenPath(path,0x80u,FileShare.ReadWrite|FileShare.Delete,0,3u,0x02200000u,0);
        return !h.IsInvalid;
    }
    string PrepareChild(BinaryWriter w,Fid parent,string name,uint mode,bool dir){
        Need(name is not ("." or ".."),22);uint kind=mode&~0xfffu;Need(kind==0||kind==(dir?0x4000u:0x8000u),22);
        string path=Leaf(parent.Name,name);Need(IsRealDirectory(parent.Name),20);Need(!EntryExists(path),17);
        // Reserve the reply QID before creation; the actual host create must still be exclusive.
        Qid(w,dir,Path.Join(QidKey(Guard(parent.Name,true)),name));return path;}
    Fid Get(uint id,bool forAccess=true,bool allowLeafSymlink=false){Need(fids.TryGetValue(id,out _),9);var f=fids[id];
        if(forAccess){Need(!f.Stale,116);if(f.Name!=root){string path=Safe(f.Name,allowLeafSymlink);bool isDir=IsRealDirectory(path);Need(Identity(Guard(path,isDir,allowLeafSymlink&&!isDir))==f.Bound,116);}}
        return f;}
    void CheckNewFid(uint id){Need(id!=uint.MaxValue,22);Need(fids.Count<1024&&!fids.ContainsKey(id),16);}
    string Str(BinaryReader r){int n=r.ReadUInt16();var b=r.ReadBytes(n);Need(b.Length==n,22);return utf.GetString(b);}
    void Str(BinaryWriter w,string s){var b=utf.GetBytes(s);Need(b.Length<=65535,22);w.Write((ushort)b.Length);w.Write(b);}
    byte[] Packet(byte type,ushort tag,Action<BinaryWriter> fill){using var ms=new MemoryStream();using var w=new BinaryWriter(ms);w.Write(0u);w.Write(type);w.Write(tag);fill(w);var b=ms.ToArray();Need(b.Length<=msize,90);BinaryPrimitives.WriteUInt32LittleEndian(b,(uint)b.Length);return b;}
    void ResetFids(){foreach(var f in fids.Values)f.File?.Dispose();fids.Clear();}
    public void Dispose(){lock(gate){if(disposed)return;disposed=true;try{ResetFids();}finally{rootAnchor?.Dispose();}}}
    const uint Create=0x40,Exclusive=0x80,Truncate=0x200,DirectoryOnly=0x10000;
    FileAccess OpenAccess(uint flags,bool create){
        uint mode=flags&3;Need(mode!=3,22);bool modify=create||mode!=0||(flags&(Truncate|Create))!=0;Need(!modify||writable,30);
        // NOCTTY, NONBLOCK, LARGEFILE, NOFOLLOW and CLOEXEC need no additional server action here.
        const uint supported=3|Create|Exclusive|Truncate|DirectoryOnly|0x100|0x800|0x8000|0x20000|0x80000;
        Need((flags&~supported)==0,95);Need((flags&Truncate)==0||mode!=0,22);
        Need(!create||(flags&DirectoryOnly)==0,22);Need(create||(flags&Exclusive)==0||(flags&Create)!=0,22);
        return mode==0?FileAccess.Read:mode==1?FileAccess.Write:FileAccess.ReadWrite;}
    void InstallFile(Fid f,string path,FileAccess access,bool create,bool truncate){
        uint nativeAccess=access==FileAccess.Read?0x80000000u:access==FileAccess.Write?0x40000000u:0xc0000000u;
        var next=OpenChecked(path,false,FileShare.ReadWrite,nativeAccess,create,allowSafeSymlink:false);
        // A failed open/check/truncate must not dispose the previous usable fid handle.
        DirectoryId bound;try{bound=Identity(next);Need(create||bound==f.Bound,116);if(truncate&&!create)RandomAccess.SetLength(next,0);}catch{next.Dispose();throw;}
        f.File?.Dispose();f.File=next;f.Access=access;f.Name=path;f.Bound=bound;}
    Action PrepareLength(uint fid,uint valid,ulong size){
        const uint length=8,mtime=32,ctime=64;
        Need(writable,30);Need((valid&length)!=0&&(valid&~(length|mtime|ctime))==0,95);Need(size<=long.MaxValue,27);
        var f=Get(fid);string path=Safe(f.Name);Need(!IsRealDirectory(path),21);
        Need(f.File==null||(f.Access&FileAccess.Write)!=0,9);
        // Don't replace the fid handle or trust its old access as authority to reopen. Check the
        // current ACL and the pinned, existing single-link file; only set EOF, never create it.
        return ()=>{using var h=OpenChecked(path,false,FileShare.ReadWrite,0x82);long eof=(long)size;
            Need(Identity(h)==f.Bound,116);
            if(!SetEndOfFileInfo(h,6,in eof,sizeof(long)))throw FileError(Marshal.GetLastWin32Error());};}

    // Enable SeCreateSymbolicLinkPrivilege in current token when granted via 1A setup-admin.
    [StructLayout(LayoutKind.Sequential)]struct LuidWin{internal uint Lo;internal int Hi;}
    [StructLayout(LayoutKind.Sequential)]struct TokPriv1{internal uint Count;internal LuidWin Luid;internal uint Attr;}
    [DllImport("kernel32",ExactSpelling=true)]static extern nint GetCurrentProcess();
    [DllImport("advapi32",SetLastError=true)]static extern bool OpenProcessToken(nint proc,uint access,out SafeAccessTokenHandle tok);
    [DllImport("advapi32",ExactSpelling=true,CharSet=CharSet.Unicode,SetLastError=true)]static extern bool LookupPrivilegeValueW(string? sys,string name,out LuidWin luid);
    [DllImport("advapi32",SetLastError=true)]static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle tok,bool disableAll,ref TokPriv1 state,int len,nint prev,nint retLen);
    static void TryEnableSymlinkPrivilege(){
        if(!OperatingSystem.IsWindows())return;
        if(!LookupPrivilegeValueW(null,"SeCreateSymbolicLinkPrivilege",out var luid))return;
        if(!OpenProcessToken(GetCurrentProcess(),0x28u,out var tok))return;
        using(tok){var tp=new TokPriv1{Count=1,Luid=luid,Attr=2u};AdjustTokenPrivileges(tok,false,ref tp,Marshal.SizeOf<TokPriv1>(),0,0);}
    }

    // NTFS uses KTM local filesystem transactions for compare-and-replace-by-ID rename.
    // ReFS (Dev Drive) does not support TxF/KTM; it uses checked NT FileRenameInformationEx
    // (class 65, POSIX replace semantics) with identical ACL/stream/link/identity verification.
    [DllImport("ktmw32",SetLastError=true)]static extern SafeFileHandle CreateTransaction(nint sa,nint uow,uint options,uint level,uint isolation,uint timeout,nint description);
    [DllImport("ktmw32",SetLastError=true)]static extern bool CommitTransaction(SafeFileHandle tx);
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true,CharSet=CharSet.Unicode)]static extern SafeFileHandle CreateFileTransactedW(string p,uint access,FileShare sharing,nint sa,uint creation,uint flags,nint template,SafeFileHandle tx,nint mini,nint extended);
    [StructLayout(LayoutKind.Sequential)]struct IoStatus{internal nint Status;internal nuint Information;}
    [DllImport("ntdll",ExactSpelling=true)]static extern int NtSetInformationFile(SafeFileHandle h,out IoStatus io,[In] byte[] info,uint length,int infoClass);
    [DllImport("ntdll",ExactSpelling=true)]static extern int RtlNtStatusToDosError(int status);
    [DllImport("kernel32",EntryPoint="SetFileInformationByHandle",SetLastError=true)]static extern bool SetDisposition(SafeFileHandle h,int infoClass,in byte delete,uint size);
    [DllImport("kernel32",EntryPoint="GetFileInformationByHandleEx",SetLastError=true)]static extern bool GetStreams(SafeFileHandle h,int infoClass,[Out] byte[] bytes,uint size);
    [DllImport("advapi32",SetLastError=true)]static extern bool GetKernelObjectSecurity(SafeFileHandle h,uint parts,[Out] byte[]? sd,uint size,out uint needed);
    static P9Exception RenameError(int e)=>e switch{1 or 50 or 6725 or 6801 or 6805 or 6834 or 6853=>new(95),17=>new(18),
        32 or 33 or 6800=>new(16),6807=>new(116),_=>FileError(e)};
    static void CheckRenameEntryHandle(SafeFileHandle h){
        if(!GetFileInformationByHandle(h,out var info))throw RenameError(Marshal.GetLastWin32Error());
        var attr=(FileAttributes)info.Attr;Need((attr&(FileAttributes.ReparsePoint|FileAttributes.ReadOnly))==0,13);
        Need((attr&FileAttributes.Directory)==0,21);Need(info.Links==1,13);
        Need((attr&~(FileAttributes.Normal|FileAttributes.Archive|FileAttributes.Temporary|FileAttributes.NotContentIndexed))==0,95);
        // Don't silently discard named streams (e.g. a Windows security zone marker).
        var stream=new byte[64];if(!GetStreams(h,7,stream,(uint)stream.Length)){int e=Marshal.GetLastWin32Error();if(e==38)return;throw e is 234 or 122?new P9Exception(95):RenameError(e);}
        Need(BinaryPrimitives.ReadUInt32LittleEndian(stream)==0&&BinaryPrimitives.ReadUInt32LittleEndian(stream.AsSpan(4))==14&&Encoding.Unicode.GetString(stream,24,14)=="::$DATA",95);
    }
    static SafeFileHandle? RenameEntry(string path,SafeFileHandle tx,bool optional=false){
        // Ask Windows for DELETE, READ_CONTROL, FILE_READ_ATTRIBUTES and FILE_WRITE_DATA. In
        // particular, delete-child rights on the parent do not substitute for a writable target.
        var h=CreateFileTransactedW(path,0x30082,FileShare.ReadWrite|FileShare.Delete,0,3,0x02200000,0,tx,0,0);
        if(h.IsInvalid){int e=Marshal.GetLastWin32Error();h.Dispose();if(optional&&e==2)return null;throw RenameError(e);}
        try{CheckRenameEntryHandle(h);return h;}catch{h.Dispose();throw;}}
    static SafeFileHandle? RenameEntryNoTx(string path,bool optional=false){
        var h=OpenPath(path,0x30082,FileShare.ReadWrite|FileShare.Delete,0,3,0x02200000,0);
        if(h.IsInvalid){int e=Marshal.GetLastWin32Error();h.Dispose();if(optional&&e==2)return null;throw RenameError(e);}
        try{CheckRenameEntryHandle(h);return h;}catch{h.Dispose();throw;}}
    static byte[] AccessPolicy(SafeFileHandle h){
        // Owner, group, DACL (including inheritance controls), integrity label, resource
        // attributes, central policy, trust label and access filters. Never rewrite an ACL.
        const uint parts=0x1f7;GetKernelObjectSecurity(h,parts,null,0,out uint n);Need(n>0&&n<=256*1024,13);
        var sd=new byte[n];Need(GetKernelObjectSecurity(h,parts,sd,n,out uint used)&&used==n,13);return sd;}
    static void RenameLeaf(SafeFileHandle source,SafeFileHandle? parent,string name){
        // Native FILE_RENAME_INFORMATION, no overwrite. With NULL + a single leaf NTFS uses the
        // source directory (unlike Win32, which can resolve a relative string against broker CWD).
        int rootOffset=IntPtr.Size,lengthOffset=2*IntPtr.Size,nameOffset=lengthOffset+4;
        byte[] info=new byte[nameOffset+2*name.Length+IntPtr.Size];nint handle=parent?.DangerousGetHandle()??0;
        MemoryMarshal.Write(info.AsSpan(rootOffset),in handle);int n=Encoding.Unicode.GetBytes(name,info.AsSpan(nameOffset));
        BinaryPrimitives.WriteInt32LittleEndian(info.AsSpan(lengthOffset),n);
        int status=NtSetInformationFile(source,out _,info,(uint)info.Length,10);GC.KeepAlive(parent);
        if(status!=0)throw RenameError(RtlNtStatusToDosError(status));}
    static void RenameLeafEx(SafeFileHandle source,SafeFileHandle? parent,string name,bool replaceIfExists){
        // Native FILE_RENAME_INFORMATION_EX (FileRenameInformationEx = 65): works atomically on ReFS Dev Drive.
        int rootOffset=IntPtr.Size,lengthOffset=2*IntPtr.Size,nameOffset=lengthOffset+4;
        byte[] info=new byte[nameOffset+2*name.Length+IntPtr.Size];nint handle=parent?.DangerousGetHandle()??0;
        uint flags=replaceIfExists?3u:0u; // FILE_RENAME_FLAG_REPLACE_IF_EXISTS (1) | FILE_RENAME_FLAG_POSIX_SEMANTICS (2)
        BinaryPrimitives.WriteUInt32LittleEndian(info.AsSpan(0),flags);
        MemoryMarshal.Write(info.AsSpan(rootOffset),in handle);int n=Encoding.Unicode.GetBytes(name,info.AsSpan(nameOffset));
        BinaryPrimitives.WriteInt32LittleEndian(info.AsSpan(lengthOffset),n);
        int status=NtSetInformationFile(source,out _,info,(uint)info.Length,65);
        if(status!=0&&replaceIfExists){
            // Fallback to REPLACE_IF_EXISTS without POSIX flag if the filesystem rejects POSIX_SEMANTICS.
            BinaryPrimitives.WriteUInt32LittleEndian(info.AsSpan(0),1u);
            status=NtSetInformationFile(source,out _,info,(uint)info.Length,65);
        }
        GC.KeepAlive(parent);
        if(status!=0)throw RenameError(RtlNtStatusToDosError(status));}
    void StageMove(SafeFileHandle tx,SafeFileHandle source,Fid from,Fid to,string leaf){
        if(from.Bound==to.Bound){RenameLeaf(source,null,leaf);return;}
        // NT checks FILE_ADD_FILE on a cross-directory target. Bind the transacted directory
        // while fully pinned; it never shares DELETE. The only operation between strict pins is
        // one HANDLE-relative leaf rename in the private view. Revalidate before publication.
        using var parent=CreateFileTransactedW(to.Name,0xa0,FileShare.ReadWrite,0,3,0x02200000,0,tx,0,0);
        if(parent.IsInvalid)throw RenameError(Marshal.GetLastWin32Error());
        Need(GetFileInformationByHandle(parent,out var info)&&(info.Attr&(16|1024))==16&&Identity(parent)==to.Bound,116);
        var strong=pins[to.Name];pins.Remove(to.Name);strong.Dispose();
        try{RenameLeaf(source,parent,leaf);}finally{Need(Identity(Guard(to.Name,true))==to.Bound,116);}}
    void MoveNoTx(SafeFileHandle source,Fid from,Fid to,string leaf,bool replaceIfExists){
        if(from.Bound==to.Bound){RenameLeafEx(source,null,leaf,replaceIfExists);return;}
        using var parent=OpenPath(to.Name,0xa0,FileShare.ReadWrite,0,3,0x02200000,0);
        if(parent.IsInvalid)throw RenameError(Marshal.GetLastWin32Error());
        Need(GetFileInformationByHandle(parent,out var info)&&(info.Attr&(16|1024))==16&&Identity(parent)==to.Bound,116);
        var strong=pins[to.Name];pins.Remove(to.Name);strong.Dispose();
        try{RenameLeafEx(source,parent,leaf,replaceIfExists);}finally{Need(Identity(Guard(to.Name,true))==to.Bound,116);}}
    Action? StageRename(SafeFileHandle tx,Fid oldDir,string from,Fid newDir,string to,string newKey){
        using var source=RenameEntry(from,tx)!;var moved=Identity(source);string oldKey=QidKey(source);byte[] policy=AccessPolicy(source);
        DirectoryId? replaced=null;
        using(var target=RenameEntry(to,tx,true)){
            if(target!=null){replaced=Identity(target);if(replaced==moved)return null; // same entry, including a case alias: no spelling change
                Need(policy.AsSpan().SequenceEqual(AccessPolicy(target)),13);newKey=QidKey(target);
                to=Path.Join(Path.GetDirectoryName(to)!,Path.GetFileName(newKey)); // preserve existing host spelling
                byte delete=1;if(!SetDisposition(target,4,in delete,1))throw RenameError(Marshal.GetLastWin32Error());}}
        StageMove(tx,source,oldDir,newDir,Path.GetFileName(to));
        using var placed=RenameEntry(to,tx)!;Need(Identity(placed)==moved,116);Need(policy.AsSpan().SequenceEqual(AccessPolicy(placed)),13);
        // Stage has not published anything yet. Only update the session after NTFS commits.
        return ()=>{ids.Remove(newKey);if(ids.Remove(oldKey,out ulong qid))ids[newKey]=qid;
            foreach(var f in fids.Values){if(f.Bound==moved)f.Name=to;else if(f.Bound==replaced)f.Stale=true;}};}
    void RenameNoTx(Fid oldDir,string from,Fid newDir,string to,string newKey){
        using var source=RenameEntryNoTx(from)!;var moved=Identity(source);string oldKey=QidKey(source);byte[] policy=AccessPolicy(source);
        DirectoryId? replaced=null;bool hasTarget=false;
        using(var target=RenameEntryNoTx(to,true)){
            if(target!=null){replaced=Identity(target);if(replaced==moved)return;
                Need(policy.AsSpan().SequenceEqual(AccessPolicy(target)),13);newKey=QidKey(target);
                to=Path.Join(Path.GetDirectoryName(to)!,Path.GetFileName(newKey));hasTarget=true;}}
        MoveNoTx(source,oldDir,newDir,Path.GetFileName(to),hasTarget);
        using var placed=RenameEntryNoTx(to)!;Need(Identity(placed)==moved,116);Need(policy.AsSpan().SequenceEqual(AccessPolicy(placed)),13);
        ids.Remove(newKey);if(ids.Remove(oldKey,out ulong qid))ids[newKey]=qid;
        foreach(var f in fids.Values){if(f.Bound==moved)f.Name=to;else if(f.Bound==replaced)f.Stale=true;}}
    void Rename(Fid oldDir,string from,Fid newDir,string to,string newKey){
        if(!supportsTransactions){RenameNoTx(oldDir,from,newDir,to,newKey);return;}
        using var tx=CreateTransaction(0,0,0,0,0,0,0);if(tx.IsInvalid)throw RenameError(Marshal.GetLastWin32Error());
        var publish=StageRename(tx,oldDir,from,newDir,to,newKey);if(publish==null)return;
        if(!CommitTransaction(tx))throw RenameError(Marshal.GetLastWin32Error());publish();} // closing the last uncommitted transaction handle rolls back
    public byte[] Serve(byte[] p){lock(gate)return ServeLocked(p);}
    byte[] ServeLocked(byte[] p){ushort tag=p.Length>=7?BinaryPrimitives.ReadUInt16LittleEndian(p.AsSpan(5)):(ushort)0xffff;
        try{Need(!disposed,13);Need(p.Length>=7&&p.Length<=msize&&BinaryPrimitives.ReadUInt32LittleEndian(p)==p.Length,22);using var input=new MemoryStream(p,7,p.Length-7,false);using var r=new BinaryReader(input);byte type=p[4];
            // No handler touches host data or live fids while decoding. Build and bound the entire
            // success reply (including QID reservations) before invoking its one state change.
            byte[] Reply(Func<BinaryWriter,Action?> prepare){
                Need(input.Position==input.Length,22);
                if(type is not (100 or 108 or 120))PinGrantedRoot();
                Action? apply=null;var reply=Packet((byte)(type+1),tag,w=>apply=prepare(w));
                apply?.Invoke();foreach(var pair in pendingIds)ids.Add(pair.Key,pair.Value);nextQid+=(ulong)pendingIds.Count;return reply;}
            switch(type){
            case 100:{uint req=r.ReadUInt32();string version=Str(r);
                return Reply(w=>{Need(req>=256,22);uint size=Math.Min(req,MaxMsize);w.Write(size);Str(w,version=="9P2000.L"?version:"unknown");
                    return ()=>{ResetFids();msize=size;};});}
            case 104:{uint fid=r.ReadUInt32(),afid=r.ReadUInt32();Str(r);Str(r);r.ReadUInt32();
                return Reply(w=>{Need(afid==uint.MaxValue,13);CheckNewFid(fid);Qid(w,root);return ()=>fids.Add(fid,new(root,grantedId));});}
            case 108:r.ReadUInt16();return Reply(_=>null);
            case 110:{uint id=r.ReadUInt32(),nid=r.ReadUInt32();int n=r.ReadUInt16();Need(n<=16,22);
                var names=new string[n];for(int i=0;i<n;i++)names[i]=Str(r);
                return Reply(w=>{var f=Get(id,allowLeafSymlink:n==0);string path=Safe(f.Name,allowLeafSymlink:n==0);List<string> walked=[];
                    for(int i=0;i<names.Length;i++){
                        string v=Leaf(path,names[i]);
                        if(!EntryExists(v)){Need(walked.Count>0,2);break;}
                        bool isLast=i==names.Length-1;
                        path=Safe(v,allowLeafSymlink:isLast);
                        walked.Add(path);
                    }
                    bool full=n==walked.Count;if(full){if(id!=nid)CheckNewFid(nid);else Need(f.File==null,16);}
                    w.Write((ushort)walked.Count);foreach(string s in walked)Qid(w,s,allowSafeSymlink:true);
                    if(!full)return null;bool isDir=IsRealDirectory(path);var bound=Identity(Guard(path,isDir,allowSafeSymlink:!isDir));return id==nid?()=>{f.Name=path;f.Bound=bound;}:()=>fids.Add(nid,new(path,bound));});}
            case 16:{uint dfid=r.ReadUInt32();string name=Str(r);string symtgt=Str(r);r.ReadUInt32(); // Tsymlink: dfid name symtgt gid
                return Reply(w=>{Need(writable,30);var parent=Get(dfid);Need(IsRealDirectory(parent.Name),20);
                    Need(name is not ("." or ".."),22);
                    string path=Leaf(parent.Name,name);Need(!EntryExists(path),17);
                    Need(ValidateRelativeSymlinkTarget(parent.Name,symtgt,out string resolvedHost),13);
                    Qid(w,false,Path.Join(QidKey(Guard(parent.Name,true)),name));
                    string winTarget=symtgt.Replace('/','\\');
                    uint symFlags=0x2u /* SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE */ | (IsRealDirectory(resolvedHost)?0x1u:0u);
                    return ()=>{TryEnableSymlinkPrivilege();if(!CreateSymbolicLinkW(path,winTarget,symFlags))throw FileError(Marshal.GetLastWin32Error());};});}
            case 22:{uint fid=r.ReadUInt32(); // Treadlink
                return Reply(w=>{var f=Get(fid,allowLeafSymlink:true);string path=Safe(f.Name,allowLeafSymlink:true);
                    Need(TryIsSafeSymlinkPath(path,out string target),22);
                    Str(w,target);return null;});}
            case 24:{uint fid=r.ReadUInt32();r.ReadUInt64();return Reply(w=>{
                var path=Safe(Get(fid,allowLeafSymlink:true).Name,allowLeafSymlink:true);
                bool isLink=TryIsSafeSymlinkPath(path,out string symTarget);
                bool dir=!isLink&&IsRealDirectory(path);
                FileSystemInfo info=dir?(FileSystemInfo)new DirectoryInfo(path):new FileInfo(path);
                ulong size=isLink?(ulong)utf.GetByteCount(symTarget):dir?0:(ulong)((FileInfo)info).Length;
                uint mode=isLink?0xA1FFu:(uint)((dir?0x4000:0x8000)|(dir?0x1ed:writable?0x1a4:0x124));
                w.Write(0x7ffUL);Qid(w,path,allowSafeSymlink:isLink);w.Write(mode);w.Write(0u);w.Write(0u);w.Write(1UL);w.Write(0UL);w.Write(size);w.Write(4096UL);w.Write((size+511)/512);
                foreach(var t in new[]{info.LastAccessTimeUtc,info.LastWriteTimeUtc,info.LastWriteTimeUtc,info.CreationTimeUtc}){w.Write((ulong)Math.Max(0,new DateTimeOffset(t).ToUnixTimeSeconds()));w.Write(0UL);}w.Write(0UL);w.Write(0UL);return null;});}
            case 26:{uint fid=r.ReadUInt32(),valid=r.ReadUInt32();r.ReadUInt32();r.ReadUInt32();r.ReadUInt32(); // mode, uid, gid
                ulong size=r.ReadUInt64();r.ReadUInt64();r.ReadUInt64();r.ReadUInt64();r.ReadUInt64(); // atime and mtime (sec, nsec)
                return Reply(_=>PrepareLength(fid,valid,size));}
            case 12:{uint fid=r.ReadUInt32(),flags=r.ReadUInt32();return Reply(w=>{
                var f=Get(fid);var access=OpenAccess(flags,false);var path=Safe(f.Name);bool dir=IsRealDirectory(path);
                Need((flags&(Create|Exclusive))!=(Create|Exclusive),17);Need(dir||(flags&DirectoryOnly)==0,20);Need(!dir||access==FileAccess.Read,21);
                Qid(w,path);w.Write(msize-24);return dir?null:()=>InstallFile(f,path,access,false,(flags&Truncate)!=0);});}
            case 14:{uint fid=r.ReadUInt32();string name=Str(r);uint flags=r.ReadUInt32(),mode=r.ReadUInt32();r.ReadUInt32();
                return Reply(w=>{var access=OpenAccess(flags,true);var f=Get(fid);string path=PrepareChild(w,f,name,mode,false);
                    w.Write(msize-24);return ()=>InstallFile(f,path,access,true,false);});}
            case 116:case 118:{uint fid=r.ReadUInt32();ulong off=r.ReadUInt64();uint n=r.ReadUInt32();Need(n<=msize-24&&off<=(ulong)long.MaxValue-n,22);
                byte[]? data=type==118?r.ReadBytes((int)n):null;Need(data==null||data.Length==n,22);
                return Reply(w=>{var f=Get(fid);var file=f.File;Need(type!=118||writable,30);Need(file!=null&&(f.Access&(type==118?FileAccess.Write:FileAccess.Read))!=0,9);
                    if(data!=null){w.Write(n);return ()=>RandomAccess.Write(file!,data,(long)off);}
                    var bytes=new byte[n];int got=RandomAccess.Read(file!,bytes,(long)off);w.Write((uint)got);w.Write(bytes,0,got);return null;});}
            case 40:{uint fid=r.ReadUInt32();ulong off=r.ReadUInt64();uint lim=Math.Min(r.ReadUInt32(),msize-24);return Reply(w=>{
                var dir=Safe(Get(fid).Name);Need(IsRealDirectory(dir),20);string key=QidKey(Guard(dir,true));using var ms=new MemoryStream();using var records=new BinaryWriter(ms);ulong index=0;
                foreach(string file in Directory.EnumerateFileSystemEntries(dir).Take(65537)){Need(index<65536,28);var attr=File.GetAttributes(file);
                    bool isLink=false;
                    if((attr&FileAttributes.ReparsePoint)!=0){if(!TryIsSafeSymlinkPath(file,out _))continue;isLink=true;}
                    if(index++<off)continue;
                    bool isDir=!isLink&&(attr&FileAttributes.Directory)!=0;string name=Path.GetFileName(file);
                    if(ms.Length+24+utf.GetByteCount(name)>lim)break;
                    Qid(records,isDir,Path.Join(key,name));records.Write(index);records.Write((byte)(isLink?10:isDir?4:8));Str(records,name);}
                w.Write((uint)ms.Length);w.Write(ms.ToArray());return null;});}
            case 8:{uint fid=r.ReadUInt32();return Reply(w=>{Safe(Get(fid).Name);var disk=new DriveInfo(Path.GetPathRoot(root)!);w.Write(0x1021997u);w.Write(4096u);w.Write((ulong)disk.TotalSize/4096);w.Write((ulong)disk.AvailableFreeSpace/4096);w.Write((ulong)disk.AvailableFreeSpace/4096);w.Write(0UL);w.Write(0UL);w.Write(0UL);w.Write(255u);return null;});}
            case 50:{uint fid=r.ReadUInt32(),dataOnly=r.ReadUInt32();return Reply(_=>{Need(dataOnly<=1,22);var f=Get(fid);
                if(f.File==null){Need(IsRealDirectory(Safe(f.Name)),9);return null;}
                return (f.Access&FileAccess.Write)==0?null:()=>RandomAccess.FlushToDisk(f.File);});}
            case 72:{uint fid=r.ReadUInt32();string name=Str(r);uint mode=r.ReadUInt32();r.ReadUInt32(); // inherited ACL; gid is not applied
                return Reply(w=>{Need(writable,30);string path=PrepareChild(w,Get(fid),name,mode,true);
                    return ()=>{if(!CreateDirectoryW(path,0))throw FileError(Marshal.GetLastWin32Error());};});}
            case 74:{uint oldDir=r.ReadUInt32();string oldName=Str(r);uint newDir=r.ReadUInt32();string newName=Str(r);
                return Reply(_=>{Need(writable,30);Need(oldName is not ("." or "..")&&newName is not ("." or ".."),22);
                    var a=Get(oldDir);var b=Get(newDir);Need(IsRealDirectory(a.Name)&&IsRealDirectory(b.Name),20);
                    string from=Leaf(a.Name,oldName),to=Leaf(b.Name,newName);Need(a.Bound.Volume==b.Bound.Volume,18);
                    string key=Path.Join(QidKey(Guard(b.Name,true)),newName);return ()=>Rename(a,from,b,to,key);});}
            case 76:{uint dfid=r.ReadUInt32();string name=Str(r);uint flags=r.ReadUInt32(); // Tunlinkat (AT_REMOVEDIR = 0x200)
                return Reply(w=>{Need(writable,30);Need(name is not ("." or "..")&&(flags&~0x200u)==0,22);
                    var parent=Get(dfid);Need(IsRealDirectory(parent.Name),20);
                    string target=Leaf(parent.Name,name);Need(EntryExists(target),2);
                    bool removeDir=(flags&0x200u)!=0;
                    bool isLink=TryIsSafeSymlinkPath(target,out _);
                    bool isDir=!isLink&&IsRealDirectory(target);
                    if(removeDir)Need(isDir,20);
                    else Need(!isDir,21);
                    using var h=OpenChecked(target,isDir,FileShare.ReadWrite|FileShare.Delete,0x10080u /* DELETE | FILE_READ_ATTRIBUTES */,false,allowSafeSymlink:isLink);
                    Need(GetFileInformationByHandle(h,out var info)&&(info.Attr&(uint)FileAttributes.ReadOnly)==0,13);
                    var removedId=Identity(h);string removedKey=QidKey(h);
                    bool isDirSymlink=isLink&&(info.Attr&(uint)FileAttributes.Directory)!=0;
                    return ()=>{
                        bool ok=(isDir||isDirSymlink)?RemoveDirectoryW(target):DeleteFileW(target);
                        if(!ok)throw FileError(Marshal.GetLastWin32Error());
                        ids.Remove(removedKey);
                        foreach(var f in fids.Values)if(f.Bound==removedId)f.Stale=true;
                    };});}
            case 120:{uint id=r.ReadUInt32();return Reply(_=>{var f=Get(id,false);return ()=>{f.File?.Dispose();fids.Remove(id);};});}
            default:throw new P9Exception(95);}
        }catch(Exception ex)when(ex is P9Exception or IOException or ArgumentException or UnauthorizedAccessException or NotSupportedException){
            int errno=ex switch{P9Exception x=>x.Err,FileNotFoundException or DirectoryNotFoundException=>2,UnauthorizedAccessException=>13,EndOfStreamException or DecoderFallbackException=>22,NotSupportedException=>95,_=>5};return Packet(7,tag,w=>w.Write((uint)errno));}
        finally{pendingIds.Clear();ReleasePins();}
    }
}
