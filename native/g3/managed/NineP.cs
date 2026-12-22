// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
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
    sealed class Fid(string name,DirectoryId bound){internal string Name=name;internal DirectoryId Bound=bound;internal bool Stale;internal SafeFileHandle? File;internal FileAccess Access;internal string? FileVolRelPath;internal byte[]? FileVolRelPathRaw;}
    // Optional lightweight per-op telemetry (opt-in via CHRIX_9P_STATS=1 or the test constructor).
    // Order is fixed: open, stat, read, write, rename, fsync. bytes = I/O data moved for read/write,
    // request payload length (frame minus the 7-byte 9P header) for metadata ops.
    internal sealed class NinePStats{internal static readonly string[] Names=["open","stat","read","write","rename","fsync"];internal readonly long[] Count=new long[6],Bytes=new long[6],Ticks=new long[6];}
    sealed class PinEntry(SafeFileHandle handle,FileInfoWin info,bool isSymlink,string? symTarget){internal readonly SafeFileHandle Handle=handle;internal readonly FileInfoWin Info=info;internal readonly bool IsSymlink=isSymlink;internal readonly string? SymTarget=symTarget;internal bool IsDir=>!IsSymlink&&(Info.Attr&16u)!=0;internal string? CachedKey;}
    const int MaxFids=1024,MaxQids=65536;
    Dictionary<uint,Fid> fids=[];Dictionary<string,ulong> ids=new(StringComparer.Ordinal);
    readonly Dictionary<string,ulong> pendingIds=new(StringComparer.Ordinal);
    ulong nextQid=1; // removing a path after rename must never recycle a still-observable QID
    readonly string root;bool writable;readonly UTF8Encoding utf=new(false,true);uint msize=65536;
    bool liveRestoreAvailable=true,liveVersionCompatible=true;
    // Largest msize the server will negotiate. Linux clamps its request to the virtio transport maximum
    // (~500 KB with 128-entry queues) and the RPC frame limit is 2 MiB, so a 1 MiB cap leaves headroom
    // for Twrite/Rread headers on both sides. Kernels >= 5.15 ask for 128 KiB unless mounted with msize=.
    internal const uint MaxMsize=1024*1024;
    readonly object gate=new();readonly SafeFileHandle? rootAnchor;readonly DirectoryId grantedId;readonly string rootVolRelPath="";readonly byte[] rootVolRelPathRaw=[];readonly int bindError;readonly bool supportsTransactions;bool disposed;
    readonly NinePStats? stats;internal long IdentityQueries;
    readonly Dictionary<string,PinEntry> pins=new(StringComparer.Ordinal);
    readonly List<SafeFileHandle> extraHandles=[];
    byte[] queryBuf=new byte[2048],nameBuf=new byte[1024];byte[]? dirEnumBuf;
    [DllImport("kernel32",EntryPoint="CreateFileW",SetLastError=true,CharSet=CharSet.Unicode)]static extern SafeFileHandle OpenPath(string name,uint access,FileShare share,nint sa,uint creation,uint flags,nint template);
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true,CharSet=CharSet.Unicode)]static extern bool CreateSymbolicLinkW(string symlinkFileName,string targetFileName,uint flags);
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true,CharSet=CharSet.Unicode)]static extern bool GetVolumeInformationByHandleW(SafeFileHandle h,nint volName,uint volSize,out uint serial,out uint maxComp,out uint fsFlags,nint fsName,uint fsSize);
    [DllImport("kernel32",ExactSpelling=true,SetLastError=true)]static extern bool DeviceIoControl(SafeFileHandle h,uint ioControlCode,nint inBuf,uint inSize,[Out] byte[] outBuf,uint outSize,out uint bytesReturned,nint overlapped);
    [StructLayout(LayoutKind.Sequential)]struct FileInfoWin{internal uint Attr;internal System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;internal uint Volume,High,Low,Links,IdH,IdL;}
    [StructLayout(LayoutKind.Sequential)]struct FileStandardInfoWin{internal long AllocationSize,EndOfFile;internal uint NumberOfLinks;internal byte DeletePending,Directory;}
    [StructLayout(LayoutKind.Sequential)]struct UnicodeString{internal ushort Length,MaximumLength;internal nint Buffer;}
    [StructLayout(LayoutKind.Sequential)]struct ObjectAttributes{internal int Length;internal nint RootDirectory,ObjectName;internal uint Attributes;internal nint SecurityDescriptor,SecurityQualityOfService;}
    [DllImport("kernel32",SetLastError=true)]static extern bool GetFileInformationByHandle(SafeFileHandle f,out FileInfoWin info);
    [StructLayout(LayoutKind.Sequential)]readonly record struct DirectoryId(ulong Volume,ulong Low,ulong High);
    [DllImport("kernel32",SetLastError=true)]static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int infoClass,out DirectoryId id,uint size);
    [DllImport("kernel32",EntryPoint="GetFileInformationByHandleEx",SetLastError=true)]static extern bool GetFileStandardInfoByHandle(SafeFileHandle h,int infoClass,out FileStandardInfoWin info,uint size);
    [DllImport("kernel32",EntryPoint="SetFileInformationByHandle",SetLastError=true)]static extern bool SetEndOfFileInfo(SafeFileHandle h,int infoClass,in long length,uint size);
    [DllImport("ntdll",ExactSpelling=true)]static extern int NtCreateFile(out SafeFileHandle handle,uint access,ref ObjectAttributes oa,out IoStatus iosb,nint allocSize,uint fileAttrs,uint shareAccess,uint createDisposition,uint createOptions,nint eaBuf,uint eaLen);
    [DllImport("ntdll",ExactSpelling=true)]static extern int NtQueryInformationFile(SafeFileHandle h,out IoStatus io,[Out] byte[] buf,uint len,int infoClass);
    [DllImport("ntdll",ExactSpelling=true)]static extern int NtQueryDirectoryFile(SafeFileHandle h,nint ev,nint apc,nint apcCtx,out IoStatus io,[Out] byte[] buf,uint len,int infoClass,byte returnSingle,nint fileName,byte restartScan);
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

    int TryNtOpenRelative(SafeFileHandle parent,string leaf,uint access,FileShare sharing,uint disposition,uint options,uint fileAttrs,out SafeFileHandle handle){
        int byteLen=leaf.Length==0?0:Encoding.Unicode.GetByteCount(leaf);
        if(byteLen>nameBuf.Length)nameBuf=new byte[Math.Max(byteLen,nameBuf.Length*2)];
        if(byteLen>0)Encoding.Unicode.GetBytes(leaf,nameBuf);
        var bufPin=byteLen>0?GCHandle.Alloc(nameBuf,GCHandleType.Pinned):default;
        try{
            var us=new UnicodeString{Length=(ushort)byteLen,MaximumLength=(ushort)byteLen,Buffer=byteLen>0?bufPin.AddrOfPinnedObject():0};
            var usPin=GCHandle.Alloc(us,GCHandleType.Pinned);
            try{
                var oa=new ObjectAttributes{Length=Marshal.SizeOf<ObjectAttributes>(),RootDirectory=parent.DangerousGetHandle(),ObjectName=usPin.AddrOfPinnedObject(),Attributes=0x40u /* OBJ_CASE_INSENSITIVE */};
                int st=NtCreateFile(out handle,access,ref oa,out _,0,fileAttrs,(uint)sharing,disposition,options,0,0);
                GC.KeepAlive(parent);
                if(st<0)handle.Dispose();
                return st;
            }finally{usPin.Free();}
        }finally{if(bufPin.IsAllocated)bufPin.Free();}
    }

    SafeFileHandle OpenChecked(string path,bool directory,FileShare sharing,uint access=128,bool create=false,bool allowSafeSymlink=false){
        // Used only during constructor binding and legacy KTM rename parent pinning.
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

    PinEntry GuardLegacy(string path,bool directory,bool allowSafeSymlink=false){
        if(pins.TryGetValue(path,out var existing))return existing;
        var h=OpenChecked(path,directory,directory?FileShare.Read:FileShare.ReadWrite,allowSafeSymlink:allowSafeSymlink);
        if(!GetFileInformationByHandle(h,out var inf)){h.Dispose();throw new P9Exception(13);}
        return pins[path]=new(h,inf,(inf.Attr&1024)!=0,null);
    }
    void PinParents(){var parents=new Stack<string>();for(var d=Directory.GetParent(root);d!=null;d=d.Parent)parents.Push(d.FullName);
        while(parents.Count>0)GuardLegacy(parents.Pop(),true);}
    void ReleasePins(){
        foreach(var e in pins.Values)e.Handle.Dispose();pins.Clear();
        foreach(var h in extraHandles)h.Dispose();extraHandles.Clear();
    }
    internal NinePShare(string directory,bool writable):this(directory,writable,Environment.GetEnvironmentVariable("CHRIX_9P_STATS")=="1"){}
    internal NinePShare(string directory,bool writable,bool collectStats){
        stats=collectStats?new NinePStats():null;
        root=Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));this.writable=writable;
        try{
            PinParents();
            // Keep the granted object alive (its file ID cannot be recycled), but allow host renames
            // between requests. Never adopt a later occupant, not even on the first attach or Tversion.
            rootAnchor=OpenChecked(root,true,FileShare.ReadWrite|FileShare.Delete);
            grantedId=Identity(rootAnchor);
            string key=QidKey(rootAnchor,out var keyRaw);rootVolRelPath=key;rootVolRelPathRaw=keyRaw;
            const uint fileSupportsTransactions=0x00200000u;
            supportsTransactions=GetVolumeInformationByHandleW(rootAnchor,0,0,out _,out _,out uint fsFlags,0,0)&&(fsFlags&fileSupportsTransactions)!=0;
        }catch(P9Exception ex){rootAnchor?.Dispose();rootAnchor=null;bindError=ex.Err;} // An unbindable root stays denied.
        finally{ReleasePins();}}
    // Fast per-request root verification (~5 us, zero CreateFileW): FileNameInformation on the
    // pinned rootAnchor changes immediately if the share root or ANY ancestor directory is renamed,
    // and FileStandardInfo catches POSIX-pending deletion. Combined with handle-relative NtCreateFile
    // starting from rootAnchor, no child lookup ever traverses ancestor paths above root.
    void VerifyRootAnchor(){
        Need(bindError==0&&rootAnchor!=null,bindError==0?13:bindError);
        if(!writable){
            // Read-only fast path: one handle-relative FileAllInformation query replaces separate
            // name + standard queries. Same checks and same freshness; nothing cached across requests.
            var info=QueryAllInfo(rootAnchor!);
            Need(NameMatches(info,rootVolRelPathRaw),116); /* ESTALE */
            Need(!info.DeletePending&&info.Directory,116);
            return;
        }
        Need(string.Equals(QidKey(rootAnchor!),rootVolRelPath,StringComparison.Ordinal),116); /* ESTALE */
        Need(GetFileStandardInfoByHandle(rootAnchor!,1,out var std,(uint)Marshal.SizeOf<FileStandardInfoWin>())&&std.DeletePending==0&&std.Directory!=0,116);
    }
    void PinGrantedRootLegacy(){Need(bindError==0,bindError);PinParents();
        // Full ancestor + strong root pin retained for path-based Win32 mutations (Trenameat KTM TxF, Tsymlink).
        Need(Identity(GuardLegacy(root,true).Handle)==grantedId,116); /* ESTALE */ }
    static void Need(bool ok,int error){if(!ok)throw new P9Exception(error);}sealed class P9Exception(int error):Exception{internal int Err=error;}
    static long FtRaw(System.Runtime.InteropServices.ComTypes.FILETIME ft)=>((long)ft.dwHighDateTime<<32)|(uint)ft.dwLowDateTime;
    static ulong FileTimeToUnixSec(long raw){
        if(raw<=0)return 0;
        long sec=(raw-116444736000000000L)/10000000L;
        return sec>0?(ulong)sec:0UL;
    }
    static ulong FileTimeToUnixSec(System.Runtime.InteropServices.ComTypes.FILETIME ft)=>FileTimeToUnixSec(FtRaw(ft));
    PinEntry? TryOpenRelativePin(SafeFileHandle parent,string fullPath,string segment,bool mustBeDir,bool allowSafeSymlink,bool missingReturnsNull){
        if(pins.TryGetValue(fullPath,out var existing)){
            if(existing.IsSymlink&&!allowSafeSymlink)throw new P9Exception(13);
            if(mustBeDir&&!existing.IsDir)throw new P9Exception(20);
            return existing;
        }
        uint acc=mustBeDir?0xA0u:0x80u;
        FileShare sh=mustBeDir?FileShare.Read:FileShare.ReadWrite;
        int st=TryNtOpenRelative(parent,segment,acc,sh,1u /* FILE_OPEN */,0x00204000u /* BACKUP | OPEN_REPARSE_POINT */,0,out var h);
        if(st<0){
            int dos=RtlNtStatusToDosError(st);
            if(missingReturnsNull&&(dos is 2 or 3 or 267))return null;
            if(mustBeDir&&dos==267)throw new P9Exception(20);
            throw new P9Exception(dos is 2 or 3?2:13);
        }
        string? cachedKey=null;
        FileInfoWin inf;
        if(!writable){
            // Read-only metadata fast path: the live handle yields basic/standard info and its
            // volume-relative name in one query, avoiding a second QidKey query for the same pin.
            try{
                var info=QueryAllInfo(h);
                Need(info.NameLength>0,5);
                cachedKey=Encoding.Unicode.GetString(queryBuf,100,info.NameLength);
                inf=new FileInfoWin{Attr=info.Attr,Created=ToFileTime(info.Created),Accessed=ToFileTime(info.Accessed),Written=ToFileTime(info.Written),High=(uint)((ulong)info.EndOfFile>>32),Low=(uint)info.EndOfFile,Links=info.Links};
            }catch{h.Dispose();throw;}
        }else if(!GetFileInformationByHandle(h,out inf)){h.Dispose();throw new P9Exception(13);}
        if((inf.Attr&1024u)!=0){
            if(allowSafeSymlink&&!mustBeDir&&inf.Links==1&&TryReadSafeRelativeSymlink(h,fullPath,out string symTarget))
                return pins[fullPath]=new(h,inf,true,symTarget){CachedKey=cachedKey};
            h.Dispose();throw new P9Exception(13);
        }
        bool isDir=(inf.Attr&16u)!=0;
        if(mustBeDir&&!isDir){h.Dispose();throw new P9Exception(20);}
        if(!isDir&&inf.Links!=1){h.Dispose();throw new P9Exception(13);}
        return pins[fullPath]=new(h,inf,false,null){CachedKey=cachedKey};
    }
    PinEntry ResolvePin(string path,bool requireDir=false,bool allowLeafSymlink=false){
        if(path==root){
            if(pins.TryGetValue(root,out var rp))return rp;
            Need(GetFileInformationByHandle(rootAnchor!,out var rinf),13);
            return new(rootAnchor!,rinf,false,null){CachedKey=rootVolRelPath};
        }
        string rel=Path.GetRelativePath(root,path);
        Need(!Path.IsPathRooted(rel)&&rel!=".."&&!rel.StartsWith(".."+Path.DirectorySeparatorChar,StringComparison.Ordinal),13);
        // Walk component-by-component strictly relative to rootAnchor (never traversing host ancestors).
        // Intermediate components must NEVER be symlinks; only the final leaf may be a checked relative symlink.
        SafeFileHandle curParent=rootAnchor!;
        string curPath=root;
        PinEntry? cur=null;
        var segs=rel.Split(Path.DirectorySeparatorChar);
        for(int i=0;i<segs.Length;i++){
            curPath=Path.Combine(curPath,segs[i]);
            bool isLast=i==segs.Length-1;
            bool mustDir=!isLast||requireDir;
            cur=TryOpenRelativePin(curParent,curPath,segs[i],mustDir,isLast&&allowLeafSymlink&&!requireDir,missingReturnsNull:false)!;
            curParent=cur.Handle;
        }
        return cur!;
    }
    static void ValidateLeafName(string name){
        Need(name.Length is >0 and <256&&!name.EndsWith('.')&&!name.EndsWith(' ')&&name.IndexOfAny(Path.GetInvalidFileNameChars())<0&&!name.Contains('/')&&!name.Contains('\\'),22);
        var stem=name.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
        Need(stem is not ("CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$")&&!(stem.Length==4&&(stem.StartsWith("COM",StringComparison.Ordinal)||stem.StartsWith("LPT",StringComparison.Ordinal))&&(char.IsDigit(stem[3])||stem[3] is '¹' or '²' or '³')),13);
    }
    string Leaf(string parent,string name){
        if(name=="."){ResolvePin(parent);return parent;}
        if(name==".."){string up=parent==root?root:Path.GetDirectoryName(parent)!;ResolvePin(up);return up;}
        ValidateLeafName(name);
        ResolvePin(parent,requireDir:true);
        return Path.Combine(parent,name);
    }
    ulong Id(string name){if(ids.TryGetValue(name,out var id)||pendingIds.TryGetValue(name,out id))return id;
        ulong pending=(ulong)pendingIds.Count;
        Need(ids.Count+pendingIds.Count<MaxQids&&pending<ulong.MaxValue-nextQid,28);
        return pendingIds[name]=nextQid+pending;}
    // QID keys only, never paths used to open anything. FileNameInformation returns the exact same
    // volume-relative canonical spelling as GetFinalPathNameByHandleW(VOLUME_NAME_NONE), in ~5 us.
    string QidKey(SafeFileHandle h)=>QidKey(h,out _);
    string QidKey(SafeFileHandle h,out byte[] raw){
        const int FileNameInformation=9;
        const int StatusBufferOverflow=unchecked((int)0x80000005u);
        for(;;){
            int st=NtQueryInformationFile(h,out _,queryBuf,(uint)queryBuf.Length,FileNameInformation);
            if(st==StatusBufferOverflow){
                int need=BinaryPrimitives.ReadInt32LittleEndian(queryBuf)+8;
                queryBuf=new byte[Math.Max(need,queryBuf.Length*2)];
                continue;
            }
            Need(st>=0,5);
            int byteLen=BinaryPrimitives.ReadInt32LittleEndian(queryBuf);
            Need(byteLen>0&&4+byteLen<=queryBuf.Length,5);
            raw=queryBuf.AsSpan(4,byteLen).ToArray();
            return Encoding.Unicode.GetString(queryBuf,4,byteLen);
        }
    }
    // FILE_ALL_INFORMATION (class 18) returns Basic/Standard/Internal/Name data for one handle in
    // one syscall. Layout (x64): Basic 0..39, Standard 40..63 (EndOfFile 48, Links 56, DeletePending
    // 60, Directory 61), NameLength 96, UTF-16 name 100. Only ever read from the live handle, so the
    // identity is validated handle-relative on every request; nothing is cached across requests.
    readonly record struct AllInfo(uint Attr,long EndOfFile,uint Links,bool DeletePending,bool Directory,long Created,long Accessed,long Written,int NameLength);
    AllInfo QueryAllInfo(SafeFileHandle h){
        const int FileAllInformation=18;
        const int StatusBufferOverflow=unchecked((int)0x80000005u);
        if(stats!=null)IdentityQueries++;
        for(;;){
            int st=NtQueryInformationFile(h,out _,queryBuf,(uint)queryBuf.Length,FileAllInformation);
            if(st==StatusBufferOverflow){
                int nameLen=queryBuf.Length>=100?BinaryPrimitives.ReadInt32LittleEndian(queryBuf.AsSpan(96)):0;
                int need=100+nameLen;
                Need(nameLen>0&&need>queryBuf.Length&&need<=1<<20,5);
                queryBuf=new byte[Math.Max(need,queryBuf.Length*2)];
                continue;
            }
            Need(st>=0,5);
            int len=BinaryPrimitives.ReadInt32LittleEndian(queryBuf.AsSpan(96));
            Need(len>0&&100+len<=queryBuf.Length,5);
            return new AllInfo(BinaryPrimitives.ReadUInt32LittleEndian(queryBuf.AsSpan(32)),
                BinaryPrimitives.ReadInt64LittleEndian(queryBuf.AsSpan(48)),
                BinaryPrimitives.ReadUInt32LittleEndian(queryBuf.AsSpan(56)),queryBuf[60]!=0,queryBuf[61]!=0,
                BinaryPrimitives.ReadInt64LittleEndian(queryBuf),BinaryPrimitives.ReadInt64LittleEndian(queryBuf.AsSpan(8)),
                BinaryPrimitives.ReadInt64LittleEndian(queryBuf.AsSpan(16)),len);
        }
    }
    bool NameMatches(AllInfo info,byte[]? expected)=>expected!=null&&queryBuf.AsSpan(100,info.NameLength).SequenceEqual(expected);
    static System.Runtime.InteropServices.ComTypes.FILETIME ToFileTime(long raw)=>new(){dwLowDateTime=unchecked((int)(uint)raw),dwHighDateTime=unchecked((int)(uint)((ulong)raw>>32))};
    string PinKey(PinEntry e)=>e.CachedKey??=QidKey(e.Handle);
    void Qid(BinaryWriter w,bool dir,string key){w.Write((byte)(dir?128:0));w.Write(0u);w.Write(Id(key));}
    void Qid(BinaryWriter w,PinEntry e)=>Qid(w,e.IsDir,PinKey(e));
    bool EntryExistsRelative(SafeFileHandle parent,string name){
        int st=TryNtOpenRelative(parent,name,0x80u,FileShare.ReadWrite|FileShare.Delete,1u /* FILE_OPEN */,0x00204000u,0,out var h);
        if(st>=0){h.Dispose();return true;}
        int dos=RtlNtStatusToDosError(st);
        return dos is not (2 or 3);
    }
    bool TryIsSafeSymlinkRelative(SafeFileHandle parent,string name,string fullPath,out string posixTarget){
        posixTarget="";
        int st=TryNtOpenRelative(parent,name,0x80u,FileShare.ReadWrite|FileShare.Delete,1u,0x00204000u,0,out var h);
        if(st<0)return false;
        using(h){
            if(!GetFileInformationByHandle(h,out var inf)||(inf.Attr&1024)==0||inf.Links!=1)return false;
            return TryReadSafeRelativeSymlink(h,fullPath,out posixTarget);
        }
    }
    (PinEntry parentPin,string path) PrepareChild(BinaryWriter w,Fid parent,string name,uint mode,bool dir){
        Need(name is not ("." or ".."),22);uint kind=mode&~0xfffu;Need(kind==0||kind==(dir?0x4000u:0x8000u),22);
        ValidateLeafName(name);
        var pPin=ResolvePin(parent.Name,requireDir:true);
        Need(!EntryExistsRelative(pPin.Handle,name),17);
        // Reserve the reply QID before creation; the actual host create must still be exclusive.
        Qid(w,dir,Path.Join(PinKey(pPin),name));
        return (pPin,Path.Combine(parent.Name,name));
    }
    AllInfo VerifyOpenFile(Fid f){
        Need(!f.Stale&&f.File!=null&&f.FileVolRelPath!=null,116);
        if(!writable){
            Need(f.FileVolRelPathRaw!=null,116);
            var info=QueryAllInfo(f.File!);
            Need(NameMatches(info,f.FileVolRelPathRaw),116);
            Need(!info.DeletePending&&!info.Directory,116);
            Need(info.Links==1,13);
            return info;
        }
        // Writable grants keep the original verification path unchanged.
        Need(string.Equals(QidKey(f.File!),f.FileVolRelPath,StringComparison.Ordinal),116);
        Need(GetFileStandardInfoByHandle(f.File!,1,out var std,(uint)Marshal.SizeOf<FileStandardInfoWin>())&&std.DeletePending==0&&std.Directory==0,116);
        Need(std.NumberOfLinks==1,13);
        return default;
    }
    Fid Get(uint id,bool forAccess=true,bool allowLeafSymlink=false)=>GetWithPin(id,forAccess,allowLeafSymlink).fid;
    (Fid fid,PinEntry? pin) GetWithPin(uint id,bool forAccess=true,bool allowLeafSymlink=false){
        Need(fids.TryGetValue(id,out var f),9);
        var fidObj=f!;
        if(!forAccess)return (fidObj,null);
        Need(!fidObj.Stale,116);
        if(fidObj.Name==root)return (fidObj,ResolvePin(root,requireDir:true));
        var pin=ResolvePin(fidObj.Name,requireDir:false,allowLeafSymlink:allowLeafSymlink);
        Need(Identity(pin.Handle)==fidObj.Bound,116);
        return (fidObj,pin);
    }
    void CheckNewFid(uint id){Need(id!=uint.MaxValue,22);Need(fids.Count<MaxFids&&!fids.ContainsKey(id),16);}
    string Str(BinaryReader r){int n=r.ReadUInt16();var b=r.ReadBytes(n);Need(b.Length==n,22);return utf.GetString(b);}
    void Str(BinaryWriter w,string s){var b=utf.GetBytes(s);Need(b.Length<=65535,22);w.Write((ushort)b.Length);w.Write(b);}
    byte[] Packet(byte type,ushort tag,Action<BinaryWriter> fill){using var ms=new MemoryStream();using var w=new BinaryWriter(ms);w.Write(0u);w.Write(type);w.Write(tag);fill(w);var b=ms.ToArray();Need(b.Length<=msize,90);BinaryPrimitives.WriteUInt32LittleEndian(b,(uint)b.Length);return b;}
    // live-v1: no native handles, host absolute paths, or open/create flags in the record.
    const int MaxLiveShareBytes=16*1024*1024,MaxLivePathParts=128;
    const uint MaxLiveSlots=16; // live-v1 wire bound; the broker checks the actual HotSnapshot device set.
    static readonly UnicodeEncoding LiveFileNames=new(false,false,true);
    static readonly string[] LiveShareFields=["slot","mountTag","guestPath","grantRef","mode","rootIdentity","msize","fids","qids","nextQid"];
    static readonly string[] LiveIdentityFields=["volumeSerial","fileId"],LiveQidFields=["relativePath","qid"],
        LiveBoundFields=["fid","state","relativePath","identity","kind","access"],LiveStaleFields=["fid","state"];
    readonly record struct LiveMount(string GrantRef,uint Slot,string MountTag,string GuestPath);
    readonly record struct SavedFid(uint Number,string[]? Parts,DirectoryId Identity,string Kind,FileAccess Access);
    static void LiveCheck(bool ok,string reason){if(!ok)throw new InvalidDataException("live 9P: "+reason);}
    static bool LowerHex(string text,int length)=>text.Length==length&&text.All(c=>c is >= '0' and <= '9' or >= 'a' and <= 'f');
    static string LiveHex(ulong value)=>value.ToString("x16",CultureInfo.InvariantCulture);
    static bool CanWrite(FileAccess access)=>(access&FileAccess.Write)!=0;
    static string AccessName(FileAccess access)=>access switch{
        0=>"none",FileAccess.Read=>"read",FileAccess.Write=>"write",FileAccess.ReadWrite=>"readWrite",
        _=>throw new InvalidDataException("live 9P: invalid fid access")};
    static string KindOf(PinEntry pin)=>pin.IsDir?"directory":pin.IsSymlink?"symlink":"file";
    string LivePrefix=>rootVolRelPath.EndsWith('\\')?rootVolRelPath:rootVolRelPath+"\\";
    string LiveKey(string[] parts)=>parts.Length==0?rootVolRelPath:LivePrefix+string.Join('\\',parts);
    string LiveCanonicalKey(SafeFileHandle handle){_=QidKey(handle,out var raw);return LiveFileNames.GetString(raw);}
    void ValidateLiveMount(LiveMount mount){
        LiveCheck(LowerHex(mount.GrantRef,32)&&mount.GrantRef.Any(c=>c!='0'),"invalid grant reference");
        LiveCheck(mount.Slot<MaxLiveSlots,"invalid slot");
        string tag=mount.MountTag,path=mount.GuestPath;
        LiveCheck(tag.Length is >=1 and <=64&&char.IsAsciiLetterOrDigit(tag[0])&&
            tag.All(c=>char.IsAsciiLetterOrDigit(c)||c is '.' or '_' or '-'),"invalid mount tag");
        LiveCheck(path.Length is >=2 and <=4095&&path[0]=='/'&&utf.GetByteCount(path)<=4095&&
            path.All(c=>c>=' '&&c!='\\')&&path[1..].Split('/').All(p=>p is not ("" or "." or "..")),"invalid guest mount path");
    }
    // Revalidate the trusted configured path while keeping root and ancestors pinned. Actual 9P
    // lookups still start from rootAnchor. Temporary leaf/child pins are released per fid.
    DirectoryId PinLiveRoot(List<SafeFileHandle> held){
        PinGrantedRootLegacy();VerifyRootAnchor();
        var id=Identity(rootAnchor!);
        LiveCheck(id==grantedId&&LiveCanonicalKey(rootAnchor!)==rootVolRelPath&&
            GetFileInformationByHandle(rootAnchor!,out var info)&&(info.Attr&(16u|1024u))==16u,"root identity, kind or name changed");
        foreach(var pin in pins.Values)held.Add(pin.Handle);
        pins.Clear();return id;
    }
    static void CheckLiveLeaf(PinEntry pin,string kind){
        LiveCheck(GetFileStandardInfoByHandle(pin.Handle,1,out var info,(uint)Marshal.SizeOf<FileStandardInfoWin>())&&
            info.DeletePending==0&&(kind=="symlink"||(info.Directory!=0)==pin.IsDir)&&
            (pin.IsDir||info.NumberOfLinks==1),"fid object no longer valid");
    }
    void CheckLivePathLeaf(string leaf){
        ValidateLeafName(leaf);_=utf.GetByteCount(leaf);
        // Match the contract's Unicode digit rule for DOS device aliases, including surrogate pairs.
        int dot=leaf.IndexOf('.');var stem=leaf.AsSpan(0,dot<0?leaf.Length:dot).TrimEnd(' ');
        if(stem.Length==5&&(stem[..3].Equals("COM",StringComparison.OrdinalIgnoreCase)||stem[..3].Equals("LPT",StringComparison.OrdinalIgnoreCase))&&
            Rune.DecodeFromUtf16(stem[3..],out var digit,out int count)==System.Buffers.OperationStatus.Done&&count==2)
            LiveCheck(!Rune.IsDigit(digit),"invalid relative path component");
    }
    void WriteLivePath(Utf8JsonWriter writer,string key){
        string prefix=LivePrefix;
        LiveCheck(key==rootVolRelPath||key.StartsWith(prefix,StringComparison.Ordinal),"path outside share root");
        string[] parts=key==rootVolRelPath?[]:key[prefix.Length..].Split('\\');
        LiveCheck(parts.Length<=MaxLivePathParts,"relative path too deep");
        writer.WriteStartArray("relativePath");
        foreach(var part in parts){CheckLivePathLeaf(part);writer.WriteStringValue(part);}
        writer.WriteEndArray();
    }
    static (string VolumeSerial,string FileId) FormatLiveIdentity(DirectoryId id){
        Span<byte> identifier=stackalloc byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(identifier,id.Low);
        BinaryPrimitives.WriteUInt64LittleEndian(identifier[8..],id.High);
        return (LiveHex(id.Volume),Convert.ToHexStringLower(identifier));
    }
    static void WriteLiveIdentity(Utf8JsonWriter writer,string member,DirectoryId id){
        var (volumeSerial,fileId)=FormatLiveIdentity(id);
        writer.WriteStartObject(member);writer.WriteString("volumeSerial",volumeSerial);
        writer.WriteString("fileId",fileId);writer.WriteEndObject();
    }
    static void BoundLiveExport(Utf8JsonWriter writer)=>
        LiveCheck(writer.BytesCommitted+writer.BytesPending<=MaxLiveShareBytes,"share metadata exceeds byte limit");

    // Broker calls after pausing the guest and draining device work, while the current grant
    // generation is fixed. The share gate also serializes this capture with local revoke/I/O.
    internal JsonElement CaptureLive(string grantRef,uint slot,string mountTag,string guestPath){
        lock(gate){
            if(disposed)throw new UnauthorizedAccessException("live 9P: share revoked");
            List<SafeFileHandle> held=[];
            try{
                ValidateLiveMount(new(grantRef,slot,mountTag,guestPath));
                LiveCheck(liveVersionCompatible&&pendingIds.Count==0&&nextQid!=0&&
                    fids.Count<=MaxFids&&ids.Count<=MaxQids,"not a committed 9P2000.L session");
                var rootId=PinLiveRoot(held);
                using var bytes=new MemoryStream();
                using(var writer=new Utf8JsonWriter(bytes)){
                    writer.WriteStartObject();writer.WriteNumber("slot",slot);writer.WriteString("mountTag",mountTag);
                    writer.WriteString("guestPath",guestPath);writer.WriteString("grantRef",grantRef);writer.WriteString("mode",writable?"rw":"ro");
                    WriteLiveIdentity(writer,"rootIdentity",rootId);writer.WriteNumber("msize",msize);
                    writer.WriteStartArray("fids");
                    Dictionary<string,(DirectoryId,string)> bindings=new(StringComparer.Ordinal);
                    foreach(var (number,fid) in fids.OrderBy(pair=>pair.Key)){
                        writer.WriteStartObject();writer.WriteNumber("fid",number);writer.WriteString("state",fid.Stale?"stale":"bound");
                        if(!fid.Stale){
                            try{
                                var (_,pin)=GetWithPin(number,allowLeafSymlink:true);
                                string kind=KindOf(pin!),key=LiveCanonicalKey(pin!.Handle);
                                CheckLiveLeaf(pin,kind);
                                LiveCheck(fid.Bound.Volume==rootId.Volume&&ids.ContainsKey(key),"fid lacks a committed identity or QID");
                                LiveCheck(bindings.TryAdd(key,(fid.Bound,kind))||bindings[key]==(fid.Bound,kind),"conflicting fid bindings");
                                if(fid.File!=null){
                                    VerifyOpenFile(fid);
                                    LiveCheck(kind=="file"&&Identity(fid.File)==fid.Bound&&LiveCanonicalKey(fid.File)==key&&
                                        fid.Access!=0&&(writable||!CanWrite(fid.Access)),"opened fid no longer matches");
                                }
                                WriteLivePath(writer,key);WriteLiveIdentity(writer,"identity",fid.Bound);
                                writer.WriteString("kind",kind);writer.WriteString("access",AccessName(fid.File==null?0:fid.Access));
                            }finally{ReleasePins();}
                        }
                        writer.WriteEndObject();BoundLiveExport(writer);
                    }
                    writer.WriteEndArray();writer.WriteStartArray("qids");
                    HashSet<ulong> allocated=[];
                    foreach(var (key,qid) in ids.OrderBy(pair=>pair.Value)){
                        LiveCheck(qid!=0&&qid<nextQid&&allocated.Add(qid),"invalid committed QID");
                        writer.WriteStartObject();WriteLivePath(writer,key);writer.WriteString("qid",LiveHex(qid));writer.WriteEndObject();
                        BoundLiveExport(writer);
                    }
                    writer.WriteEndArray();writer.WriteString("nextQid",LiveHex(nextQid));writer.WriteEndObject();BoundLiveExport(writer);
                }
                using var metadata=JsonDocument.Parse(bytes.GetBuffer().AsMemory(0,(int)bytes.Length));
                return metadata.RootElement.Clone();
            }catch(P9Exception e){throw new IOException($"live 9P: capture binding refused (errno {e.Err})");}
             catch(ArgumentException){throw new InvalidDataException("live 9P: invalid metadata encoding");}
            finally{ReleasePins();foreach(var handle in held)handle.Dispose();}
        }
    }
    static void LiveObject(JsonElement node,string[] fields){
        LiveCheck(node.ValueKind==JsonValueKind.Object,"expected object");
        int seen=0;
        foreach(var property in node.EnumerateObject()){
            int index=Array.IndexOf(fields,property.Name);
            LiveCheck(index>=0&&(seen&(1<<index))==0,"unknown or duplicate member");seen|=1<<index;
        }
        LiveCheck(seen==(1<<fields.Length)-1,"missing member");
    }
    static string LiveText(JsonElement node,int max){
        LiveCheck(node.ValueKind==JsonValueKind.String,"expected string");
        string value=node.GetString()!;LiveCheck(value.Length<=max,"string too long");return value;
    }
    static uint LiveUInt(JsonElement node,uint max){
        if(node.ValueKind!=JsonValueKind.Number||!node.TryGetUInt32(out uint value)||value>max)
            throw new InvalidDataException("live 9P: invalid unsigned integer");
        return value;
    }
    static ulong LiveU64(JsonElement node)=>LiveU64(LiveText(node,16));
    static ulong LiveU64(string text){
        LiveCheck(LowerHex(text,16),"invalid u64 hex");
        ulong value=ulong.Parse(text,NumberStyles.AllowHexSpecifier,CultureInfo.InvariantCulture);
        LiveCheck(value!=0,"zero u64 identity");return value;
    }
    static JsonElement LiveArray(JsonElement node,int max){
        LiveCheck(node.ValueKind==JsonValueKind.Array&&node.GetArrayLength()<=max,"invalid array size");return node;
    }
    static DirectoryId ReadLiveIdentity(JsonElement node){
        LiveObject(node,LiveIdentityFields);
        return ReadLiveIdentity(LiveText(node.GetProperty("volumeSerial"),16),LiveText(node.GetProperty("fileId"),32));
    }
    static DirectoryId ReadLiveIdentity(string volumeSerial,string fileId){
        ulong volume=LiveU64(volumeSerial);
        LiveCheck(LowerHex(fileId,32),"invalid file ID");
        var id=Convert.FromHexString(fileId);
        ulong low=BinaryPrimitives.ReadUInt64LittleEndian(id),high=BinaryPrimitives.ReadUInt64LittleEndian(id.AsSpan(8));
        LiveCheck((low|high)!=0,"zero file ID");return new(volume,low,high);
    }
    string[] ReadLivePath(JsonElement item){
        var path=LiveArray(item.GetProperty("relativePath"),MaxLivePathParts);var parts=new string[path.GetArrayLength()];int i=0;
        foreach(var value in path.EnumerateArray()){
            string leaf=LiveText(value,255);CheckLivePathLeaf(leaf);parts[i++]=leaf;
        }
        return parts;
    }
    List<SavedFid> ReadLiveFids(JsonElement state,DirectoryId rootId,bool savedWritable,Dictionary<string,ulong> qids){
        List<SavedFid> saved=[];HashSet<uint> seen=[];Dictionary<string,(DirectoryId,string)> bindings=new(StringComparer.Ordinal);
        foreach(var item in LiveArray(state.GetProperty("fids"),MaxFids).EnumerateArray()){
            if(item.ValueKind!=JsonValueKind.Object||!item.TryGetProperty("state",out var status))
                throw new InvalidDataException("live 9P: missing fid state");
            string value=LiveText(status,5);LiveCheck(value is "stale" or "bound","unknown fid state");
            bool stale=value=="stale";LiveObject(item,stale?LiveStaleFields:LiveBoundFields);
            uint number=LiveUInt(item.GetProperty("fid"),uint.MaxValue-1);LiveCheck(seen.Add(number),"duplicate fid");
            if(stale){saved.Add(new(number,null,default,"",0));continue;}
            string[] parts=ReadLivePath(item);string key=LiveKey(parts);
            var identity=ReadLiveIdentity(item.GetProperty("identity"));string kind=LiveText(item.GetProperty("kind"),9);
            LiveCheck(kind is "directory" or "file" or "symlink","unknown fid kind");
            FileAccess access=LiveText(item.GetProperty("access"),9) switch{
                "none"=>0,"read"=>FileAccess.Read,"write"=>FileAccess.Write,"readWrite"=>FileAccess.ReadWrite,
                _=>throw new InvalidDataException("live 9P: unknown access")};
            LiveCheck((kind=="file"||access==0)&&(savedWritable||!CanWrite(access)),"fid exceeds saved access");
            LiveCheck(qids.ContainsKey(key)&&identity.Volume==rootId.Volume&&(parts.Length!=0||kind=="directory"&&identity==rootId),"fid identity or QID mismatch");
            LiveCheck(bindings.TryAdd(key,(identity,kind))||bindings[key]==(identity,kind),"conflicting fid bindings");
            saved.Add(new(number,parts,identity,kind,access));
        }
        return saved;
    }
    Fid ReopenLiveFid(SavedFid saved,bool effectiveWritable){
        if(saved.Parts==null||!effectiveWritable&&CanWrite(saved.Access))return new(root,default){Stale=true};
        string path=saved.Parts.Length==0?root:Path.Join(root,string.Join('\\',saved.Parts));
        string key=LiveKey(saved.Parts);
        var pin=ResolvePin(path,requireDir:saved.Kind=="directory",allowLeafSymlink:saved.Kind=="symlink");
        LiveCheck(KindOf(pin)==saved.Kind&&Identity(pin.Handle)==saved.Identity&&LiveCanonicalKey(pin.Handle)==key,"fid identity, kind or name changed");
        CheckLiveLeaf(pin,saved.Kind);
        var restored=new Fid(path,saved.Identity);
        if(saved.Access!=0){
            var parent=ResolvePin(Path.GetDirectoryName(path)!,requireDir:true);
            try{
                // FILE_OPEN only, checked against the original complete identity and the current ACL.
                InstallFileRelative(restored,parent.Handle,saved.Parts[^1],path,saved.Access,create:false,truncate:false);
                VerifyOpenFile(restored);
                LiveCheck(LiveFileNames.GetString(restored.FileVolRelPathRaw!)==key,"rebuilt file name changed");
            }catch{restored.File?.Dispose();throw;}
        }
        return restored;
    }

    DirectoryId ReadGrantAnchor(){ // gate held; leaves the service anchor owned by this share.
        if(disposed)throw new UnauthorizedAccessException("live 9P: share revoked");
        List<SafeFileHandle> held=[];
        try{return PinLiveRoot(held);}
        catch(P9Exception e){throw new IOException($"live 9P: grant binding refused (errno {e.Err})");}
        catch(ArgumentException){throw new InvalidDataException("live 9P: invalid grant identity encoding");}
        finally{ReleasePins();foreach(var handle in held)handle.Dispose();}
    }

    // Read the same handle that serves requests. Return canonical IDs, not the handle or a path.
    internal (string VolumeSerial,string FileId) GetAnchorIdentity(){
        lock(gate)return FormatLiveIdentity(ReadGrantAnchor());
    }

    // Called on a fresh share before restore/worker startup. Compare authorization with
    // the actual service anchor, not the result of a separate path-based identity probe.
    internal void ValidateGrantRoot(string volumeSerial,string fileId){
        lock(gate){
            if(disposed)throw new UnauthorizedAccessException("live 9P: share revoked");
            LiveCheck(liveRestoreAvailable,"grant validation requires a fresh unpublished share");
            var expected=ReadLiveIdentity(volumeSerial,fileId);
            LiveCheck(ReadGrantAnchor()==expected,"root identity does not match grant");
        }
    }

    // The caller has authenticated/bounded the checkpoint and matched grantRef/slot/tag/path
    // to its current grant and device registry. This API never resolves an authority from JSON.
    internal void RestoreLive(JsonElement state)=>RestoreLiveCore(state,null);
    internal void RestoreLive(JsonElement state,string grantRef,uint slot,string mountTag,string guestPath)=>
        RestoreLiveCore(state,new LiveMount(grantRef,slot,mountTag,guestPath));
    void RestoreLiveCore(JsonElement state,LiveMount? expected){
        lock(gate){
            if(disposed)throw new UnauthorizedAccessException("live 9P: share revoked");
            LiveCheck(liveRestoreAvailable,"restore requires a fresh unpublished share");
            List<SafeFileHandle> held=[];Dictionary<uint,Fid> restored=[];bool committed=false;
            try{
                LiveObject(state,LiveShareFields);
                var mount=new LiveMount(LiveText(state.GetProperty("grantRef"),32),LiveUInt(state.GetProperty("slot"),MaxLiveSlots-1),
                    LiveText(state.GetProperty("mountTag"),64),LiveText(state.GetProperty("guestPath"),4095));
                ValidateLiveMount(mount);LiveCheck(expected==null||expected.Value==mount,"mount binding differs from current grant");
                string mode=LiveText(state.GetProperty("mode"),2);LiveCheck(mode is "ro" or "rw","invalid share mode");
                bool savedWritable=mode=="rw",effectiveWritable=writable&&savedWritable;
                uint savedSize=LiveUInt(state.GetProperty("msize"),MaxMsize);LiveCheck(savedSize>=256,"invalid msize");
                ulong highWater=LiveU64(state.GetProperty("nextQid"));var rootId=ReadLiveIdentity(state.GetProperty("rootIdentity"));
                Dictionary<string,ulong> qids=new(StringComparer.Ordinal);HashSet<ulong> allocated=[];
                foreach(var item in LiveArray(state.GetProperty("qids"),MaxQids).EnumerateArray()){
                    LiveObject(item,LiveQidFields);string key=LiveKey(ReadLivePath(item));ulong qid=LiveU64(item.GetProperty("qid"));
                    LiveCheck(qid<highWater&&allocated.Add(qid)&&qids.TryAdd(key,qid),"duplicate QID or invalid high-water mark");
                }
                var saved=ReadLiveFids(state,rootId,savedWritable,qids);
                LiveCheck(PinLiveRoot(held)==rootId,"root identity does not match checkpoint");
                restored.EnsureCapacity(saved.Count);
                foreach(var fid in saved){try{restored.Add(fid.Number,ReopenLiveFid(fid,effectiveWritable));}finally{ReleasePins();}}
                fids=restored;ids=qids;nextQid=highWater;msize=savedSize;writable=effectiveWritable;
                liveRestoreAvailable=false;committed=true;
            }catch(P9Exception e){throw new IOException($"live 9P: restore binding refused (errno {e.Err})");}
             catch(Exception e)when(e is ArgumentException or InvalidOperationException){throw new InvalidDataException("live 9P: invalid metadata encoding");}
            finally{
                if(!committed)foreach(var fid in restored.Values)fid.File?.Dispose();
                ReleasePins();foreach(var handle in held)handle.Dispose();
            }
        }
    }

    void ResetFids(){foreach(var f in fids.Values)f.File?.Dispose();fids.Clear();}
    public void Dispose(){lock(gate){if(disposed)return;disposed=true;try{ResetFids();}finally{rootAnchor?.Dispose();var line=StatsLine();if(line!=null)Console.Error.WriteLine(line);}}}
    const uint Create=0x40,Exclusive=0x80,Truncate=0x200,DirectoryOnly=0x10000;
    FileAccess OpenAccess(uint flags,bool create){
        uint mode=flags&3;Need(mode!=3,22);bool modify=create||mode!=0||(flags&(Truncate|Create))!=0;Need(!modify||writable,30);
        // NOCTTY, NONBLOCK, LARGEFILE, NOFOLLOW and CLOEXEC need no additional server action here.
        const uint supported=3|Create|Exclusive|Truncate|DirectoryOnly|0x100|0x800|0x8000|0x20000|0x80000;
        Need((flags&~supported)==0,95);Need((flags&Truncate)==0||mode!=0,22);
        Need(!create||(flags&DirectoryOnly)==0,22);Need(create||(flags&Exclusive)==0||(flags&Create)!=0,22);
        return mode==0?FileAccess.Read:mode==1?FileAccess.Write:FileAccess.ReadWrite;}
    SafeFileHandle OpenFileRelativeChecked(SafeFileHandle parent,string leaf,uint nativeAccess,FileShare sharing,bool create){
        uint disp=create?2u /* FILE_CREATE */:1u /* FILE_OPEN */;
        int st=TryNtOpenRelative(parent,leaf,nativeAccess|0x00100080u /* SYNCHRONIZE | FILE_READ_ATTRIBUTES */,sharing,disp,0x00200020u /* FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT */,0x80u /* NORMAL */,out var next);
        if(st<0)throw FileError(RtlNtStatusToDosError(st));
        if(!GetFileInformationByHandle(next,out var inf)){next.Dispose();throw new P9Exception(13);}
        if((inf.Attr&(16u|1024u))!=0||inf.Links!=1){next.Dispose();throw new P9Exception(13);}
        return next;
    }
    void InstallFileRelative(Fid f,SafeFileHandle parent,string leaf,string path,FileAccess access,bool create,bool truncate){
        uint nativeAccess=access==FileAccess.Read?0x80000000u:access==FileAccess.Write?0x40000000u:0xc0000000u;
        var next=OpenFileRelativeChecked(parent,leaf,nativeAccess,FileShare.ReadWrite,create);
        // A failed open/check/truncate must not dispose the previous usable fid handle.
        DirectoryId bound;string volRel;byte[] volRelRaw;
        try{bound=Identity(next);Need(create||bound==f.Bound,116);volRel=QidKey(next,out volRelRaw);if(truncate&&!create)RandomAccess.SetLength(next,0);}catch{next.Dispose();throw;}
        f.File?.Dispose();f.File=next;f.Access=access;f.Name=path;f.Bound=bound;f.FileVolRelPath=volRel;f.FileVolRelPathRaw=volRelRaw;}
    Action PrepareLength(uint fid,uint valid,ulong size){
        const uint length=8,mtime=32,ctime=64;
        Need(writable,30);Need((valid&length)!=0&&(valid&~(length|mtime|ctime))==0,95);Need(size<=long.MaxValue,27);
        var (f,pin)=GetWithPin(fid);Need(!pin!.IsDir,21);
        Need(f.File==null||(f.Access&FileAccess.Write)!=0,9);
        string parentDir=Path.GetDirectoryName(f.Name)!;string leaf=Path.GetFileName(f.Name);
        var parentPin=ResolvePin(parentDir,requireDir:true);
        // Don't replace the fid handle or trust its old access as authority to reopen. Check the
        // current ACL and the pinned, existing single-link file; only set EOF, never create it.
        return ()=>{using var h=OpenFileRelativeChecked(parentPin.Handle,leaf,0x82u,FileShare.ReadWrite,create:false);long eof=(long)size;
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
        var strong=pins[to.Name];pins.Remove(to.Name);strong.Handle.Dispose();
        try{RenameLeaf(source,parent,leaf);}finally{Need(Identity(GuardLegacy(to.Name,true).Handle)==to.Bound,116);}}
    void MoveNoTx(SafeFileHandle source,Fid from,Fid to,string leaf,bool replaceIfExists){
        if(from.Bound==to.Bound){RenameLeafEx(source,null,leaf,replaceIfExists);return;}
        using var parent=OpenPath(to.Name,0xa0,FileShare.ReadWrite,0,3,0x02200000,0);
        if(parent.IsInvalid)throw RenameError(Marshal.GetLastWin32Error());
        Need(GetFileInformationByHandle(parent,out var info)&&(info.Attr&(16|1024))==16&&Identity(parent)==to.Bound,116);
        var strong=pins[to.Name];pins.Remove(to.Name);strong.Handle.Dispose();
        try{RenameLeafEx(source,parent,leaf,replaceIfExists);}finally{Need(Identity(GuardLegacy(to.Name,true).Handle)==to.Bound,116);}}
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
            foreach(var f in fids.Values){if(f.Bound==moved){f.Name=to;f.FileVolRelPath=null;f.FileVolRelPathRaw=null;}else if(f.Bound==replaced)f.Stale=true;}};}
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
        foreach(var f in fids.Values){if(f.Bound==moved){f.Name=to;f.FileVolRelPath=null;f.FileVolRelPathRaw=null;}else if(f.Bound==replaced)f.Stale=true;}}
    void Rename(Fid oldDir,string from,Fid newDir,string to,string newKey){
        if(!supportsTransactions){RenameNoTx(oldDir,from,newDir,to,newKey);return;}
        using var tx=CreateTransaction(0,0,0,0,0,0,0);if(tx.IsInvalid)throw RenameError(Marshal.GetLastWin32Error());
        var publish=StageRename(tx,oldDir,from,newDir,to,newKey);if(publish==null)return;
        if(!CommitTransaction(tx))throw RenameError(Marshal.GetLastWin32Error());publish();} // closing the last uncommitted transaction handle rolls back
    public byte[] Serve(byte[] p){lock(gate){if(liveRestoreAvailable)liveRestoreAvailable=false;return ServeLocked(p);}}
    byte[] ServeReadWriteFast(byte type,ushort tag,byte[] p,out long payload){
        payload=0;
        Need(p.Length>=23,22);
        uint fid=BinaryPrimitives.ReadUInt32LittleEndian(p.AsSpan(7));
        ulong off=BinaryPrimitives.ReadUInt64LittleEndian(p.AsSpan(11));
        uint n=BinaryPrimitives.ReadUInt32LittleEndian(p.AsSpan(19));
        Need(n<=msize-24&&off<=(ulong)long.MaxValue-n,22);
        if(type==118)Need(p.Length==23+(int)n,22);
        else Need(p.Length==23,22);
        VerifyRootAnchor();
        Need(fids.TryGetValue(fid,out var fObj),9);
        var f=fObj!;
        if(f.File!=null)VerifyOpenFile(f);
        else Get(fid);
        Need(type!=118||writable,30);
        Need(f.File!=null&&(f.Access&(type==118?FileAccess.Write:FileAccess.Read))!=0,9);
        if(type==118){
            if(n>0)RandomAccess.Write(f.File!,p.AsSpan(23,(int)n),(long)off);
            payload=n;
            var wr=new byte[11];
            BinaryPrimitives.WriteUInt32LittleEndian(wr,11u);wr[4]=119;
            BinaryPrimitives.WriteUInt16LittleEndian(wr.AsSpan(5),tag);
            BinaryPrimitives.WriteUInt32LittleEndian(wr.AsSpan(7),n);
            return wr;
        }
        // Skip zero-fill of the read reply; the header and returned bytes fully cover the reply.
        var rd=GC.AllocateUninitializedArray<byte>(11+(int)n);
        int got=n==0?0:RandomAccess.Read(f.File!,rd.AsSpan(11,(int)n),(long)off);
        if(got!=(int)n)Array.Resize(ref rd,11+got);
        payload=got;
        BinaryPrimitives.WriteUInt32LittleEndian(rd,(uint)rd.Length);rd[4]=117;
        BinaryPrimitives.WriteUInt16LittleEndian(rd.AsSpan(5),tag);
        BinaryPrimitives.WriteUInt32LittleEndian(rd.AsSpan(7),(uint)got);
        return rd;
    }
    static int MetricIndex(byte type)=>type switch{12 or 14=>0,24=>1,116=>2,118=>3,74=>4,50=>5,_=>-1};
    void RecordMetric(int op,long bytes,long ticks){if(stats==null)return;stats.Count[op]++;stats.Bytes[op]+=bytes;stats.Ticks[op]+=ticks;}
    internal bool StatsEnabled=>stats!=null;
    internal string? StatsLine(){lock(gate){
        if(stats==null)return null;
        long total=0;for(int i=0;i<6;i++)total+=stats.Count[i];
        if(total==0)return null;
        var sb=new StringBuilder("[9p-stats]");
        for(int i=0;i<6;i++){
            long c=stats.Count[i],b=stats.Bytes[i],t=stats.Ticks[i];
            double ms=t*1000.0/Stopwatch.Frequency,avgUs=c==0?0:t*1000000.0/Stopwatch.Frequency/c;
            sb.Append(' ').Append(NinePStats.Names[i]).Append("=req:").Append(c).Append(",bytes:").Append(b)
                .Append(",ms:").Append(ms.ToString("F3",System.Globalization.CultureInfo.InvariantCulture))
                .Append(",avgUs:").Append(avgUs.ToString("F1",System.Globalization.CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }}
    internal long StatCount(int op){lock(gate)return stats?.Count[op]??0;}
    internal long StatBytes(int op){lock(gate)return stats?.Bytes[op]??0;}
    internal long StatTicks(int op){lock(gate)return stats?.Ticks[op]??0;}
    byte[] ServeLocked(byte[] p){ushort tag=p.Length>=7?BinaryPrimitives.ReadUInt16LittleEndian(p.AsSpan(5)):(ushort)0xffff;
        int metric=-1;long metricStart=0,payload=0;
        try{Need(!disposed,13);Need(p.Length>=7&&p.Length<=msize&&BinaryPrimitives.ReadUInt32LittleEndian(p)==p.Length,22);
            byte type=p[4];
            if(stats!=null){metric=MetricIndex(type);if(metric>=0){metricStart=Stopwatch.GetTimestamp();if(type is not (116 or 118))payload=p.Length-7;}}
            if(type is 116 or 118){long fastPayload=0;var fastReply=ServeReadWriteFast(type,tag,p,out fastPayload);payload=fastPayload;return fastReply;}
            using var input=new MemoryStream(p,7,p.Length-7,false);using var r=new BinaryReader(input);
            // No handler touches host data or live fids while decoding. Build and bound the entire
            // success reply (including QID reservations) before invoking its one state change.
            byte[] Reply(Func<BinaryWriter,Action?> prepare){
                Need(input.Position==input.Length,22);
                if(type is 74 or 16)PinGrantedRootLegacy();
                else if(type is not (100 or 108 or 120))VerifyRootAnchor();
                Action? apply=null;var reply=Packet((byte)(type+1),tag,w=>apply=prepare(w));
                apply?.Invoke();foreach(var pair in pendingIds)ids.Add(pair.Key,pair.Value);nextQid+=(ulong)pendingIds.Count;return reply;}
            switch(type){
            case 100:{uint req=r.ReadUInt32();string version=Str(r);
                return Reply(w=>{Need(req>=256,22);uint size=Math.Min(req,MaxMsize);w.Write(size);Str(w,version=="9P2000.L"?version:"unknown");
                    return ()=>{ResetFids();msize=size;liveVersionCompatible=version=="9P2000.L";};});}
            case 104:{uint fid=r.ReadUInt32(),afid=r.ReadUInt32();Str(r);Str(r);r.ReadUInt32();
                return Reply(w=>{Need(afid==uint.MaxValue,13);CheckNewFid(fid);Qid(w,true,rootVolRelPath);return ()=>fids.Add(fid,new(root,grantedId));});}
            case 108:r.ReadUInt16();return Reply(_=>null);
            case 110:{uint id=r.ReadUInt32(),nid=r.ReadUInt32();int n=r.ReadUInt16();Need(n<=16,22);
                var names=new string[n];for(int i=0;i<n;i++)names[i]=Str(r);
                return Reply(w=>{var (f,startPin)=GetWithPin(id,allowLeafSymlink:n==0);string path=f.Name;PinEntry curPin=startPin!;List<PinEntry> walked=[];
                    for(int i=0;i<names.Length;i++){
                        string nm=names[i];
                        if(nm=="."){walked.Add(curPin);continue;}
                        if(nm==".."){path=path==root?root:Path.GetDirectoryName(path)!;curPin=ResolvePin(path,requireDir:true);walked.Add(curPin);continue;}
                        ValidateLeafName(nm);
                        Need(curPin.IsDir,20);
                        string nextPath=Path.Combine(path,nm);
                        bool isLast=i==names.Length-1;
                        var nextPin=TryOpenRelativePin(curPin.Handle,nextPath,nm,mustBeDir:!isLast,allowSafeSymlink:isLast,missingReturnsNull:true);
                        if(nextPin==null){Need(walked.Count>0,2);break;}
                        path=nextPath;curPin=nextPin;walked.Add(curPin);
                    }
                    bool full=n==walked.Count;if(full){if(id!=nid)CheckNewFid(nid);else Need(f.File==null,16);}
                    w.Write((ushort)walked.Count);foreach(var e in walked)Qid(w,e);
                    if(!full)return null;var bound=path==root?grantedId:Identity(curPin.Handle);return id==nid?()=>{f.Name=path;f.Bound=bound;f.FileVolRelPath=null;f.FileVolRelPathRaw=null;}:()=>fids.Add(nid,new(path,bound));});}
            case 16:{uint dfid=r.ReadUInt32();string name=Str(r);string symtgt=Str(r);r.ReadUInt32(); // Tsymlink: dfid name symtgt gid
                return Reply(w=>{Need(writable,30);var (parent,pPin)=GetWithPin(dfid);Need(pPin!.IsDir,20);
                    Need(name is not ("." or ".."),22);ValidateLeafName(name);
                    Need(!EntryExistsRelative(pPin.Handle,name),17);
                    string path=Path.Combine(parent.Name,name);
                    Need(ValidateRelativeSymlinkTarget(parent.Name,symtgt,out string resolvedHost),13);
                    Qid(w,false,Path.Join(PinKey(pPin),name));
                    string winTarget=symtgt.Replace('/','\\');
                    bool targetIsDir=false;try{var ta=File.GetAttributes(resolvedHost);targetIsDir=(ta&FileAttributes.Directory)!=0&&(ta&FileAttributes.ReparsePoint)==0;}catch{}
                    uint symFlags=0x2u /* SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE */ | (targetIsDir?0x1u:0u);
                    return ()=>{TryEnableSymlinkPrivilege();if(!CreateSymbolicLinkW(path,winTarget,symFlags))throw FileError(Marshal.GetLastWin32Error());};});}
            case 22:{uint fid=r.ReadUInt32(); // Treadlink
                return Reply(w=>{var (_,pin)=GetWithPin(fid,allowLeafSymlink:true);
                    Need(pin!.IsSymlink&&pin.SymTarget!=null,22);
                    Str(w,pin.SymTarget!);return null;});}
            case 24:{uint fid=r.ReadUInt32();r.ReadUInt64();return Reply(w=>{
                Need(fids.TryGetValue(fid,out var fObj),9);
                var f=fObj!;
                bool isLink=false,dir;string key;string? symTarget=null;ulong size;long created,accessed,written;
                if(f.File!=null){
                    if(!writable){
                        var info=VerifyOpenFile(f);
                        dir=false;key=f.FileVolRelPath!;
                        size=(ulong)info.EndOfFile;created=info.Created;accessed=info.Accessed;written=info.Written;
                    }else{
                        VerifyOpenFile(f);
                        Need(GetFileInformationByHandle(f.File,out var inf),13);
                        dir=false;key=f.FileVolRelPath!;
                        size=((ulong)inf.High<<32)|inf.Low;created=FtRaw(inf.Created);accessed=FtRaw(inf.Accessed);written=FtRaw(inf.Written);
                    }
                }else{
                    var (_,pin)=GetWithPin(fid,allowLeafSymlink:true);
                    var inf=pin!.Info;isLink=pin.IsSymlink;dir=pin.IsDir;symTarget=pin.SymTarget;key=PinKey(pin);
                    size=isLink?(ulong)utf.GetByteCount(symTarget!):dir?0UL:(((ulong)inf.High<<32)|inf.Low);
                    created=FtRaw(inf.Created);accessed=FtRaw(inf.Accessed);written=FtRaw(inf.Written);
                }
                uint mode=isLink?0xA1FFu:(uint)((dir?0x4000:0x8000)|(dir?(writable?0x1ed:0x16d):writable?0x1a4:0x124));
                // Interactive `chrix shell` runs as default user `mio` (1000:1000). Reporting 1000:1000 lets
                // `mio` read/write `--share-rw` workspaces and run `git` without dubious-ownership errors,
                // while root keeps CAP_DAC_OVERRIDE and `--share-ro` stays strictly read-only (0555/0444 + EROFS).
                const uint shareUid=1000u,shareGid=1000u;
                w.Write(0x7ffUL);Qid(w,dir,key);w.Write(mode);w.Write(shareUid);w.Write(shareGid);w.Write(1UL);w.Write(0UL);w.Write(size);w.Write(4096UL);w.Write((size+511)/512);
                ulong at=FileTimeToUnixSec(accessed),mt=FileTimeToUnixSec(written),ct=FileTimeToUnixSec(created);
                w.Write(at);w.Write(0UL);w.Write(mt);w.Write(0UL);w.Write(mt);w.Write(0UL);w.Write(ct);w.Write(0UL);w.Write(0UL);w.Write(0UL);return null;});}
            case 26:{uint fid=r.ReadUInt32(),valid=r.ReadUInt32();r.ReadUInt32();r.ReadUInt32();r.ReadUInt32(); // mode, uid, gid
                ulong size=r.ReadUInt64();r.ReadUInt64();r.ReadUInt64();r.ReadUInt64();r.ReadUInt64(); // atime and mtime (sec, nsec)
                return Reply(_=>PrepareLength(fid,valid,size));}
            case 12:{uint fid=r.ReadUInt32(),flags=r.ReadUInt32();return Reply(w=>{
                var (f,pin)=GetWithPin(fid);var access=OpenAccess(flags,false);bool dir=pin!.IsDir;
                Need((flags&(Create|Exclusive))!=(Create|Exclusive),17);Need(dir||(flags&DirectoryOnly)==0,20);Need(!dir||access==FileAccess.Read,21);
                Qid(w,pin);w.Write(msize-24);
                if(dir)return null;
                var parentPin=ResolvePin(Path.GetDirectoryName(f.Name)!,requireDir:true);string leaf=Path.GetFileName(f.Name);
                return ()=>InstallFileRelative(f,parentPin.Handle,leaf,f.Name,access,false,(flags&Truncate)!=0);});}
            case 14:{uint fid=r.ReadUInt32();string name=Str(r);uint flags=r.ReadUInt32(),mode=r.ReadUInt32();r.ReadUInt32();
                return Reply(w=>{var access=OpenAccess(flags,true);var f=Get(fid);var (pPin,path)=PrepareChild(w,f,name,mode,false);
                    w.Write(msize-24);return ()=>InstallFileRelative(f,pPin.Handle,name,path,access,true,false);});}
            case 40:{uint fid=r.ReadUInt32();ulong off=r.ReadUInt64();uint lim=Math.Min(r.ReadUInt32(),msize-24);return Reply(w=>{
                var (f,dPin)=GetWithPin(fid);Need(dPin!.IsDir,20);string key=PinKey(dPin);
                int st=TryNtOpenRelative(dPin.Handle,"",0x00100001u /* SYNCHRONIZE | FILE_LIST_DIRECTORY */,FileShare.ReadWrite|FileShare.Delete,1u,0x00204021u /* DIR | SYNC | BACKUP | OPEN_REPARSE_POINT */,0,out var enumH);
                if(st<0)throw FileError(RtlNtStatusToDosError(st));
                using(enumH){
                    dirEnumBuf??=new byte[65536];
                    using var ms=new MemoryStream();using var records=new BinaryWriter(ms);ulong index=0;byte restart=1;
                    const int statusNoMoreFiles=unchecked((int)0x80000006u);
                    const int statusNoSuchFile=unchecked((int)0xC000000Fu);
                    bool full=false;
                    while(!full){
                        int qst=NtQueryDirectoryFile(enumH,0,0,0,out _,dirEnumBuf,(uint)dirEnumBuf.Length,1 /* FileDirectoryInformation */,0,0,restart);
                        restart=0;
                        if(qst==statusNoMoreFiles||qst==statusNoSuchFile)break;
                        if(qst<0)throw FileError(RtlNtStatusToDosError(qst));
                        int pos=0;
                        while(true){
                            uint nextOff=BinaryPrimitives.ReadUInt32LittleEndian(dirEnumBuf.AsSpan(pos));
                            uint attr=BinaryPrimitives.ReadUInt32LittleEndian(dirEnumBuf.AsSpan(pos+0x38));
                            int nameLen=(int)BinaryPrimitives.ReadUInt32LittleEndian(dirEnumBuf.AsSpan(pos+0x3C));
                            string name=Encoding.Unicode.GetString(dirEnumBuf,pos+0x40,nameLen);
                            if(name is not ("." or "..")){
                                Need(index<65536,28);
                                bool isLink=false;bool skip=false;
                                if((attr&1024u)!=0){if(!TryIsSafeSymlinkRelative(dPin.Handle,name,Path.Combine(f.Name,name),out _))skip=true;else isLink=true;}
                                if(!skip&&index++>=off){
                                    bool isDir=!isLink&&(attr&16u)!=0;
                                    if(ms.Length+24+utf.GetByteCount(name)>lim){full=true;break;}
                                    Qid(records,isDir,Path.Join(key,name));records.Write(index);records.Write((byte)(isLink?10:isDir?4:8));Str(records,name);
                                }
                            }
                            if(nextOff==0)break;
                            pos+=(int)nextOff;
                        }
                    }
                    w.Write((uint)ms.Length);w.Write(ms.ToArray());return null;
                }});}
            case 8:{uint fid=r.ReadUInt32();return Reply(w=>{Get(fid);var disk=new DriveInfo(Path.GetPathRoot(root)!);w.Write(0x1021997u);w.Write(4096u);w.Write((ulong)disk.TotalSize/4096);w.Write((ulong)disk.AvailableFreeSpace/4096);w.Write((ulong)disk.AvailableFreeSpace/4096);w.Write(0UL);w.Write(0UL);w.Write(0UL);w.Write(255u);return null;});}
            case 50:{uint fid=r.ReadUInt32(),dataOnly=r.ReadUInt32();return Reply(_=>{Need(dataOnly<=1,22);
                Need(fids.TryGetValue(fid,out var fObj),9);
                var f=fObj!;
                if(f.File!=null){VerifyOpenFile(f);return (f.Access&FileAccess.Write)==0?null:()=>RandomAccess.FlushToDisk(f.File);}
                var (_,pin)=GetWithPin(fid);Need(pin!.IsDir,9);return null;});}
            case 72:{uint fid=r.ReadUInt32();string name=Str(r);uint mode=r.ReadUInt32();r.ReadUInt32(); // inherited ACL; gid is not applied
                return Reply(w=>{Need(writable,30);var (pPin,_)=PrepareChild(w,Get(fid),name,mode,true);
                    return ()=>{int st=TryNtOpenRelative(pPin.Handle,name,0x001000A0u,FileShare.ReadWrite|FileShare.Delete,2u /* FILE_CREATE */,0x00204021u /* DIR | SYNC | BACKUP | OPEN_REPARSE_POINT */,0x10u,out var dh);
                        if(st<0)throw FileError(RtlNtStatusToDosError(st));dh.Dispose();};});}
            case 74:{uint oldDir=r.ReadUInt32();string oldName=Str(r);uint newDir=r.ReadUInt32();string newName=Str(r);
                return Reply(_=>{Need(writable,30);Need(oldName is not ("." or "..")&&newName is not ("." or ".."),22);
                    var (a,aPin)=GetWithPin(oldDir);var (b,bPin)=GetWithPin(newDir);Need(aPin!.IsDir&&bPin!.IsDir,20);
                    string from=Leaf(a.Name,oldName),to=Leaf(b.Name,newName);Need(a.Bound.Volume==b.Bound.Volume,18);
                    GuardLegacy(b.Name,true);
                    string key=Path.Join(PinKey(bPin!),newName);return ()=>Rename(a,from,b,to,key);});}
            case 76:{uint dfid=r.ReadUInt32();string name=Str(r);uint flags=r.ReadUInt32(); // Tunlinkat (AT_REMOVEDIR = 0x200)
                return Reply(w=>{Need(writable,30);Need(name is not ("." or "..")&&(flags&~0x200u)==0,22);
                    var (parent,pPin)=GetWithPin(dfid);Need(pPin!.IsDir,20);
                    ValidateLeafName(name);
                    string target=Path.Combine(parent.Name,name);
                    bool removeDir=(flags&0x200u)!=0;
                    int st=TryNtOpenRelative(pPin.Handle,name,0x00110080u /* SYNCHRONIZE | DELETE | FILE_READ_ATTRIBUTES */,FileShare.ReadWrite|FileShare.Delete,1u /* FILE_OPEN */,0x00204020u /* SYNC | BACKUP | OPEN_REPARSE_POINT */,0,out var h);
                    if(st<0){int dos=RtlNtStatusToDosError(st);throw dos is 2 or 3?new P9Exception(2):FileError(dos);}
                    extraHandles.Add(h);
                    Need(GetFileInformationByHandle(h,out var info),13);
                    bool isLink=(info.Attr&1024u)!=0;
                    if(isLink)Need(info.Links==1&&TryReadSafeRelativeSymlink(h,target,out _),13);
                    bool isDir=!isLink&&(info.Attr&16u)!=0;
                    if(!isDir&&!isLink)Need(info.Links==1,13);
                    if(removeDir)Need(isDir,20);
                    else Need(!isDir,21);
                    Need((info.Attr&(uint)FileAttributes.ReadOnly)==0,13);
                    var removedId=Identity(h);string removedKey=QidKey(h);
                    return ()=>{
                        byte del=1;
                        if(!SetDisposition(h,4,in del,1))throw FileError(Marshal.GetLastWin32Error());
                        h.Dispose();
                        ids.Remove(removedKey);
                        foreach(var f in fids.Values)if(f.Bound==removedId)f.Stale=true;
                    };});}
            case 120:{uint id=r.ReadUInt32();return Reply(_=>{var f=Get(id,false);return ()=>{f.File?.Dispose();fids.Remove(id);};});}
            default:throw new P9Exception(95);}
        }catch(Exception ex)when(ex is P9Exception or IOException or ArgumentException or UnauthorizedAccessException or NotSupportedException){
            int errno=ex switch{P9Exception x=>x.Err,FileNotFoundException or DirectoryNotFoundException=>2,UnauthorizedAccessException=>13,EndOfStreamException or DecoderFallbackException=>22,NotSupportedException=>95,_=>5};return Packet(7,tag,w=>w.Write((uint)errno));}
        finally{if(metric>=0)RecordMetric(metric,payload,Stopwatch.GetTimestamp()-metricStart);pendingIds.Clear();ReleasePins();}
    }
}
