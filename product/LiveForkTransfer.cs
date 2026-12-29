// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.MemoryMappedFiles;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

// Two one-shot endpoints. The launcher registers its CreateProcess result and the
// running broker claims it on a separate connection. No process handle crosses a pipe.
internal static class LiveForkTransfer
{
    internal sealed class Banks(SafeMemoryMappedFileHandle ram, SafeMemoryMappedFileHandle kernel,
        ulong[] words, ulong kernelBitmap, FileStream disk) : IDisposable
    {
        internal readonly SafeMemoryMappedFileHandle Ram = ram, Kernel = kernel;
        internal readonly ulong[] Words = words;
        internal readonly ulong KernelBitmap = kernelBitmap;
        internal readonly FileStream Disk = disk;
        public void Dispose() { Ram.Dispose(); Kernel.Dispose(); Disk.Dispose(); }
    }

    // Future durable checkpoints use the verified name to query the source volume.
    // FileStream(SafeFileHandle, ...) otherwise reports an unknown name.
    sealed class GrantedDisk(SafeFileHandle file, string name) : FileStream(file, FileAccess.ReadWrite, 4096, isAsync: false)
    {
        public override string Name => name;
    }

    sealed record Claim(string Name, LiveTicket Ticket, uint Pid, long Created);
    sealed record DiskId(ulong Volume, ulong Low, ulong High, long Length);
    sealed record Grant(DiskId Disk, ulong[] Words, ulong KernelBitmap);
    const int MaxWords = (Admission.MaxSupportedGuestRamMiB + 63) / 64;
    static UnauthorizedAccessException Denied() => new("live fork broker or binding mismatch");
    static string Endpoint(string id, string label, string sha)
    {
        if (!LiveGrants.ValidId(id) || !LiveMetadata.Digest(sha)) throw Denied();
        return $"chrix-fork-{id}-{Workspace.Name(label)}-{sha}";
    }

    static LiveTicket Ticket(Instance child, LiveOrigin origin)
    {
        if (!child.Live || !LiveGrants.ValidId(child.Id) || child.Id == origin.ParentId || !origin.Fork ||
            origin.AllocateOnConflict || !HotMachineStore.IsPrivate(Workspace.ExistingDir(origin.Parent), origin.Label) ||
            Workspace.PendingLive(Workspace.ExistingDir(child.Name)) is not { } ticket || ticket.InstanceId != child.Id ||
            ticket.Origin != origin || ticket.PublishByUtc.Kind != DateTimeKind.Utc || ticket.PublishByUtc <= DateTime.UtcNow)
            throw Denied();
        return ticket;
    }

    internal static IDisposable Publish(string parentId, string label, string envelopeSha,
        MemoryMappedFile ram, MemoryMappedFile kernel, ulong[] words, ulong kernelBitmap, FileStream disk)
    {
        string name = Endpoint(parentId, label, envelopeSha);
        if (words.Length is < 1 or > MaxWords || !disk.CanRead || !disk.CanWrite || disk.IsAsync) throw Denied();
        disk.Flush(false);
        disk.Position = 0;
        var grant = new Grant(Identify(disk.SafeFileHandle), words, kernelBitmap);
        var register = EnginePipe.Create(name + "-register", 1, message: false, first: true);
        try
        {
            var take = EnginePipe.Create(name, 1, message: false, first: true);
            try { return new Lease(ct => Serve(register, take, parentId, label, envelopeSha, ram, kernel, disk, grant, ct)); }
            catch { take.Dispose(); throw; }
        }
        catch { register.Dispose(); throw; }
    }

    sealed class Lease : IDisposable
    {
        readonly CancellationTokenSource stop = new(TimeSpan.FromSeconds(45));
        readonly Task serving;
        int disposed;
        internal Lease(Func<CancellationToken, Task> serve) => serving = serve(stop.Token);
        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            stop.Cancel();
            try { serving.GetAwaiter().GetResult(); }
            finally { stop.Dispose(); }
        }
    }

    static async Task Serve(NamedPipeServerStream register, NamedPipeServerStream take, string parentId,
        string label, string sha, MemoryMappedFile ram, MemoryMappedFile kernel, FileStream disk, Grant grant, CancellationToken ct)
    {
        using (ram) using (kernel) using (disk) using (register) using (take)
        try
        {
            await register.WaitForConnectionAsync(ct);
            int issuer = EnginePipe.ClientPid(register);
            using var launcher = Peer(issuer);
            var claim = await Read<Claim>(register, ct);
            var origin = claim.Ticket.Origin;
            if (origin.ParentId != parentId || origin.Label != label || origin.EnvelopeSha != sha ||
                claim.Pid is 0 or > int.MaxValue || !LiveGrants.ValidId(claim.Ticket.InstanceId)) throw Denied();
            var parent = Workspace.Get(origin.Parent, parentId);
            var child = Workspace.Get(claim.Name, claim.Ticket.InstanceId);
            if (Ticket(child, origin) != claim.Ticket || child.Architecture != parent.Architecture ||
                child.RootSha != parent.RootSha || Created(launcher) > claim.Created) throw Denied();
            await Ack(register, ct);

            await take.WaitForConnectionAsync(ct);
            if (!EnginePipe.ClientPid(take, (int)claim.Pid)) throw Denied();
            using var target = Peer((int)claim.Pid, duplicate: true);
            VerifyLaunch(target, issuer, claim, child);
            if (await Read<Claim>(take, ct) != claim) throw Denied();
            await Write(take, grant, ct);
            await ExpectAck(take, ct);
            if (Ticket(child, origin) != claim.Ticket || WaitForSingleObject(launcher, 0) != 258 ||
                WaitForSingleObject(target, 0) != 258 || !EnginePipe.ClientPid(take, (int)claim.Pid) ||
                Identify(disk.SafeFileHandle, child) != grant.Disk) throw Denied();
            ct.ThrowIfCancellationRequested();
            await SendHandles(take, target, ram.SafeMemoryMappedFileHandle, kernel.SafeMemoryMappedFileHandle, disk.SafeFileHandle, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception e) { Console.Error.WriteLine($"[live] fork transfer failed at {e.TargetSite?.Name} ({e.GetType().Name})"); }
    }

    internal static void Register(Instance child, LiveOrigin origin, uint pid, SafeProcessHandle process, CancellationToken cancel)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        var claim = new Claim(child.Name, Ticket(child, origin), pid, Created(process));
        using var pipe = Connect(origin, "-register", timeout.Token).GetAwaiter().GetResult();
        Write(pipe, claim, timeout.Token).GetAwaiter().GetResult();
        ExpectAck(pipe, timeout.Token).GetAwaiter().GetResult();
    }

    internal static Banks Take(Instance child, LiveOrigin origin)
    {
        using var timing = LiveTiming.Start("transferClaim");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var banks = Receive(child, origin, timeout.Token).GetAwaiter().GetResult();
        timing?.Step("received");
        return banks;
    }

    static async Task<Banks> Receive(Instance child, LiveOrigin origin, CancellationToken ct)
    {
        using var self = System.Diagnostics.Process.GetCurrentProcess();
        var claim = new Claim(child.Name, Ticket(child, origin), (uint)Environment.ProcessId, Created(self.SafeHandle));
        using var pipe = await Connect(origin, "", ct);
        await Write(pipe, claim, ct);
        var grant = await Read<Grant>(pipe, ct);
        if (grant.Words is not { Length: >= 1 and <= MaxWords } || grant.Disk == null ||
            Ticket(child, origin) != claim.Ticket) throw Denied();
        await Ack(pipe, ct);
        byte[] handles = new byte[24];
        await pipe.ReadExactlyAsync(handles, ct);
        var ram = new SafeMemoryMappedFileHandle();
        var kernel = new SafeMemoryMappedFileHandle();
        var file = new SafeFileHandle();
        FileStream? disk = null;
        try
        {
            Marshal.InitHandle(ram, (nint)BinaryPrimitives.ReadInt64LittleEndian(handles));
            Marshal.InitHandle(kernel, (nint)BinaryPrimitives.ReadInt64LittleEndian(handles.AsSpan(8)));
            Marshal.InitHandle(file, (nint)BinaryPrimitives.ReadInt64LittleEndian(handles.AsSpan(16)));
            if (ram.IsInvalid || kernel.IsInvalid || Identify(file, child) != grant.Disk ||
                Ticket(child, origin) != claim.Ticket) throw Denied();
            disk = new GrantedDisk(file, Workspace.OverlayPath(child.Name));
            disk.Position = 0;
            return new Banks(ram, kernel, grant.Words, grant.KernelBitmap, disk);
        }
        catch
        {
            ram.Dispose(); kernel.Dispose();
            if (disk != null) disk.Dispose(); else file.Dispose();
            throw;
        }
    }

    // Bind both clients to the existing parent control server before sending a
    // claim or interpreting any handle value in the receiving process.
    static async Task<NamedPipeClientStream> Connect(LiveOrigin origin, string suffix, CancellationToken ct)
    {
        static NamedPipeClientStream Client(string name) => new(".", name, PipeDirection.InOut,
            Chrix.Sdk.LocalPipePeer.Options, TokenImpersonationLevel.Identification);
        var parent = Workspace.Get(origin.Parent, origin.ParentId);
        using var control = Client(Workspace.Pipe(parent));
        await control.ConnectAsync(3000, ct);
        Chrix.Sdk.LocalPipePeer.Verify(control);
        if (!GetNamedPipeServerProcessId(control.SafePipeHandle, out uint pid) || pid > int.MaxValue) throw Denied();
        using var broker = Peer((int)pid);
        var pipe = Client(Endpoint(origin.ParentId, origin.Label, origin.EnvelopeSha) + suffix);
        try
        {
            await pipe.ConnectAsync(3000, ct);
            Chrix.Sdk.LocalPipePeer.Verify(pipe);
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint owner) || owner != pid ||
                WaitForSingleObject(broker, 0) != 258) throw Denied();
            return pipe;
        }
        catch { pipe.Dispose(); throw; }
    }

    static async Task<T> Read<T>(Stream pipe, CancellationToken ct) where T : class
    {
        byte[] size = new byte[4];
        await pipe.ReadExactlyAsync(size, ct);
        int n = BinaryPrimitives.ReadInt32LittleEndian(size);
        if (n is < 1 or > 8192) throw Denied();
        byte[] data = new byte[n];
        await pipe.ReadExactlyAsync(data, ct);
        return JsonSerializer.Deserialize<T>(data) ?? throw Denied();
    }
    static async Task Write<T>(Stream pipe, T message, CancellationToken ct)
    {
        byte[] data = JsonSerializer.SerializeToUtf8Bytes(message);
        if (data.Length > 8192) throw Denied();
        byte[] size = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(size, data.Length);
        await pipe.WriteAsync(size, ct);
        await pipe.WriteAsync(data, ct);
    }
    static ValueTask Ack(Stream pipe, CancellationToken ct) => pipe.WriteAsync(new byte[] { 1 }, ct);
    static async Task ExpectAck(Stream pipe, CancellationToken ct)
    {
        byte[] b = new byte[1];
        await pipe.ReadExactlyAsync(b, ct);
        if (b[0] != 1) throw Denied();
    }

    static async Task SendHandles(Stream pipe, SafeProcessHandle target, SafeMemoryMappedFileHandle ram,
        SafeMemoryMappedFileHandle kernel, SafeFileHandle file, CancellationToken ct)
    {
        const uint sectionRead = 1 | 4; // SECTION_QUERY | SECTION_MAP_READ
        const uint sameAccess = 2;     // the original exclusive RW disk, including its sharing mode
        nint Copy(SafeHandle handle, uint access, uint flags) =>
            DuplicateHandle(-1, handle, target, out nint value, access, false, flags) ? value : throw Denied();
        byte[] data = new byte[24];
        nint r = 0, k = 0, d = 0;
        try
        {
            r = Copy(ram, sectionRead, 0);
            k = Copy(kernel, sectionRead, 0);
            d = Copy(file, 0, sameAccess);
            BinaryPrimitives.WriteInt64LittleEndian(data, r);
            BinaryPrimitives.WriteInt64LittleEndian(data.AsSpan(8), k);
            BinaryPrimitives.WriteInt64LittleEndian(data.AsSpan(16), d);
            ct.ThrowIfCancellationRequested();
        }
        catch
        {
            if (r != 0) CloseRemote(target, r, 0, 0, 0, false, 1);
            if (k != 0) CloseRemote(target, k, 0, 0, 0, false, 1);
            if (d != 0) CloseRemote(target, d, 0, 0, 0, false, 1);
            throw;
        }
        // Once the write starts the receiver might already own/reuse the values.
        // A truncated handoff fails --serve and the launcher retires that process.
        await pipe.WriteAsync(data, ct);
    }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern bool DuplicateHandle(nint source, SafeHandle handle, SafeProcessHandle target, out nint result, uint access, bool inherit, uint flags);
    [DllImport("kernel32.dll", EntryPoint = "DuplicateHandle", ExactSpelling = true)]
    static extern bool CloseRemote(SafeProcessHandle source, nint handle, nint target, nint result, uint access, bool inherit, uint flags);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern bool GetProcessTimes(SafeProcessHandle process, out long created, out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern uint WaitForSingleObject(SafeProcessHandle process, uint timeout);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, StringBuilder path, ref uint size);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern bool GetTokenInformation(SafeAccessTokenHandle token, int kind, nint data, int size, out int returned);
    [DllImport("ntdll.dll", ExactSpelling = true)]
    static extern int NtQueryInformationProcess(SafeProcessHandle process, int kind, nint buffer, int size, out int used);

    static long Created(SafeProcessHandle process) =>
        GetProcessTimes(process, out long value, out _, out _, out _) && value > 0 ? value : throw Denied();

    // Check the actual process token, including logon and mandatory integrity.
    // Enabled privileges can differ while the broker has a scheduling boost.
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    sealed record Identity(SecurityIdentifier User, long Logon, SecurityIdentifier Integrity,
        int Session, int Elevated, int Restricted, int UiAccess);
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    static Identity Identify(WindowsIdentity identity)
    {
        nint buffer = Marshal.AllocHGlobal(256);
        try
        {
            int Query(int kind)
            {
                int capacity = kind == 20 ? 4 : 256; // TokenElevation requires its exact ABI size.
                if (!GetTokenInformation(identity.AccessToken, kind, buffer, capacity, out int bytes) || bytes < 1) throw Denied();
                if (kind == 21 && bytes == 1) return Marshal.ReadByte(buffer); // BOOLEAN TokenHasRestrictions
                if (bytes < (kind == 10 ? 16 : kind == 25 ? IntPtr.Size : 4)) throw Denied();
                return Marshal.ReadInt32(buffer);
            }
            Query(10); // TOKEN_STATISTICS.AuthenticationId follows TokenId
            long logon = Marshal.ReadInt64(buffer, 8);
            Query(25); // TOKEN_MANDATORY_LABEL.Label.Sid
            var level = new SecurityIdentifier(Marshal.ReadIntPtr(buffer));
            if (Query(29) != 0) throw Denied(); // TokenIsAppContainer
            return new(identity.User ?? throw Denied(), logon, level, Query(12), Query(20), Query(21), Query(26));
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }
    static SafeProcessHandle Peer(int pid, bool duplicate = false) => OperatingSystem.IsWindows()
        ? WindowsPeer(pid, duplicate) : throw new PlatformNotSupportedException();

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    static SafeProcessHandle WindowsPeer(int pid, bool duplicate)
    {
        // SYNCHRONIZE + QUERY_LIMITED_INFORMATION, with DUP_HANDLE and
        // QUERY_INFORMATION (process ancestry) only for the verified receiver PID.
        if (pid <= 0 || pid == Environment.ProcessId) throw Denied();
        var process = OpenProcess(0x101000u | (duplicate ? 0x440u : 0u), false, pid);
        try
        {
            var image = new StringBuilder(32768);
            uint size = (uint)image.Capacity;
            if (process.IsInvalid || WaitForSingleObject(process, 0) != 258 ||
                !QueryFullProcessImageNameW(process, 0, image, ref size) ||
                !string.Equals(image.ToString(), Environment.ProcessPath, StringComparison.OrdinalIgnoreCase) ||
                !OpenProcessToken(process, 8, out var token)) throw Denied();
            using (token)
            using (var peer = new WindowsIdentity(token.DangerousGetHandle()))
            using (var self = WindowsIdentity.GetCurrent())
                if (Identify(peer) != Identify(self)) throw Denied();
            return process;
        }
        catch { process.Dispose(); throw; }
    }

    static void VerifyLaunch(SafeProcessHandle target, int issuer, Claim claim, Instance child)
    {
        if (Created(target) != claim.Created) throw Denied();
        // ProcessBasicInformation pins the OS-reported creator. For framework-
        // dependent builds dotnet.exe alone does not identify the managed CLI.
        string command = LiveCli.BrokerCommand(Environment.ProcessPath ?? throw Denied(), child).ToString();
        int capacity = Math.Max(128, 2 * command.Length + 64);
        nint data = Marshal.AllocHGlobal(capacity);
        try
        {
            if (NtQueryInformationProcess(target, 0, data, 6 * IntPtr.Size, out int used) != 0 || used != 6 * IntPtr.Size ||
                Marshal.ReadIntPtr(data, 5 * IntPtr.Size) != issuer ||
                NtQueryInformationProcess(target, 60, data, capacity, out used) != 0 || used < 2 * IntPtr.Size || used > capacity)
                throw Denied();
            int bytes = (ushort)Marshal.ReadInt16(data);
            nint text = Marshal.ReadIntPtr(data, IntPtr.Size);
            if (bytes != command.Length * 2 || text < data + 2 * IntPtr.Size || text > data + used - bytes ||
                !string.Equals(Marshal.PtrToStringUni(text, bytes / 2), command, StringComparison.OrdinalIgnoreCase)) throw Denied();
        }
        finally { Marshal.FreeHGlobal(data); }
    }

    [StructLayout(LayoutKind.Sequential)] struct FileId { internal ulong Volume, Low, High; }
    [StructLayout(LayoutKind.Sequential)] struct StandardInfo
    {
        internal long Allocated, Length;
        internal uint Links;
        internal byte DeletePending, Directory;
    }
    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true)]
    static extern bool GetId(SafeFileHandle file, int kind, out FileId id, int bytes);
    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true)]
    static extern bool GetStandard(SafeFileHandle file, int kind, out StandardInfo info, int bytes);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint capacity, uint flags);

    // A path-only check can follow a replacement after the stage is renamed.
    // Compare the original volume + 128-bit ID and the handle's current name on
    // both sides, without opening another data handle or trusting FileStream.Name.
    static DiskId Identify(SafeFileHandle file, Instance? child = null)
    {
        if (file.IsInvalid || !GetId(file, 18, out var id, Marshal.SizeOf<FileId>()) || id.Volume == 0 || (id.Low | id.High) == 0 ||
            !GetStandard(file, 1, out var info, Marshal.SizeOf<StandardInfo>()) || info.Links != 1 || info.DeletePending != 0 ||
            info.Directory != 0 || info.Length is <= 0 or > Workspace.MaxDiskBytes || info.Length % 512 != 0 ||
            File.GetAttributes(file).HasFlag(FileAttributes.ReparsePoint)) throw Denied();
        if (child != null)
        {
            var path = new StringBuilder(32768);
            uint n = GetFinalPathNameByHandleW(file, path, (uint)path.Capacity, 0);
            string expected = Path.GetFullPath(Workspace.OverlayPath(child.Name));
            if (!expected.StartsWith(@"\\?\", StringComparison.Ordinal)) expected = @"\\?\" + expected;
            if (n == 0 || n >= path.Capacity || !string.Equals(path.ToString(), expected, StringComparison.OrdinalIgnoreCase))
                throw Denied();
        }
        return new(id.Volume, id.Low, id.High, info.Length);
    }
}
