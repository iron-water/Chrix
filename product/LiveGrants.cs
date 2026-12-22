// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

// Host-only authorization registry. Public RPC can bind a preapproved object, never issue one.
// The caller owns the machine lease + expected-id check for mutations of an existing instance.
// Nothing here treats a checkpoint, a grantRef, CLI compatibility, or a same-user client as approval.
internal static class LiveGrants
{
    internal sealed record PermissionRef(string Kind, string GrantRef);
    internal sealed record RootIdentity(string VolumeSerial, string FileId);
    internal sealed record ShareRef(uint Slot, string MountTag, string GuestPath, string GrantRef, string Mode, RootIdentity RootIdentity);
    internal sealed record ShareBinding(ShareRef Reference, string HostPath);
    internal sealed class UnsupportedMountException() : IOException("This guest supports a single host 9P mount at /mnt/host or /mnt/a through /mnt/z.") { }
    // Host broker launch state, never serialize this object to a checkpoint or public RPC.
    internal sealed record LaunchGrants(PermissionRef[] Permissions, ShareBinding[] Shares, string[]? HostCommands,
        bool AllowShm, EgressPolicyOptions? Egress, ComputeBridgeOptions? Compute);

    sealed record HostShare(string HostPath, ShareRef Reference);
    internal sealed record HandlerProcess(int Pid, long CreationTime)
    {
        internal static HandlerProcess? Identify(int pid)
        {
            if (pid <= 0) return null;
            try
            {
                using var process = System.Diagnostics.Process.GetProcessById(pid);
                long created = process.StartTime.ToUniversalTime().ToFileTimeUtc();
                return process.HasExited ? null : new(pid, created);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            { return null; }
        }
    }
    sealed record Permit(string[]? Commands = null, string[]? EgressHosts = null, ComputeBridgeOptions? Compute = null,
                         HandlerProcess? Handler = null);
    sealed record Entry(string Id, string Name, string InstanceId, string Kind, bool Active, HostShare? Share, Permit? Permit);
    sealed record Store(int Version, string Sid, string MachineGuid, RootIdentity Root, List<Entry> Entries);

    internal const int MaxShares = 16, MaxPermissions = 256;
    const int MaxEntries = 4096, MaxStoreBytes = 8 * 1024 * 1024;
    const string ShareKind = "share", EngineShareKind = "engineShare", IsolatedShareKind = "isolatedShare", ShareTag = "host";
    const uint ShareSlot = 4;
    static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };
    static readonly Regex DnsLabel = new(@"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z", RegexOptions.CultureInvariant);
    static readonly Regex ReservedLeaf = new(@"\A(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³])\z",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);
    static ReadOnlySpan<byte> SealDomain => "chrix-live-grants-1\0"u8;

    internal static bool ValidId(string? value) => value is { Length: 32 } &&
        value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f') && value.Any(c => c != '0');
    static string FreshId() => Guid.NewGuid().ToString("N");
    static bool PermissionKind(string kind) => kind is "hostCommands" or "egress" or "sharedMemory" or "compute";
    static bool IsMode(string? mode) => mode is "ro" or "rw";
    static string IntersectMode(string a, string b) => a == "ro" || b == "ro" ? "ro" : "rw";
    static bool Owned(Entry entry, Instance x) => entry.InstanceId == x.Id && entry.Name == x.Name;
    static IEnumerable<Entry> Active(Store store, Instance instance) => store.Entries.Where(x => x.Active && Owned(x, instance));
    static InvalidDataException Deny() => new("Host authorization is missing, invalid, or changed.");
    static void RequireMachine(Instance x)
    {
        if (!ValidId(x.Id) || Workspace.Name(x.Name) != x.Name) throw Deny();
    }

    // Frozen metadata reserves more slots, but the current boot package exposes one device and
    // these mount points only. Reject at approval/bind, not after reporting an effective share.
    internal static string MountArgument(ShareRef share) => MountArgument(share.Slot, share.MountTag, share.GuestPath, share.Mode);

    static string MountArgument(uint slot, string tag, string path, string mode)
    {
        if (!IsMode(mode)) throw new ArgumentException("Invalid share mode.");
        if (slot != ShareSlot || tag != ShareTag ||
            (path != "/mnt/host" && !(path.Length == 6 && path.StartsWith("/mnt/", StringComparison.Ordinal) && path[5] is >= 'a' and <= 'z')))
            throw new UnsupportedMountException();
        return $" chrix.share={mode}:{path[5..]}";
    }

    // No device, UNC, alternate stream, traversal, or ambiguous DOS names. Hold every directory
    // in root-to-leaf order with OPEN_REPARSE_POINT and without DELETE sharing during inspection.
    static string LocalDirectoryPath(string raw)
    {
        var path = raw.Replace('/', '\\');
        if (path.Length is < 3 or > 4096 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\' ||
            path.Any(char.IsControl)) throw new ArgumentException("Expected an absolute local Windows path.");
        path = Path.TrimEndingDirectorySeparator(path);
        foreach (string part in path.Length == 3 ? [] : path[3..].Split('\\'))
        {
            if (part.Length is < 1 or > 255 || part[^1] is '.' or ' ' || part.IndexOfAny([':', '*', '?', '"', '<', '>', '|']) >= 0 ||
                ReservedLeaf.IsMatch(part.Split('.', 2)[0].TrimEnd(' ')))
                throw new ArgumentException("Invalid Windows directory component.");
        }
        return char.ToUpperInvariant(path[0]) + path[1..];
    }

    static IEnumerable<string> ProtectedRoots() => new[] { Workspace.Home, AppContext.BaseDirectory,
        Environment.GetFolderPath(Environment.SpecialFolder.Windows) }.Where(p => p.Length != 0)
        .Select(p => LocalDirectoryPath(Path.GetFullPath(p)));

    static void CheckDisjoint(string share, string protectedRoot)
    {
        static bool Within(string path, string root) => path.Equals(root, StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith(root.EndsWith('\\') ? root : root + "\\", StringComparison.OrdinalIgnoreCase);
        if (Within(share, protectedRoot) || Within(protectedRoot, share)) throw Deny();
    }

    static string SharePath(string raw)
    {
        string host = LocalDirectoryPath(raw);
        if (host.Length == 3) throw Deny();
        // All callers use this canonical host spelling as a pre-open check; ObserveRoot repeats
        // the check after opening every ancestor with OPEN_REPARSE_POINT.
        foreach (string guarded in ProtectedRoots()) CheckDisjoint(host, guarded);
        return host;
    }

    [StructLayout(LayoutKind.Sequential)] struct NativeId { internal ulong Volume, Low, High; }
    [StructLayout(LayoutKind.Sequential)] struct NativeStandard
    {
        internal long AllocationSize, EndOfFile;
        internal uint NumberOfLinks;
        internal byte DeletePending, Directory;
    }
    [StructLayout(LayoutKind.Sequential)] struct NativeAttrs { internal uint Attributes, Tag; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, nint security, uint creation, uint flags, nint template);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, out NativeId id, uint size);
    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true, SetLastError = true)]
    static extern bool GetStandard(SafeFileHandle handle, int infoClass, out NativeStandard info, uint size);
    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true, SetLastError = true)]
    static extern bool GetAttrs(SafeFileHandle handle, int infoClass, out NativeAttrs info, uint size);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern uint GetFileType(SafeFileHandle handle);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern uint GetDriveTypeW(string drive);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint capacity, uint flags);

    static void ValidateHandle(SafeFileHandle handle, bool directory)
    {
        if (handle.IsInvalid || GetFileType(handle) != 1 ||
            !GetAttrs(handle, 9, out var attrs, (uint)Marshal.SizeOf<NativeAttrs>()) ||
            (attrs.Attributes & (uint)FileAttributes.ReparsePoint) != 0 ||
            !GetStandard(handle, 1, out var info, (uint)Marshal.SizeOf<NativeStandard>()) ||
            (info.Directory != 0) != directory || info.DeletePending != 0 || (!directory && info.NumberOfLinks != 1))
            throw Deny();
    }

    static RootIdentity Identify(SafeFileHandle handle)
    {
        if (!GetFileInformationByHandleEx(handle, 18, out var id, (uint)Marshal.SizeOf<NativeId>()) ||
            id.Volume == 0 || (id.Low | id.High) == 0) throw Deny();
        Span<byte> bytes = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(bytes, id.Low);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes[8..], id.High);
        return new(id.Volume.ToString("x16", CultureInfo.InvariantCulture), Convert.ToHexStringLower(bytes));
    }

    sealed class Pin : IDisposable
    {
        readonly List<SafeFileHandle> handles = [];
        internal SafeFileHandle Leaf => handles[^1];
        internal Pin(string path)
        {
            var parts = new Stack<string>();
            for (string? part = LocalDirectoryPath(path); part != null; part = Path.GetDirectoryName(part)) parts.Push(part);
            try
            {
                foreach (string part in parts)
                {
                    SafeFileHandle handle = CreateFileW(part, 0xa0, FileShare.ReadWrite, 0, 3, 0x0220_0000, 0);
                    handles.Add(handle);
                    ValidateHandle(handle, directory: true);
                }
            }
            catch { Dispose(); throw; }
        }
        public void Dispose() { for (int i = handles.Count - 1; i >= 0; --i) handles[i].Dispose(); }
    }

    static string CanonicalDirectory(SafeFileHandle handle)
    {
        // FILE_NAME_NORMALIZED | VOLUME_NAME_GUID also catches different drive aliases on
        // the same volume (and expands 8.3 names). This value never leaves the host registry.
        var path = new StringBuilder(4096);
        uint count = GetFinalPathNameByHandleW(handle, path, (uint)path.Capacity, 1);
        if (count == 0 || count >= path.Capacity) throw Deny();
        string canonical = path.ToString();
        if (!canonical.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase)) throw Deny();
        return canonical.TrimEnd('\\');
    }

    static RootIdentity ObserveRoot(string path)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (GetDriveTypeW(path[..3]) != 3) throw Deny(); // local fixed volume only
        using var pin = new Pin(path);
        CheckProtectedRoots(pin.Leaf);
        return Identify(pin.Leaf);
    }

    static void CheckProtectedRoots(SafeFileHandle handle)
    {
        string canonical = CanonicalDirectory(handle);
        foreach (string guarded in ProtectedRoots())
        {
            using var boundary = new Pin(guarded);
            CheckDisjoint(canonical, CanonicalDirectory(boundary.Leaf));
        }
    }

    // The broker calls this on the actual NinePShare root anchor (not a second path reopen) before
    // enabling 9P traffic. Keep checking the NinePShare name/delete-pending guard during use.
    internal static void VerifyShareAnchor(ShareRef expected, SafeFileHandle anchor)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        ValidateHandle(anchor, directory: true);
        if (Identify(anchor) != expected.RootIdentity) throw Deny();
        CheckProtectedRoots(anchor);
    }

    static FileAttributes? Attributes(string path)
    {
        try { return File.GetAttributes(path); }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return null; }
    }

    [SupportedOSPlatform("windows")]
    static SecurityIdentifier Owner()
    {
        using var user = WindowsIdentity.GetCurrent();
        return user.User ?? throw Deny();
    }

    [SupportedOSPlatform("windows")]
    static void CheckPrivate(DirectoryInfo dir, SecurityIdentifier user)
    {
        var acl = dir.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        if (!acl.AreAccessRulesProtected || !user.Equals(acl.GetOwner(typeof(SecurityIdentifier)))) throw Deny();
        var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
        // New files inherit this private directory ACL; no other identity may read approvals or
        // point the broker at a replacement ledger. A foreign/inherited allow entry fails closed.
        if (!rules.Any(r => r.AccessControlType == AccessControlType.Allow && r.IdentityReference.Equals(user)) ||
            rules.Any(r => r.AccessControlType == AccessControlType.Allow && !r.IdentityReference.Equals(user))) throw Deny();
    }

    [SupportedOSPlatform("windows")]
    static void CreatePrivate(DirectoryInfo dir, SecurityIdentifier user)
    {
        var acl = new DirectorySecurity();
        acl.SetOwner(user);
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        acl.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        dir.Create(acl);
    }

    [SupportedOSPlatform("windows")]
    static string HostId()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography", writable: false);
        return Guid.TryParse(key?.GetValue("MachineGuid") as string, out var id) && id != Guid.Empty ? id.ToString("N") : throw Deny();
    }

    static SafeFileHandle LockStore(string path)
    {
        long until = Environment.TickCount64 + 3000;
        while (true)
        {
            var h = CreateFileW(path, 0xc000_0000, FileShare.None, 0, 4, 0x0020_0080, 0); // OPEN_ALWAYS | OPEN_REPARSE_POINT
            if (!h.IsInvalid)
            {
                try { ValidateHandle(h, directory: false); return h; }
                catch { h.Dispose(); throw; }
            }
            int error = Marshal.GetLastPInvokeError();
            h.Dispose();
            if (error != 32 || Environment.TickCount64 >= until) throw new IOException("Host authorization registry unavailable.");
            Thread.Sleep(20);
        }
    }

    static byte[] Digest(byte[] raw)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        sha.AppendData(SealDomain);
        sha.AppendData(raw);
        return sha.GetHashAndReset();
    }

    [SupportedOSPlatform("windows")]
    static Store ReadStore(string file, SecurityIdentifier user, RootIdentity root)
    {
        var empty = new Store(1, user.Value, HostId(), root, []);
        if (Attributes(file) == null) return empty;
        using var handle = CreateFileW(file, 0x8000_0000, FileShare.Read, 0, 3, 0x0020_0080, 0);
        ValidateHandle(handle, directory: false);
        using var input = new FileStream(handle, FileAccess.Read);
        if (input.Length is < 8 or > MaxStoreBytes) throw Deny();
        Span<byte> length = stackalloc byte[4];
        input.ReadExactly(length);
        int sealBytes = BinaryPrimitives.ReadInt32LittleEndian(length);
        if (sealBytes is < 1 or > 4096 || input.Length <= 4 + sealBytes) throw Deny();
        byte[] seal = new byte[sealBytes], raw = new byte[input.Length - 4 - sealBytes];
        input.ReadExactly(seal);
        input.ReadExactly(raw);
        if (!CryptographicOperations.FixedTimeEquals(SecretVault.UnprotectDpapi(seal), Digest(raw))) throw Deny();
        var found = JsonSerializer.Deserialize<Store>(raw, Json) ?? throw Deny();
        if (found.Version != empty.Version || found.Sid != empty.Sid || found.MachineGuid != empty.MachineGuid ||
            found.Root != empty.Root || found.Entries == null || found.Entries.Count > MaxEntries ||
            found.Entries.Select(x => x.Id).Distinct(StringComparer.Ordinal).Count() != found.Entries.Count) throw Deny();
        foreach (var entry in found.Entries)
            if (!ValidId(entry.Id) || !ValidId(entry.InstanceId) || (entry.Kind is ShareKind or EngineShareKind or IsolatedShareKind
                ? entry.Permit != null || entry.Share?.Reference.GrantRef != entry.Id || entry.Kind != ShareKind && entry.Active
                : !PermissionKind(entry.Kind) || entry.Permit == null || entry.Share != null)) throw Deny();
        return found;
    }

    static void WriteStore(string file, Store ledger)
    {
        if (ledger.Entries.Count > MaxEntries) throw new IOException("Host authorization registry capacity reached.");
        byte[] raw = JsonSerializer.SerializeToUtf8Bytes(ledger, Json), seal = SecretVault.ProtectDpapi(Digest(raw));
        if (raw.Length + seal.Length + 4 > MaxStoreBytes) throw new IOException("Host authorization registry capacity reached.");
        string temp = file + "." + FreshId() + ".part";
        bool owned = false;
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                owned = true;
                Span<byte> length = stackalloc byte[4];
                BinaryPrimitives.WriteInt32LittleEndian(length, seal.Length);
                output.Write(length); output.Write(seal); output.Write(raw); output.Flush(flushToDisk: true);
            }
            File.Move(temp, file, overwrite: true);
            owned = false;
        }
        finally { if (owned) File.Delete(temp); }
    }

    static T Use<T>(bool create, Func<Store, (T Result, bool Saved)> work)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Host authorization requires Windows.");
        string home = LocalDirectoryPath(Path.GetFullPath(Workspace.Home));
        var dir = new DirectoryInfo(Path.Combine(home, ".live-grants"));
        if (!create && Attributes(dir.FullName) == null)
        {
            // Empty reads do not create persistent files or authorize any resource. Existing
            // instance mutations still require their external machine lease.
            var (result, saved) = work(new Store(1, "", "", new("", ""), []));
            if (saved) throw new InvalidOperationException("Cannot persist an absent host registry.");
            return result;
        }
        using var homePin = new Pin(home);
        var user = Owner();
        if (create && Attributes(dir.FullName) == null) CreatePrivate(dir, user);
        using var dirPin = new Pin(dir.FullName);
        CheckPrivate(dir, user);
        using var lease = LockStore(Path.Combine(dir.FullName, "registry.lock"));
        string file = Path.Combine(dir.FullName, "registry.bin");
        var ledger = ReadStore(file, user, Identify(dirPin.Leaf));
        var transaction = work(ledger);
        if (transaction.Saved) WriteStore(file, ledger);
        return transaction.Result;
    }

    static string[] VetHostCommands(string[] commands)
    {
        if (commands.Length is < 1 or > 32) throw new ArgumentException("Expected up to 32 explicitly selected host aliases.");
        var aliases = new HashSet<string>(StringComparer.Ordinal);
        foreach (string command in commands)
        {
            int eq = command.IndexOf('=');
            if (eq < 1 || command[(eq + 1)..] is not ("callback" or "builtin:echo" or "builtin:upper" or "builtin:sha256" or "builtin:time"))
                throw new ArgumentException("Only callback or explicit broker built-ins are supported by these grants.");
            string alias = command[..eq];
            if (alias.Any(char.IsControl)) throw new ArgumentException("Invalid host command alias.");
            try { HostCommandBroker.ValidateName(alias); }
            catch (ArgumentException) { throw new ArgumentException("Invalid host command alias."); }
            if (!aliases.Add(alias)) throw new ArgumentException("Duplicate host command alias.");
        }
        return commands.ToArray();
    }

    static string[] VetEgress(string[] hosts)
    {
        if (hosts.Length is < 1 or > 64) throw new ArgumentException("Expected up to 64 exact egress destinations.");
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (string raw in hosts)
        {
            string host = raw.ToLowerInvariant();
            if (IPAddress.TryParse(host, out var ip))
            {
                if (ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != host ||
                    ip.GetAddressBytes()[0] is 0 or >= 224) throw new ArgumentException("Expected exact unicast IPv4 or DNS host.");
            }
            else if (host.Length > 253 || !host.Contains('.') || !host.Split('.').All(DnsLabel.IsMatch))
                throw new ArgumentException("Expected exact unicast IPv4 or DNS host.");
            if (!result.Add(host)) throw new ArgumentException("Duplicate egress destination.");
        }
        return result.Order(StringComparer.Ordinal).ToArray();
    }

    static ComputeBridgeOptions VetCompute(ComputeBridgeOptions opt)
    {
        ComputeEndpointSpec[] endpoints;
        try { endpoints = HostComputeBridge.ParseEndpoints(opt.Endpoints); }
        catch (ArgumentException) { throw new ArgumentException("Invalid compute grant endpoint."); }
        if (opt.MaxConcurrency is < 1 or > HostComputeBridge.MaxAllowedConcurrency ||
            opt.MaxRps is < 1 or > HostComputeBridge.MaxAllowedRps ||
            opt.MaxRequestBytes is < 1024 or > HostComputeBridge.MaxAllowedRequestBytes ||
            opt.MaxResponseBytes is < 1024 or > HostComputeBridge.MaxAllowedResponseBytes ||
            opt.TimeoutSec is < 1 or > HostComputeBridge.MaxAllowedTimeoutSec) throw new ArgumentException("Compute grant exceeds broker quotas.");
        var canonical = endpoints.Select(x => FormattableString.Invariant($"{x.Name}={x.Scheme}://127.0.0.1:{x.HostPort}{x.PathPrefix}@{x.GuestPort}")).ToArray();
        return opt with { Endpoints = canonical };
    }

    static LaunchGrants Build(IEnumerable<Entry> entries, bool checkRoots)
    {
        var permissions = new List<PermissionRef>();
        var shares = new List<ShareBinding>();
        var commands = new List<string>();
        EgressPolicyOptions? egress = null;
        ComputeBridgeOptions? compute = null;
        bool shm = false;
        foreach (var entry in entries.OrderBy(e => e.Id, StringComparer.Ordinal))
        {
            if (entry.Share is { } share)
            {
                var r = share.Reference;
                _ = MountArgument(r);
                if (shares.Count != 0 ||
                    checkRoots && ObserveRoot(SharePath(share.HostPath)) != r.RootIdentity) throw Deny();
                shares.Add(new(r, share.HostPath));
                continue;
            }

            var p = entry.Permit ?? throw Deny();
            switch (entry.Kind)
            {
                case "hostCommands": commands.AddRange(VetHostCommands(p.Commands ?? throw Deny())); break;
                case "egress" when egress == null:
                    egress = new EgressPolicyOptions(Mode: "strict", AllowRules: VetEgress(p.EgressHosts ?? throw Deny()), BlockDirectEgress: true);
                    break;
                case "sharedMemory" when !shm: shm = true; break;
                case "compute" when compute == null: compute = VetCompute(p.Compute ?? throw Deny()); break;
                default: throw Deny();
            }
            permissions.Add(new(entry.Kind, entry.Id));
        }
        if (permissions.Count > MaxPermissions || shares.Count > MaxShares || compute is { EnableShm: true } && !shm) throw Deny();
        return new(permissions.ToArray(), shares.OrderBy(s => s.Reference.Slot).ToArray(),
            commands.Count == 0 ? null : VetHostCommands(commands.ToArray()), shm, egress, compute);
    }

    static string Issue(Instance machine, string kind, Permit? permit, HostShare? share)
    {
        RequireMachine(machine);
        // Called only by trusted host operator approval; compatibility and Machine API do not call it.
        using var machineLease = Workspace.AcquireLease(machine.Name);
        _ = Workspace.Get(machine.Name, machine.Id);
        return Use(create: true, store =>
        {
            string id = FreshId();
            if (share != null)
            {
                if (ObserveRoot(SharePath(share.HostPath)) != share.Reference.RootIdentity ||
                    store.Entries.Any(x => Owned(x, machine) && x.Share?.Reference.GuestPath == share.Reference.GuestPath)) throw Deny();
                share = share with { Reference = share.Reference with { GrantRef = id } };
            }
            store.Entries.Add(new(id, machine.Name, machine.Id, kind, false, share, permit));
            return (id, true);
        });
    }

    static HostShare NewHostShare(string hostPath, string guestPath, string mode, uint slot, string mountTag)
    {
        _ = MountArgument(slot, mountTag, guestPath, mode);
        string host = SharePath(hostPath);
        return new(host, new(slot, mountTag, guestPath, "", mode, ObserveRoot(host)));
    }

    internal static string ApproveShare(Instance x, string hostPath, string guestPath, string mode, uint slot = ShareSlot, string mountTag = ShareTag) =>
        Issue(x, ShareKind, null, NewHostShare(hostPath, guestPath, mode, slot, mountTag));

    static Permit CallbackGrant(string[] commands, int pid)
    {
        var specs = VetHostCommands(commands);
        if (specs.Any(s => !s.EndsWith("=callback", StringComparison.Ordinal)))
            throw new ArgumentException("A client binding accepts callback aliases only.");
        return new(Commands: specs, Handler: HandlerProcess.Identify(pid) ?? throw Deny());
    }

    internal static PermissionRef ApproveCallbacks(Instance x, string[] commands, int pid) =>
        new("hostCommands", Issue(x, "hostCommands", CallbackGrant(commands, pid), null));

    // A saved grant ID is only a lookup key. It does not convey permission to
    // dequeue stdin. The operator binds the handler's exact process generation.
    internal static string[] CallbackAliases(Instance x, HandlerProcess client, string grantRef)
    {
        if (!ValidId(grantRef) || client != HandlerProcess.Identify(client.Pid)) return [];
        return Use<string[]>(false, store =>
        {
            var entry = Active(store, x).SingleOrDefault(e => e.Kind == "hostCommands" && e.Id == grantRef);
            if (entry?.Permit is not { Handler: { } handler, Commands: { } specs } || handler != client)
                return (Array.Empty<string>(), false);
            return (VetHostCommands(specs).Where(s => s.EndsWith("=callback", StringComparison.Ordinal))
                .Select(s => s[..s.IndexOf('=')]).ToArray(), false);
        });
    }

    internal static bool HasHandler(Instance x) => Use(false, store =>
        (Active(store, x).Any(e => e.Kind == "hostCommands" && e.Permit?.Handler != null), false));

    // Separate P1 operator approvals, never activated as generic machine shares. A Docker
    // bind gets an independent guest alias each time, but must retain this exact root ID.
    internal static string[] InstallEngineShares(Instance machine, EngineApproval[] requested)
    {
        RequireMachine(machine);
        if (machine.DockerEngine == null || requested.Length > MaxShares) throw Deny();
        if (requested.Length == 0) return [];
        var shares = requested.Select(p => p != null && IsMode(p.Mode)
            ? NewHostShare(p.HostPath, "/mnt/host", p.Mode, ShareSlot, ShareTag) : throw Deny()).ToArray();
        if (shares.Select(p => p.Reference.RootIdentity).Distinct().Count() != shares.Length) throw Deny();
        return Use(true, store =>
        {
            if (store.Entries.Any(e => Owned(e, machine))) throw Deny();
            string[] ids = new string[shares.Length];
            for (int i = 0; i < shares.Length; i++)
            {
                var share = shares[i];
                if (ObserveRoot(share.HostPath) != share.Reference.RootIdentity) throw Deny();
                var id = ids[i] = FreshId();
                store.Entries.Add(new(id, machine.Name, machine.Id, EngineShareKind, false,
                    share with { Reference = share.Reference with { GrantRef = id } }, null));
            }
            return (ids, true);
        });
    }

    internal static ShareBinding OpenEngineShare(Instance machine, EngineMount mount, string? expectedRef = null)
    {
        RequireMachine(machine);
        if (machine.DockerEngine == null) throw Deny();
        _ = Workspace.Get(machine.Name, machine.Id);
        string host = SharePath(mount.WindowsPath);
        return Use(false, store =>
        {
            var found = store.Entries.SingleOrDefault(e => Owned(e, machine) && e.Kind == EngineShareKind &&
                (expectedRef == null || expectedRef == e.Id) && e.Share!.HostPath.Equals(host, StringComparison.OrdinalIgnoreCase));
            if (found?.Share is not { } share || (!mount.ReadOnly && share.Reference.Mode != "rw") ||
                ObserveRoot(host) != share.Reference.RootIdentity) throw Deny();
            return (new ShareBinding(share.Reference with { Mode = mount.ReadOnly ? "ro" : "rw" }, share.HostPath), false);
        });
    }

    // Isolated Docker placements use their own operator-approved host directory grants.
    // Each admitted bind gets a fresh guest alias under /run/chrix-isolated/shares/ but keeps
    // this exact root identity; replacement of the same grant must be refused.
    internal static string[] InstallIsolatedShares(Instance machine, EngineApproval[] requested)
    {
        RequireMachine(machine);
        if (machine.DockerIsolated == null || requested.Length > MaxShares) throw Deny();
        if (requested.Length == 0) return [];
        var shares = requested.Select(p => p != null && IsMode(p.Mode)
            ? NewHostShare(p.HostPath, "/mnt/host", p.Mode, ShareSlot, ShareTag) : throw Deny()).ToArray();
        if (shares.Select(p => p.Reference.RootIdentity).Distinct().Count() != shares.Length) throw Deny();
        return Use(true, store =>
        {
            if (store.Entries.Any(e => Owned(e, machine))) throw Deny();
            string[] ids = new string[shares.Length];
            for (int i = 0; i < shares.Length; i++)
            {
                var share = shares[i];
                if (ObserveRoot(share.HostPath) != share.Reference.RootIdentity) throw Deny();
                var id = ids[i] = FreshId();
                store.Entries.Add(new(id, machine.Name, machine.Id, IsolatedShareKind, false,
                    share with { Reference = share.Reference with { GrantRef = id } }, null));
            }
            return (ids, true);
        });
    }

    internal static ShareBinding OpenIsolatedShare(Instance machine, EngineMount mount, string? expectedRef = null)
    {
        RequireMachine(machine);
        if (machine.DockerIsolated == null) throw Deny();
        _ = Workspace.Get(machine.Name, machine.Id);
        string host = SharePath(mount.WindowsPath);
        return Use(false, store =>
        {
            var found = store.Entries.SingleOrDefault(e => Owned(e, machine) && e.Kind == IsolatedShareKind &&
                (expectedRef == null || expectedRef == e.Id) && e.Share!.HostPath.Equals(host, StringComparison.OrdinalIgnoreCase));
            if (found?.Share is not { } share || (!mount.ReadOnly && share.Reference.Mode != "rw") ||
                ObserveRoot(host) != share.Reference.RootIdentity) throw Deny();
            return (new ShareBinding(share.Reference with { Mode = mount.ReadOnly ? "ro" : "rw" }, share.HostPath), false);
        });
    }

    internal static bool RevokeIsolatedShare(Instance machine, string reference)
    {
        RequireMachine(machine);
        _ = Workspace.Get(machine.Name, machine.Id);
        return Use(false, store =>
        {
            bool removed = store.Entries.RemoveAll(e => Owned(e, machine) && e.Kind == IsolatedShareKind && e.Id == reference) != 0;
            return (removed, removed);
        });
    }

    // For a running machine the broker calls this under the same lease it uses for 9P.
    internal static bool RevokeEngineShare(Instance machine, string reference)
    {
        RequireMachine(machine);
        _ = Workspace.Get(machine.Name, machine.Id);
        return Use(false, store =>
        {
            bool removed = store.Entries.RemoveAll(e => Owned(e, machine) && e.Kind == EngineShareKind && e.Id == reference) != 0;
            return (removed, removed);
        });
    }

    internal static PermissionRef ApproveHostCommands(Instance x, string[] commands) =>
        new("hostCommands", Issue(x, "hostCommands", new(Commands: VetHostCommands(commands)), null));
    internal static PermissionRef ApproveEgress(Instance x, string[] hosts) =>
        new("egress", Issue(x, "egress", new(EgressHosts: VetEgress(hosts)), null));
    internal static PermissionRef ApproveSharedMemory(Instance x) =>
        new("sharedMemory", Issue(x, "sharedMemory", new(), null));
    internal static PermissionRef ApproveCompute(Instance x, ComputeBridgeOptions options) =>
        new("compute", Issue(x, "compute", new(Compute: VetCompute(options)), null));

    internal static ShareBinding BindShare(Instance machine, string hostPath, string guestPath, string mode)
    {
        RequireMachine(machine);
        _ = MountArgument(ShareSlot, ShareTag, guestPath, mode);
        string host = SharePath(hostPath);
        _ = Workspace.Get(machine.Name, machine.Id);
        return Use(create: false, store =>
        {
            var entry = store.Entries.SingleOrDefault(e => Owned(e, machine) && e.Share?.Reference.GuestPath == guestPath);
            if (entry is not { Active: false, Share: { } share } || !share.HostPath.Equals(host, StringComparison.OrdinalIgnoreCase) ||
                (share.Reference.Mode == "ro" && mode == "rw") || ObserveRoot(host) != share.Reference.RootIdentity) throw Deny();
            // A different authority cap gets a different reference. A later reattach cannot widen it.
            string id = mode == share.Reference.Mode ? entry.Id : FreshId();
            var next = entry with { Id = id, Active = true, Share = share with { Reference = share.Reference with { GrantRef = id, Mode = mode } } };
            _ = Build(Active(store, machine).Append(next), checkRoots: true);
            store.Entries[store.Entries.IndexOf(entry)] = next;
            return (new ShareBinding(next.Share.Reference, next.Share.HostPath), true);
        });
    }

    internal static bool RemoveShare(Instance machine, string id)
    {
        RequireMachine(machine);
        _ = Workspace.Get(machine.Name, machine.Id);
        return Use(create: false, store =>
        {
            bool removed = store.Entries.RemoveAll(x => Owned(x, machine) && x.Active && x.Kind == ShareKind && x.Id == id) != 0;
            return (removed, removed);
        });
    }

    internal static PermissionRef[] BindPermissions(Instance machine, IReadOnlyList<PermissionRef> requested)
    {
        RequireMachine(machine);
        _ = Workspace.Get(machine.Name, machine.Id);
        CheckPermissionRefs(requested);
        return Use(create: false, store =>
        {
            var chosen = new List<Entry>();
            foreach (var item in requested)
            {
                var entry = store.Entries.SingleOrDefault(x => x.Id == item.GrantRef && x.Kind == item.Kind && Owned(x, machine)) ?? throw Deny();
                chosen.Add(entry with { Active = true });
            }
            var runtime = Build(chosen, checkRoots: false);
            var ids = chosen.Select(x => x.Id).ToHashSet(StringComparer.Ordinal);
            bool changed = store.Entries.RemoveAll(x => Owned(x, machine) && x.Active && x.Kind != ShareKind && !ids.Contains(x.Id)) != 0;
            for (int i = 0; i < store.Entries.Count; i++)
                if (!store.Entries[i].Active && ids.Contains(store.Entries[i].Id))
                { store.Entries[i] = store.Entries[i] with { Active = true }; changed = true; }
            return (runtime.Permissions, changed);
        });
    }

    static void CheckPermissionRefs(IReadOnlyList<PermissionRef> refs)
    {
        if (refs.Count > MaxPermissions || refs.Any(x => !PermissionKind(x.Kind) || !ValidId(x.GrantRef)) ||
            refs.Select(x => x.GrantRef).Distinct(StringComparer.Ordinal).Count() != refs.Count)
            throw new ArgumentException("Invalid permission reference set.");
    }

    internal static LaunchGrants OpenForLaunch(Instance machine)
    {
        RequireMachine(machine);
        _ = Workspace.Get(machine.Name, machine.Id);
        return Use(create: false, store => (Build(Active(store, machine), checkRoots: true), false));
    }

    internal static PermissionRef[] ListPermissions(Instance machine)
    {
        RequireMachine(machine);
        _ = Workspace.Get(machine.Name, machine.Id);
        return Use(create: false, store => (Build(Active(store, machine).Where(x => x.Kind != ShareKind), checkRoots: false).Permissions, false));
    }

    internal static ShareBinding[] ListShares(Instance machine)
    {
        RequireMachine(machine);
        _ = Workspace.Get(machine.Name, machine.Id);
        return Use(create: false, store => (Build(Active(store, machine).Where(x => x.Kind == ShareKind), checkRoots: true).Shares, false));
    }

    // P1store supplies already sealed/validated metadata. The target-policy callbacks may only
    // remove a permission or reduce a share's mode. They must not call back into this registry.
    // A missing or stale share aborts (the saved device cannot be substituted). A revoked permission
    // is omitted, including compute whose required SHM grant did not survive the intersection.
    internal static LaunchGrants Reissue(Instance source, Instance child, IReadOnlyList<PermissionRef> capturedPermissions,
        IReadOnlyList<ShareRef> capturedShares, Func<PermissionRef, bool>? permit = null, Func<ShareRef, string?>? narrowShare = null)
    {
        RequireMachine(source); RequireMachine(child);
        if (source.Id == child.Id || source.Name == child.Name || capturedShares.Count > MaxShares) throw Deny();
        CheckPermissionRefs(capturedPermissions);
        _ = Workspace.Get(source.Name, source.Id);
        _ = Workspace.Get(child.Name, child.Id);
        return Use(create: false, store =>
        {
            if (store.Entries.Any(e => e.InstanceId == child.Id)) throw Deny();
            var current = Active(store, source).ToDictionary(e => e.Id, StringComparer.Ordinal);
            var pending = new List<Entry>();
            foreach (var item in capturedPermissions)
            {
                // A client bound to one machine must explicitly accept a different instance.
                if (current.TryGetValue(item.GrantRef, out var found) && found.Kind == item.Kind &&
                    found.Permit?.Handler == null && (permit?.Invoke(item) ?? true))
                    pending.Add(found with { Id = FreshId(), InstanceId = child.Id, Name = child.Name });
            }
            if (!pending.Any(e => e.Kind == "sharedMemory"))
                pending.RemoveAll(e => e.Kind == "compute" && e.Permit?.Compute is { EnableShm: true });
            foreach (var item in capturedShares)
            {
                if (!ValidId(item.GrantRef) || !IsMode(item.Mode) || !current.TryGetValue(item.GrantRef, out var found) ||
                    found.Share is not { } share || item.Slot != share.Reference.Slot || item.MountTag != share.Reference.MountTag ||
                    item.GuestPath != share.Reference.GuestPath || item.RootIdentity != share.Reference.RootIdentity) throw Deny();
                var requested = narrowShare == null ? item.Mode : narrowShare(item);
                if (!IsMode(requested)) throw Deny();
                string mode = IntersectMode(IntersectMode(item.Mode, share.Reference.Mode), requested!);
                string id = FreshId();
                pending.Add(found with { Id = id, InstanceId = child.Id, Name = child.Name,
                    Share = share with { Reference = share.Reference with { GrantRef = id, Mode = mode } } });
            }
            var result = Build(pending, checkRoots: true);
            store.Entries.AddRange(pending);
            return (result, pending.Count != 0);
        });
    }

    // Called only after retiring the exact instance or rolling back the new child owned by
    // this operation. Never find a replacement by name; delete the old ID's records only.
    internal static void Forget(Instance machine) => _ = Use(create: false, store =>
    {
        RequireMachine(machine);
        int count = store.Entries.RemoveAll(x => Owned(x, machine));
        return (count, count != 0);
    });

    internal static bool RevokeApproval(Instance machine, string id)
    {
        RequireMachine(machine);
        if (!ValidId(id)) throw new ArgumentException("Invalid authorization reference.");
        using var machineLease = Workspace.AcquireLease(machine.Name);
        _ = Workspace.Get(machine.Name, machine.Id);
        return Use(create: false, store =>
        {
            bool revokeShm = store.Entries.Any(e => e.Id == id && Owned(e, machine) && e.Active && e.Kind == "sharedMemory");
            int removed = store.Entries.RemoveAll(e => Owned(e, machine) && (e.Id == id ||
                revokeShm && e.Permit?.Compute is { EnableShm: true }));
            return (removed != 0, removed != 0);
        });
    }

    // Optional legacy runtime-revoke seam: call only from the trusted broker while it owns the
    // instance lease, before reporting revoke success. Do not make live authorization mutable
    // unless that broker generation also revokes every affected active service and capture sees
    // the same revocation. Otherwise refuse the legacy operation for managed instances.
    internal static void RetireRuntimeGrants(Instance machine, string kind)
    {
        RequireMachine(machine);
        if (kind is not ("share" or "network" or "egress" or "hostcmd" or "shm" or "compute" or "observe"))
            throw new ArgumentException("Unknown runtime authorization kind.");
        _ = Workspace.Get(machine.Name, machine.Id);
        bool Matches(Entry e) => kind switch
        {
            "share" => e.Kind == ShareKind,
            "network" or "egress" => e.Kind == "egress",
            "hostcmd" => e.Kind == "hostCommands",
            "shm" => e.Kind == "sharedMemory" || e.Permit?.Compute is { EnableShm: true },
            // The legacy compute revoke also closes the run's SHM.
            "compute" => e.Kind is "compute" or "sharedMemory",
            _ => false, // observe carries no durable host grant
        };
        _ = Use(create: false, store =>
        {
            int count = store.Entries.RemoveAll(e => Owned(e, machine) && Matches(e));
            return (count, count != 0);
        });
    }

    // Standalone operator entry, never routed through the daemon CLI/MCP compatibility gateway.
    // This protects against guest/remote callers; it is not an elevation or a boundary against
    // arbitrary local processes which already run as and control the trusted Windows owner.
    internal static bool TryRunOperator(string[] args, out int exit)
    {
        exit = 0;
        if (args.Length == 0 || args[0] != "grants") return false;
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (args.Length < 4 || args[1] is not ("approve" or "revoke"))
            throw new ArgumentException("Usage: grants approve NAME share HOST_ROOT GUEST_PATH ro|rw | hostCommands [--handler-pid PID] SPEC... | egress HOST... | sharedMemory | compute [--with-shm] ENDPOINT...; grants revoke NAME REF");
        if (Console.IsInputRedirected || Console.IsOutputRedirected || !Environment.UserInteractive)
            throw new UnauthorizedAccessException("Host grant changes require a local interactive operator.");
        var instance = Workspace.Get(args[2]);
        RequireMachine(instance);
        HostShare? share = null;
        Permit? permit = null;
        string kind = args[3];
        if (args[1] == "approve")
        {
            switch (kind)
            {
                case "share" when args.Length == 7 && IsMode(args[6]):
                    share = NewHostShare(args[4], args[5], args[6], ShareSlot, ShareTag);
                    break;
                case "hostCommands" when args.Length >= 7 && args[4] == "--handler-pid":
                    permit = CallbackGrant(args[6..], int.Parse(args[5], CultureInfo.InvariantCulture)); break;
                case "hostCommands": permit = new(Commands: VetHostCommands(args[4..])); break;
                case "egress": permit = new(EgressHosts: VetEgress(args[4..])); break;
                case "sharedMemory" when args.Length == 4: permit = new(); break;
                case "compute":
                    bool shm = args.Length > 4 && args[4] == "--with-shm";
                    permit = new(Compute: VetCompute(new(args[(shm ? 5 : 4)..], EnableShm: shm)));
                    break;
                default: throw new ArgumentException("Invalid host approval request.");
            }
        }
        else if (args.Length != 4 || !ValidId(kind)) throw new ArgumentException("Invalid host revocation request.");

        Console.WriteLine($"Host authorization: {args[1]} {kind} for {instance.Name} ({instance.Id}).");
        if (share != null) Console.WriteLine($"  {share.HostPath} → {share.Reference.GuestPath} ({share.Reference.Mode})");
        if (permit?.Commands is { } commands) Console.WriteLine("  " + string.Join(", ", commands));
        if (permit?.Handler is { } handler) Console.WriteLine($"  callback client PID {handler.Pid}, started {DateTime.FromFileTimeUtc(handler.CreationTime):O}");
        if (permit?.EgressHosts is { } hosts) Console.WriteLine("  strict egress: " + string.Join(", ", hosts));
        if (permit?.Compute is { } compute)
            Console.WriteLine($"  compute: {string.Join(", ", compute.Endpoints)}; SHM dependency: {compute.EnableShm}");
        Console.Write($"Type {instance.Name} to confirm: ");
        if (Console.ReadLine() != instance.Name) { exit = 1; return true; }
        if (args[1] == "approve") Console.WriteLine(Issue(instance, kind, permit, share));
        else exit = RevokeApproval(instance, kind) ? 0 : 1;
        return true;
    }
}
