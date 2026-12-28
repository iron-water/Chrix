// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

internal static partial class LiveCli
{
    static string EarlyPipe(string name, string id) => $"chrix-live-stage-{Workspace.Name(name)}-{id}";

    internal static EarlyLaunch? StartEarly(Instance seed)
    {
        if (!OperatingSystem.IsWindows()) return null;
        if (!seed.Live || !LiveGrants.ValidId(seed.Id) || Directory.Exists(Workspace.Dir(seed.Name)))
            throw new InvalidDataException("invalid early live destination");
        return new EarlyLaunch(seed);
    }

    // The caller owns this lease through capture and staging. Only StartDetached
    // can take over the exact CreateProcess handle and let the broker continue.
    internal sealed class EarlyLaunch : IDisposable
    {
        readonly Instance seed;
        readonly NamedPipeServerStream gate;
        readonly uint pid;
        SafeProcessHandle? process;

        internal EarlyLaunch(Instance seed)
        {
            this.seed = seed;
            gate = EnginePipe.Create(EarlyPipe(seed.Name, seed.Id), 1, message: false, first: true);
            try { process = Launch(Environment.ProcessPath ?? throw new IOException("missing CLI executable"), seed, out pid); }
            catch { gate.Dispose(); throw; }
        }

        // Branching obtains the ID before it creates the staged environment.
        // Even when capture is faster than CLR startup, the child must have
        // observed the missing destination before its metadata can be published.
        internal string InstanceId
        {
            get
            {
                if (process == null || !Alive(process)) throw new IOException("early live broker unavailable");
                if (!gate.IsConnected)
                {
                    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                    gate.WaitForConnectionAsync(deadline.Token).GetAwaiter().GetResult();
                }
                if (!EnginePipe.ClientPid(gate, checked((int)pid)) || !Alive(process))
                    throw new UnauthorizedAccessException("unexpected early live broker");
                return seed.Id;
            }
        }

        internal SafeProcessHandle Take(Instance x, out uint childPid)
        {
            if (x.Name != seed.Name || x.Id != InstanceId || x.RootSha != seed.RootSha ||
                x.Architecture != seed.Architecture || !x.Live) throw new InvalidDataException("early broker target changed");
            childPid = pid;
            return Interlocked.Exchange(ref process, null) ?? throw new ObjectDisposedException(nameof(EarlyLaunch));
        }

        internal void Release(Instance x, LiveOrigin? origin, CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            var ticket = ForkTicket(x.Name, x.Id);
            if (origin != ticket.Origin || !EnginePipe.ClientPid(gate, checked((int)pid)))
                throw new UnauthorizedAccessException("early live fork changed");
            gate.WriteAsync(TicketDigest(ticket), cancel).AsTask().GetAwaiter().GetResult();
        }

        public void Dispose()
        {
            using var child = Interlocked.Exchange(ref process, null);
            try { if (child != null) Retire(child); }
            finally { gate.Dispose(); }
        }
    }

    static LiveTicket ForkTicket(string name, string id)
    {
        var ticket = Workspace.PendingLive(Workspace.ExistingDir(name));
        if (ticket == null || ticket.InstanceId != id || ticket.PublishByUtc <= DateTime.UtcNow ||
            ticket.Origin is not { Fork: true, AllocateOnConflict: false } origin ||
            !HotMachineStore.IsPrivate(Workspace.ExistingDir(origin.Parent), origin.Label))
            throw new InvalidDataException("missing or expired early live fork ticket");
        return ticket;
    }

    static byte[] TicketDigest(LiveTicket ticket) => SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(ticket));

    [StructLayout(LayoutKind.Sequential)]
    struct ProcessBasicInfo { internal nint ExitStatus, Peb, Affinity, Priority, Pid, ParentPid; }
    [DllImport("ntdll.dll", ExactSpelling = true)]
    static extern int NtQueryInformationProcess(SafeProcessHandle process, int kind, out ProcessBasicInfo info, int size, out int used);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern bool GetProcessTimes(SafeProcessHandle process, out long created, out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, StringBuilder image, ref int size);

    static LiveTicket WaitForStage(string name, string id)
    {
        using var pipe = new NamedPipeClientStream(".", EarlyPipe(name, id), PipeDirection.InOut,
            Chrix.Sdk.LocalPipePeer.Options, TokenImpersonationLevel.Identification);
        pipe.Connect(0); // The launcher created its sole listener before CreateProcess.
        Chrix.Sdk.LocalPipePeer.Verify(pipe);
        using var self = Process.GetCurrentProcess();
        int size = Marshal.SizeOf<ProcessBasicInfo>();
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid) || pid == 0 ||
            NtQueryInformationProcess(self.SafeHandle, 0, out var info, size, out int used) != 0 ||
            used != size || info.ParentPid != (nint)pid) throw new UnauthorizedAccessException("unexpected early live launcher");
        using var launcher = OpenProcess(0x101000 /* SYNCHRONIZE | QUERY_LIMITED_INFORMATION */, false, pid);
        var image = new StringBuilder(32768);
        int length = image.Capacity;
        if (launcher.IsInvalid || !Alive(launcher) || !GetProcessTimes(launcher, out long parentTime, out _, out _, out _) ||
            !GetProcessTimes(self.SafeHandle, out long childTime, out _, out _, out _) || parentTime > childTime ||
            !QueryFullProcessImageNameW(launcher, 0, image, ref length) ||
            !string.Equals(image.ToString(), Environment.ProcessPath, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("early live launcher identity mismatch");

        // Only build serializer metadata while capture runs. All machine state,
        // grants and runtime bindings are still loaded by the normal serve path.
        var json = JsonSerializerOptions.Default;
        _ = json.GetTypeInfo(typeof(Instance));
        _ = json.GetTypeInfo(typeof(LiveTicket));
        _ = json.GetTypeInfo(typeof(BranchRecord));
        _ = json.GetTypeInfo(typeof(Assets));
        _ = json.GetTypeInfo(typeof(LiveOrigin));
        _ = json.GetTypeInfo(typeof(Operation));
        _ = json.GetTypeInfo(typeof(Outcome));
        _ = LiveMetadata.Json.GetTypeInfo(typeof(LiveMetadata));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(150));
        var digest = new byte[SHA256.HashSizeInBytes];
        pipe.ReadExactlyAsync(digest, deadline.Token).AsTask().GetAwaiter().GetResult();
        var ticket = ForkTicket(name, id);
        if (!Alive(launcher) || !CryptographicOperations.FixedTimeEquals(digest, TicketDigest(ticket)))
            throw new InvalidDataException("early live ticket mismatch");
        return ticket;
    }
}
