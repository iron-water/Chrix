// SPDX-License-Identifier: GPL-2.0-or-later
// F4.2 Isolated Image Inspection & ELF Syscall Audit Sandbox (LKL Fuzz / Blink telemetry posture).
// Strictly offline (--offline, zero network), read-only target staging (--share-ro), zero-capability
// AppContainer Worker under Windows Job hard timeout, disposable ephemeral environment (never touches
// active stable kernel slots or user environments), zero unsafe C#.
// SECURITY GATE: Pending full O1 independent security review sign-off; until O1 is signed, this
// sandbox is authorized ONLY for local trusted / artificially crafted malformed test samples.
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

internal static class AuditSandbox
{
    internal const string O1GateStatus = "pending-o1-signoff-local-trusted-samples-only";
    const long MaxElfBytes = 32L << 20;
    const long MaxImageBytes = 256L << 20;

    static string SyscallName(long nr) => nr switch
    {
        0 => "read", 1 => "write", 2 => "open", 3 => "close", 4 => "stat", 5 => "fstat", 6 => "lstat",
        7 => "poll", 8 => "lseek", 9 => "mmap", 10 => "mprotect", 11 => "munmap", 12 => "brk",
        13 => "rt_sigaction", 14 => "rt_sigprocmask", 15 => "rt_sigreturn", 16 => "ioctl",
        17 => "pread64", 18 => "pwrite64", 19 => "readv", 20 => "writev", 21 => "access",
        22 => "pipe", 23 => "select", 24 => "sched_yield", 25 => "mremap", 28 => "madvise",
        32 => "dup", 33 => "dup2", 35 => "nanosleep", 39 => "getpid", 41 => "socket", 42 => "connect",
        43 => "accept", 44 => "sendto", 45 => "recvfrom", 46 => "sendmsg", 47 => "recvmsg",
        48 => "shutdown", 49 => "bind", 50 => "listen", 51 => "getsockname", 52 => "getpeername",
        53 => "socketpair", 54 => "setsockopt", 55 => "getsockopt", 56 => "clone", 57 => "fork",
        58 => "vfork", 59 => "execve", 60 => "exit", 61 => "wait4", 62 => "kill", 63 => "uname",
        72 => "fcntl", 78 => "getdents", 79 => "getcwd", 80 => "chdir", 82 => "rename", 83 => "mkdir",
        84 => "rmdir", 87 => "unlink", 89 => "readlink", 90 => "chmod", 96 => "gettimeofday",
        97 => "getrlimit", 99 => "sysinfo", 102 => "getuid", 104 => "getgid", 107 => "geteuid",
        108 => "getegid", 110 => "getppid", 131 => "sigaltstack", 137 => "statfs", 157 => "prctl",
        158 => "arch_prctl", 165 => "mount", 166 => "umount2", 186 => "gettid", 200 => "tkill",
        201 => "time", 202 => "futex", 204 => "sched_getaffinity", 217 => "getdents64",
        218 => "set_tid_address", 228 => "clock_gettime", 230 => "clock_nanosleep",
        231 => "exit_group", 232 => "epoll_wait", 233 => "epoll_ctl", 234 => "tgkill",
        247 => "waitid", 257 => "openat", 262 => "newfstatat", 263 => "unlinkat", 267 => "readlinkat",
        270 => "pselect6", 271 => "ppoll", 273 => "set_robust_list", 291 => "epoll_create1",
        292 => "dup3", 293 => "pipe2", 302 => "prlimit64", 318 => "getrandom", 322 => "execveat",
        332 => "statx", 334 => "rseq", 425 => "io_uring_setup", 426 => "io_uring_enter",
        427 => "io_uring_register", 435 => "clone3", 437 => "openat2", 439 => "faccessat2",
        444 => "landlock_create_ruleset", 445 => "landlock_add_rule", 446 => "landlock_restrict_self",
        _ => $"sys_{nr}",
    };

    static void RejectReparse(string path)
    {
        if ((File.Exists(path) || Directory.Exists(path)) && File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("linked path refused: " + path);
    }

    static void SafeDeleteTree(string rootDir)
    {
        if (!Directory.Exists(rootDir)) return;
        RejectReparse(rootDir);
        var walk = new Stack<string>();
        var dirs = new Stack<string>();
        walk.Push(Path.GetFullPath(rootDir));
        while (walk.Count > 0)
        {
            string cur = walk.Pop();
            RejectReparse(cur);
            dirs.Push(cur);
            foreach (string file in Directory.EnumerateFiles(cur))
            {
                RejectReparse(file);
                var attr = File.GetAttributes(file);
                if (attr.HasFlag(FileAttributes.ReadOnly))
                    File.SetAttributes(file, attr & ~FileAttributes.ReadOnly);
                File.Delete(file);
            }
            foreach (string sub in Directory.EnumerateDirectories(cur))
            {
                RejectReparse(sub);
                walk.Push(sub);
            }
        }
        while (dirs.Count > 0) Directory.Delete(dirs.Pop(), false);
    }

    static bool CleanupEphemeralEnv(string envName)
    {
        string dir = Workspace.Dir(envName);
        if (!Directory.Exists(dir)) return true;
        for (int attempt = 0; attempt < 25; attempt++)
        {
            try
            {
                string envMeta = Path.Combine(dir, "environment.json");
                string tomb = Path.Combine(dir, $".deleting-{Guid.NewGuid():N}.json");
                using (var lease = Workspace.AcquireLease(envName))
                {
                    if (File.Exists(envMeta)) File.Move(envMeta, tomb, false);
                }
                string trash = Path.Combine(Workspace.Home, $".deleting-{Guid.NewGuid():N}");
                Directory.Move(dir, trash);
                SafeDeleteTree(trash);
                return true;
            }
            catch (IOException) { Thread.Sleep(150); }
        }
        try { SafeDeleteTree(dir); return !Directory.Exists(dir); }
        catch { return false; }
    }

    static string ShareMountPath(string stageDir)
    {
        string? volume = Path.GetPathRoot(Path.GetFullPath(stageDir));
        string slot = volume?.Length == 3 && char.IsAsciiLetter(volume[0])
            ? char.ToLowerInvariant(volume[0]).ToString()
            : "host";
        return "/mnt/" + slot;
    }

    static object InspectElfStatic(string fullPath, string sha256, long bytes)
    {
        byte[] head = new byte[(int)Math.Min(bytes, 4096)];
        using (var f = File.OpenRead(fullPath)) f.ReadExactly(head);
        bool isElf = head.Length >= 64 && head[0] == 0x7f && head[1] == (byte)'E' && head[2] == (byte)'L' && head[3] == (byte)'F';
        if (!isElf)
            return new { path = fullPath, sha256, bytes, isElf = false, note = "not a valid ELF64 header" };
        byte cls = head[4], endian = head[5];
        bool le64 = cls == 2 && endian == 1;
        ushort eType = le64 ? BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(16)) : (ushort)0;
        ushort eMachine = le64 ? BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(18)) : (ushort)0;
        ulong eEntry = le64 ? BinaryPrimitives.ReadUInt64LittleEndian(head.AsSpan(24)) : 0;
        ulong ePhoff = le64 ? BinaryPrimitives.ReadUInt64LittleEndian(head.AsSpan(32)) : 0;
        ushort ePhentsize = le64 ? BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(54)) : (ushort)0;
        ushort ePhnum = le64 ? BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(56)) : (ushort)0;
        bool hasInterp = false;
        if (le64 && ePhentsize >= 56 && ePhnum <= 64 && ePhoff + (ulong)ePhentsize * ePhnum <= (ulong)head.Length)
        {
            for (int i = 0; i < ePhnum; i++)
            {
                int off = (int)ePhoff + i * ePhentsize;
                uint pType = BinaryPrimitives.ReadUInt32LittleEndian(head.AsSpan(off));
                if (pType == 3u) { hasInterp = true; break; } // PT_INTERP
            }
        }
        return new
        {
            path = fullPath,
            sha256,
            bytes,
            isElf = true,
            elfClass = cls == 2 ? "ELF64" : cls == 1 ? "ELF32" : $"class-{cls}",
            endian = endian == 1 ? "little" : endian == 2 ? "big" : $"endian-{endian}",
            type = eType switch { 2 => "ET_EXEC", 3 => "ET_DYN", _ => $"0x{eType:x}" },
            machine = eMachine switch { 62 => "x86_64", 183 => "aarch64", 3 => "i386", _ => $"0x{eMachine:x}" },
            entry = $"0x{eEntry:x}",
            isDynamic = hasInterp,
        };
    }

    static object InspectImageStatic(string fullPath, string sha256, long bytes, out string detectedFs)
    {
        byte[] head = new byte[(int)Math.Min(bytes, 4096)];
        using (var f = File.OpenRead(fullPath)) f.ReadExactly(head);
        bool ext4Magic = head.Length >= 1082 && head[1024 + 56] == 0x53 && head[1024 + 57] == 0xef;
        bool squashMagic = head.Length >= 4 && head.AsSpan(0, 4).SequenceEqual("hsqs"u8);
        bool erofsMagic = head.Length >= 1028 && BinaryPrimitives.ReadUInt32LittleEndian(head.AsSpan(1024)) == 0xE0F5E1E2u;
        detectedFs = ext4Magic ? "ext4" : squashMagic ? "squashfs" : erofsMagic ? "erofs" : "unknown";

        bool chrixUpperGateAccepted = false;
        string? chrixUpperGateError = null;
        try
        {
            Workspace.CheckExt4Superblock(fullPath);
            chrixUpperGateAccepted = true;
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            chrixUpperGateError = ex.Message;
        }

        return new
        {
            path = fullPath,
            sha256,
            bytes,
            detectedMagic = detectedFs,
            ext4Magic,
            squashfsMagic = squashMagic,
            erofsMagic,
            chrixUpperGateAccepted,
            chrixUpperGateError,
        };
    }

    static object? EnrichAuditSummary(JsonElement? rawAudit)
    {
        if (rawAudit == null) return null;
        var root = rawAudit.Value;
        var tgt = root.GetProperty("target");
        var seqOut = new List<object>();
        if (tgt.TryGetProperty("syscallSeq", out var sseq) && sseq.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in sseq.EnumerateArray())
            {
                long nr = item.GetProperty("nr").GetInt64();
                seqOut.Add(new
                {
                    seq = item.GetProperty("seq").GetInt32(),
                    nr,
                    name = SyscallName(nr),
                    rip = item.GetProperty("rip").GetString(),
                    a0 = item.GetProperty("a0").GetUInt64(),
                    a1 = item.GetProperty("a1").GetUInt64(),
                    a2 = item.GetProperty("a2").GetUInt64(),
                });
            }
        }
        var histOut = new Dictionary<string, long>(StringComparer.Ordinal);
        if (tgt.TryGetProperty("histogram", out var hist) && hist.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in hist.EnumerateObject())
            {
                long nr = long.Parse(prop.Name, CultureInfo.InvariantCulture);
                histOut[$"{nr}:{SyscallName(nr)}"] = prop.Value.GetInt64();
            }
        }
        return new
        {
            windowSawBegin = root.GetProperty("windowSawBegin").GetBoolean(),
            windowSawEnd = root.GetProperty("windowSawEnd").GetBoolean(),
            vm = root.GetProperty("vm"),
            target = new
            {
                syscalls = tgt.GetProperty("syscalls").GetInt64(),
                faults = tgt.GetProperty("faults").GetInt64(),
                faultsRead = tgt.GetProperty("faultsRead").GetInt64(),
                faultsWrite = tgt.GetProperty("faultsWrite").GetInt64(),
                faultsExec = tgt.GetProperty("faultsExec").GetInt64(),
                illegal = tgt.GetProperty("illegal").GetInt64(),
                misaligned = tgt.GetProperty("misaligned").GetInt64(),
                breakpoint = tgt.GetProperty("breakpoint").GetInt64(),
                histogram = histOut,
                syscallSequence = seqOut,
                faultSamples = tgt.GetProperty("faultSamples"),
            },
            trapEvents = root.GetProperty("trapEvents"),
        };
    }

    static (bool AppContainer, bool CapabilitiesZero, bool WorkerElevated, bool JobLimit, int? BrokerExit, JsonElement? Devices, JsonElement? AuditSummary, string? Quiesce, string? BrokerLine, string? X64Stats) ParseWorkerStderr(string stderr)
    {
        bool ac = false, cap0 = false, wElev = false, jobLim = false;
        int? brokerExit = null;
        JsonElement? devices = null, auditSummary = null;
        string? quiesce = null, brokerLine = null, x64Stats = null;
        foreach (string raw in stderr.Split('\n'))
        {
            string l = raw.Trim();
            if (l.StartsWith("[quiesce] ", StringComparison.Ordinal)) quiesce = l;
            else if (l.StartsWith("[x64-stats] ", StringComparison.Ordinal)) x64Stats = l;
            else if (l.StartsWith("[devices] ", StringComparison.Ordinal))
            {
                try { devices = JsonSerializer.Deserialize<JsonElement>(l[10..]); } catch (JsonException) { }
            }
            else if (l.StartsWith("[audit-summary] ", StringComparison.Ordinal))
            {
                try { auditSummary = JsonSerializer.Deserialize<JsonElement>(l[16..]); } catch (JsonException) { }
            }
            else if (l.StartsWith("[broker] ", StringComparison.Ordinal))
            {
                brokerLine = l;
                ac = l.Contains("appContainer=true", StringComparison.OrdinalIgnoreCase);
                cap0 = l.Contains("capabilities=0", StringComparison.OrdinalIgnoreCase);
                wElev = l.Contains("workerElevated=True", StringComparison.OrdinalIgnoreCase);
                jobLim = l.Contains("jobLimit=1", StringComparison.OrdinalIgnoreCase);
                int ei = l.IndexOf(" exit=", StringComparison.Ordinal);
                if (ei >= 0)
                {
                    string rest = l[(ei + 6)..].Split(' ')[0];
                    if (int.TryParse(rest, NumberStyles.Integer, CultureInfo.InvariantCulture, out int ev)) brokerExit = ev;
                }
            }
        }
        return (ac, cap0, wElev, jobLim, brokerExit, devices, auditSummary, quiesce, brokerLine, x64Stats);
    }

    static string BuildElfGuestScript(string mountPath, string[] args, int guestTimeoutSec)
    {
        string argsB64 = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(args));
        return $@"python3 - <<'PY'
import base64, json, os, resource, shutil, signal, time
mnt = {JsonSerializer.Serialize(mountPath)}
src = mnt + '/target.elf'
dst = '/tmp/chrix-audit-target'
args = json.loads(base64.b64decode('{argsB64}').decode('utf-8'))
guest_timeout = {guestTimeoutSec}
ro_denied = False
try:
    with open(mnt + '/.ro-write-probe', 'w') as f:
        f.write('x')
except OSError:
    ro_denied = True
shutil.copyfile(src, dst)
os.chmod(dst, 0o555)
out_p, err_p = '/tmp/audit-stdout.bin', '/tmp/audit-stderr.bin'
t0 = time.monotonic()
pid = os.fork()
if pid == 0:
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    except Exception:
        pass
    ofd = os.open(out_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    efd = os.open(err_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.dup2(ofd, 1); os.dup2(efd, 2)
    os.close(ofd); os.close(efd)
    try:
        fd = os.open('/dev/null#chrix-audit-begin', os.O_RDONLY)
        os.close(fd)
    except OSError:
        pass
    try:
        os.execv(dst, [dst, *args])
    except OSError as ex:
        os.write(2, f'execve failed: {{ex}}\n'.encode('utf-8'))
        os._exit(126)
timed_out = False
if guest_timeout > 0:
    deadline = time.monotonic() + guest_timeout
    wpid = 0; st = 0; ru = None
    while True:
        wpid, st, ru = os.wait4(pid, os.WNOHANG)
        if wpid == pid:
            break
        if time.monotonic() >= deadline:
            timed_out = True
            try: os.kill(pid, signal.SIGKILL)
            except OSError: pass
            wpid, st, ru = os.wait4(pid, 0)
            break
        time.sleep(0.02)
else:
    wpid, st, ru = os.wait4(pid, 0)
try:
    fd = os.open('/dev/null#chrix-audit-end', os.O_RDONLY)
    os.close(fd)
except OSError:
    pass
elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
sig = os.WTERMSIG(st) if os.WIFSIGNALED(st) else 0
exit_code = os.WEXITSTATUS(st) if os.WIFEXITED(st) else (128 + sig if sig else -1)
sig_name = signal.Signals(sig).name if sig else None
so = open(out_p, 'rb').read(4096).decode('utf-8', errors='replace') if os.path.exists(out_p) else ''
se = open(err_p, 'rb').read(4096).decode('utf-8', errors='replace') if os.path.exists(err_p) else ''
res = {{
    'exitCode': exit_code,
    'signal': sig,
    'signalName': sig_name,
    'timedOut': timed_out,
    'execMs': elapsed_ms,
    'roShareWriteDenied': ro_denied,
    'rusage': {{
        'utimeMs': round(ru.ru_utime * 1000.0, 2),
        'stimeMs': round(ru.ru_stime * 1000.0, 2),
        'maxRssKiB': ru.ru_maxrss,
        'minFaults': ru.ru_minflt,
        'majFaults': ru.ru_majflt,
    }},
    'stdout': so,
    'stderr': se,
}}
print('AUDIT_GUEST_JSON:' + json.dumps(res))
PY";
    }

    static string BuildImageGuestScript(string mountPath, string fsType)
    {
        return $@"python3 - <<'PY'
import json, os, subprocess, time
mnt = {JsonSerializer.Serialize(mountPath)}
img = mnt + '/target.img'
req_fs = {JsonSerializer.Serialize(fsType)}
ro_denied = False
try:
    with open(mnt + '/.ro-write-probe', 'w') as f:
        f.write('x')
except OSError:
    ro_denied = True

def run_cmd(argv, timeout=6):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, errors='replace', timeout=timeout)
        return {{'rc': r.returncode, 'out': r.stdout[:2048].strip(), 'err': r.stderr[:2048].strip()}}
    except Exception as ex:
        return {{'rc': -1, 'out': '', 'err': str(ex)}}

def read_dmesg():
    try:
        r = subprocess.run(['dmesg'], capture_output=True, text=True, errors='replace', timeout=6)
        return r.stdout.splitlines() if r.returncode == 0 else []
    except Exception:
        return []

dmesg_before = read_dmesg()
t0 = time.monotonic()
try:
    fd = os.open('/dev/null#chrix-audit-begin', os.O_RDONLY)
    os.close(fd)
except OSError:
    pass

blkid = run_cmd(['blkid', '-p', img])
e2fsck = run_cmd(['e2fsck', '-n', '-f', img]) if req_fs in ('auto', 'ext4') else None

os.makedirs('/tmp/audit-mnt', exist_ok=True)
loop = run_cmd(['losetup', '-r', '-f', '--show', img])
loop_dev = loop['out'].splitlines()[0].strip() if loop['rc'] == 0 and loop['out'] else None
mount_attempts = []
mounted = False
mounted_fs = None
entries = []
if loop_dev:
    candidates = [req_fs] if req_fs != 'auto' else ['ext4', 'squashfs', 'erofs']
    for fs in candidates:
        mr = run_cmd(['mount', '-t', fs, '-o', 'ro,nosuid,nodev,noexec', loop_dev, '/tmp/audit-mnt'], timeout=5)
        mount_attempts.append({{'fs': fs, 'rc': mr['rc'], 'err': mr['err']}})
        if mr['rc'] == 0:
            mounted = True
            mounted_fs = fs
            for root, dirs, files in os.walk('/tmp/audit-mnt'):
                for name in sorted(dirs + files):
                    entries.append(os.path.relpath(os.path.join(root, name), '/tmp/audit-mnt'))
                    if len(entries) >= 50:
                        break
                if len(entries) >= 50:
                    break
            run_cmd(['umount', '/tmp/audit-mnt'])
            break
    run_cmd(['losetup', '-d', loop_dev])

try:
    fd = os.open('/dev/null#chrix-audit-end', os.O_RDONLY)
    os.close(fd)
except OSError:
    pass
elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
dmesg_after = read_dmesg()
dmesg_delta = dmesg_after[len(dmesg_before):][-40:]
res = {{
    'roShareWriteDenied': ro_denied,
    'elapsedMs': elapsed_ms,
    'blkid': blkid,
    'e2fsck': e2fsck,
    'loopDev': loop_dev,
    'loopSetupRc': loop['rc'],
    'loopSetupErr': loop['err'],
    'mounted': mounted,
    'mountedFs': mounted_fs,
    'mountAttempts': mount_attempts,
    'entries': entries,
    'dmesgDelta': dmesg_delta,
}}
print('AUDIT_IMAGE_JSON:' + json.dumps(res))
PY";
    }

    static (int ExitCode, object Report) RunIsolatedAudit(
        string kind,
        string hostTargetPath,
        string stagedLeafName,
        object staticInfo,
        Func<string, string> buildGuestScript,
        int hardTimeoutSeconds,
        uint ramMiB,
        string mode,
        string? kernelPath,
        string? outJsonPath)
    {
        var totalSw = Stopwatch.StartNew();
        string fullTarget = Path.GetFullPath(hostTargetPath);
        string preSha = Program.Hash(fullTarget);
        int clampedHard = Math.Clamp(hardTimeoutSeconds, 5, 120);
        uint clampedRam = Math.Clamp(ramMiB, 128u, 1024u);
        if (mode is not ("jit" or "interp")) throw new ArgumentException("mode must be jit or interp");

        KernelPeAudit? kernelAudit = null;
        if (!string.IsNullOrWhiteSpace(kernelPath))
            kernelAudit = KernelManager.InspectPeKernel(kernelPath, "amd64");

        string token = Guid.NewGuid().ToString("N")[..8];
        string envName = "audit-" + token;
        string stageDir = Path.Combine(Path.GetTempPath(), $"chrix-audit-stage-{token}");
        string? envId = null;
        bool killedByJob = false;
        bool guestTimeoutFlag = false;
        bool envCleaned = false;
        bool stageCleaned = false;
        string consoleOut = "";
        string stderrOut = "";
        JsonElement? observeSnap = null;
        JsonElement? guestJson = null;
        string? runError = null;

        try
        {
            Directory.CreateDirectory(stageDir);
            string stagedFile = Path.Combine(stageDir, stagedLeafName);
            File.Copy(fullTarget, stagedFile, false);
            File.SetAttributes(stagedFile, FileAttributes.ReadOnly);

            _ = Workspace.Create(envName, "restricted", share: stageDir, write: false, forwards: [], offline: true, distro: "default", arch: "amd64", lightweight: false, defaultRam: clampedRam, defaultCpus: 1u);
            var inst = Workspace.Get(envName);
            envId = inst.Id;

            if (kernelAudit != null)
                _ = SlotManager.Stage(envName, null, null, null, "audit-kernel", attempts: 1, kernelFile: kernelAudit.KernelPath, cpus: 1u);

            string exe = Environment.ProcessPath ?? throw new IOException("missing chrix executable path");
            var (brokerElevated, _) = HostCapabilities.QueryElevation();
            var si = new ProcessStartInfo(exe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            if (Path.GetFileName(exe).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase))
                si.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "chrix.dll"));
            si.ArgumentList.Add("start");
            si.ArgumentList.Add(envName);
            si.ArgumentList.Add(mode);
            si.ArgumentList.Add("--audit");
            si.ArgumentList.Add("--timeout");
            si.ArgumentList.Add(clampedHard.ToString(CultureInfo.InvariantCulture));
            si.ArgumentList.Add("--init");
            si.ArgumentList.Add("chrix");
            si.ArgumentList.Add("--cpus");
            si.ArgumentList.Add("1");
            si.ArgumentList.Add("--ram");
            si.ArgumentList.Add(clampedRam.ToString(CultureInfo.InvariantCulture));
            if (brokerElevated) si.ArgumentList.Add("--admin-opt-in");

            using var proc = Process.Start(si) ?? throw new IOException("failed to start isolated audit sandbox");
            var outTask = Task.Run(() => proc.StandardOutput.ReadToEnd());
            var errTask = Task.Run(() => proc.StandardError.ReadToEnd());

            try
            {
                long readyDeadline = Environment.TickCount64 + Math.Min(clampedHard, 35) * 1000L;
                bool booted = false;
                while (Environment.TickCount64 < readyDeadline && !proc.HasExited)
                {
                    try
                    {
                        var ping = Workspace.Call(envName, new("exec", "true", Timeout: 4), expectedId: envId);
                        if (ping.Exit == 0) { booted = true; break; }
                    }
                    catch { Thread.Sleep(150); }
                }

                if (!booted)
                {
                    runError = proc.HasExited ? $"audit VM exited before ready (rc={proc.ExitCode})" : "audit VM did not become ready before timeout";
                }
                else
                {
                    string script = buildGuestScript(ShareMountPath(stageDir));
                    try
                    {
                        var execRes = Workspace.Call(envName, new("exec", script, Timeout: Math.Clamp(clampedHard + 5, 10, 120)), expectedId: envId);
                        string execText = Encoding.UTF8.GetString(Convert.FromBase64String(execRes.Base64));
                        string marker = kind == "elf" ? "AUDIT_GUEST_JSON:" : "AUDIT_IMAGE_JSON:";
                        foreach (string line in execText.Split('\n'))
                        {
                            int idx = line.IndexOf(marker, StringComparison.Ordinal);
                            if (idx >= 0)
                            {
                                guestJson = JsonSerializer.Deserialize<JsonElement>(line[(idx + marker.Length)..].Trim());
                                break;
                            }
                        }
                        if (guestJson == null)
                            runError = $"audit guest harness returned exit={execRes.Exit} without structured JSON";
                    }
                    catch (Exception ex)
                    {
                        runError = ex.GetBaseException().Message;
                    }

                    // Collect --observe counters if VM is still running before graceful stop.
                    if (!proc.HasExited)
                    {
                        try
                        {
                            var obs = Workspace.Call(envName, new("observe", "", Timeout: 3), expectedId: envId);
                            if (obs.Exit == 0 && !string.IsNullOrEmpty(obs.Base64))
                                observeSnap = JsonSerializer.Deserialize<JsonElement>(Convert.FromBase64String(obs.Base64));
                        }
                        catch { }
                        try { Workspace.Stop(envName); } catch { }
                    }
                }

                if (!proc.WaitForExit((clampedHard + 8) * 1000))
                {
                    try { proc.Kill(true); } catch { }
                    proc.WaitForExit(5000);
                    killedByJob = true;
                }
            }
            finally
            {
                try { outTask.Wait(3000); } catch { }
                try { errTask.Wait(3000); } catch { }
                consoleOut = outTask.IsCompletedSuccessfully ? outTask.Result : "";
                stderrOut = errTask.IsCompletedSuccessfully ? errTask.Result : "";
            }

            if (stderrOut.Contains("guest deadline", StringComparison.OrdinalIgnoreCase))
                killedByJob = true;
            if (guestJson.HasValue && guestJson.Value.TryGetProperty("timedOut", out var toProp) && toProp.ValueKind == JsonValueKind.True)
                guestTimeoutFlag = true;
        }
        finally
        {
            envCleaned = CleanupEphemeralEnv(envName);
            try { SafeDeleteTree(stageDir); stageCleaned = !Directory.Exists(stageDir); }
            catch { stageCleaned = !Directory.Exists(stageDir); }
        }

        totalSw.Stop();
        string postSha = Program.Hash(fullTarget);
        bool hostTargetUnchanged = preSha.Equals(postSha, StringComparison.OrdinalIgnoreCase);
        var parsed = ParseWorkerStderr(consoleOut + "\n" + stderrOut);
        var enrichedAudit = EnrichAuditSummary(parsed.AuditSummary);

        string termination = killedByJob
            ? "host-job-timeout"
            : guestTimeoutFlag
                ? "guest-timeout"
                : (guestJson.HasValue && kind == "elf" && guestJson.Value.TryGetProperty("signal", out var sp) && sp.GetInt32() != 0)
                    ? "signal:" + (guestJson.Value.GetProperty("signalName").GetString() ?? sp.GetInt32().ToString(CultureInfo.InvariantCulture))
                    : (guestJson.HasValue ? "completed" : "aborted");

        var report = new
        {
            ok = hostTargetUnchanged && envCleaned && stageCleaned && (guestJson.HasValue || killedByJob),
            auditKind = kind,
            o1GateStatus = O1GateStatus,
            termination,
            timedOut = killedByJob || guestTimeoutFlag,
            killedByJob,
            elapsedMs = Math.Round(totalSw.Elapsed.TotalMilliseconds, 1),
            error = runError,
            staticTarget = staticInfo,
            kernelAudit,
            isolation = new
            {
                ephemeralEnv = envName,
                offline = true,
                networkEnabled = false,
                readOnlyTargetShare = true,
                appContainer = parsed.AppContainer || killedByJob,
                capabilitiesZero = parsed.CapabilitiesZero || killedByJob,
                workerElevated = parsed.WorkerElevated,
                jobLimitOne = parsed.JobLimit || killedByJob,
                brokerExit = parsed.BrokerExit,
                ephemeralEnvCleaned = envCleaned,
                stageDirCleaned = stageCleaned,
                hostTargetUnchanged,
            },
            guest = guestJson,
            observe = observeSnap,
            workerAudit = enrichedAudit,
            resources = new
            {
                devices = parsed.Devices,
                quiesce = parsed.Quiesce,
                broker = parsed.BrokerLine,
                x64Stats = parsed.X64Stats,
            },
        };

        if (!string.IsNullOrWhiteSpace(outJsonPath))
        {
            string outFull = Path.GetFullPath(outJsonPath);
            Directory.CreateDirectory(Path.GetDirectoryName(outFull)!);
            File.WriteAllBytes(outFull, JsonSerializer.SerializeToUtf8Bytes(report, Workspace.Json));
        }

        return (report.ok ? 0 : 1, report);
    }

    internal static (int ExitCode, object Report) AuditElf(
        string elfPath,
        string[]? targetArgs = null,
        int timeoutSeconds = 25,
        int? guestTimeoutSeconds = null,
        uint ramMiB = 256,
        string mode = "jit",
        string? kernelPath = null,
        string? outJsonPath = null)
    {
        string full = Path.GetFullPath(elfPath);
        if (!File.Exists(full)) throw new FileNotFoundException("target ELF not found", full);
        RejectReparse(full);
        var fi = new FileInfo(full);
        if (fi.Length <= 0 || fi.Length > MaxElfBytes)
            throw new InvalidDataException($"target ELF size must be 1..{MaxElfBytes} bytes");
        string sha = Program.Hash(full);
        var staticInfo = InspectElfStatic(full, sha, fi.Length);
        int effHard = Math.Clamp(timeoutSeconds, 5, 120);
        int effGuest = guestTimeoutSeconds ?? Math.Max(2, effHard - 10);
        if (effGuest < 0 || effGuest > 110) throw new ArgumentException("guest-timeout must be 0..110 seconds (0 disables soft timeout to test Windows Job hard kill)");
        string[] args = targetArgs ?? [];
        if (args.Length > 32) throw new ArgumentException("at most 32 target ELF arguments");
        return RunIsolatedAudit(
            "elf", full, "target.elf", staticInfo,
            mnt => BuildElfGuestScript(mnt, args, effGuest),
            effHard, ramMiB, mode, kernelPath, outJsonPath);
    }

    internal static (int ExitCode, object Report) AuditImage(
        string imagePath,
        string fsType = "auto",
        int timeoutSeconds = 30,
        uint ramMiB = 256,
        string mode = "jit",
        string? kernelPath = null,
        string? outJsonPath = null)
    {
        if (fsType is not ("auto" or "ext4" or "squashfs" or "erofs"))
            throw new ArgumentException("fstype must be auto, ext4, squashfs, or erofs");
        string full = Path.GetFullPath(imagePath);
        if (!File.Exists(full)) throw new FileNotFoundException("target disk image not found", full);
        RejectReparse(full);
        var fi = new FileInfo(full);
        if (fi.Length <= 0 || fi.Length > MaxImageBytes)
            throw new InvalidDataException($"target image size must be 1..{MaxImageBytes} bytes");
        string sha = Program.Hash(full);
        var staticInfo = InspectImageStatic(full, sha, fi.Length, out string detectedFs);
        string effFs = fsType == "auto" && detectedFs != "unknown" ? detectedFs : fsType;
        return RunIsolatedAudit(
            "image", full, "target.img", staticInfo,
            mnt => BuildImageGuestScript(mnt, effFs),
            Math.Clamp(timeoutSeconds, 5, 120), ramMiB, mode, kernelPath, outJsonPath);
    }

    internal static int Cli(string[] a)
    {
        if (a.Length < 3)
            throw new ArgumentException("usage: chrix audit elf FILE [--timeout S] [--guest-timeout S] [--ram M] [--mode jit|interp] [--kernel DLL] [--arg A]... [--out JSON] | chrix audit image FILE [--fstype auto|ext4|squashfs|erofs] [--timeout S] [--ram M] [--mode jit|interp] [--kernel DLL] [--out JSON]");
        string sub = a[1];
        string file = a[2];
        if (sub == "elf")
        {
            int timeout = 25; int? guestTo = null; uint ram = 256; string mode = "jit"; string? kernel = null, outJson = null; List<string> targetArgs = [];
            for (int i = 3; i < a.Length; i++)
            {
                if (a[i] == "--") { for (int j = i + 1; j < a.Length; j++) targetArgs.Add(a[j]); break; }
                switch (a[i])
                {
                    case "--timeout" when i + 1 < a.Length: timeout = int.Parse(a[++i], CultureInfo.InvariantCulture); break;
                    case "--guest-timeout" when i + 1 < a.Length: guestTo = int.Parse(a[++i], CultureInfo.InvariantCulture); break;
                    case "--ram" when i + 1 < a.Length: ram = uint.Parse(a[++i], CultureInfo.InvariantCulture); break;
                    case "--mode" when i + 1 < a.Length: mode = a[++i]; break;
                    case "--kernel" when i + 1 < a.Length: kernel = a[++i]; break;
                    case "--arg" when i + 1 < a.Length: targetArgs.Add(a[++i]); break;
                    case "--out" when i + 1 < a.Length: outJson = a[++i]; break;
                    default: throw new ArgumentException("unknown audit elf option: " + a[i]);
                }
            }
            var (ec, report) = AuditElf(file, targetArgs.ToArray(), timeout, guestTo, ram, mode, kernel, outJson);
            Console.WriteLine(JsonSerializer.Serialize(report, Workspace.Json));
            return ec;
        }
        if (sub == "image")
        {
            string fsType = "auto"; int timeout = 30; uint ram = 256; string mode = "jit"; string? kernel = null, outJson = null;
            for (int i = 3; i < a.Length; i++) switch (a[i])
            {
                case "--fstype" when i + 1 < a.Length: fsType = a[++i]; break;
                case "--timeout" when i + 1 < a.Length: timeout = int.Parse(a[++i], CultureInfo.InvariantCulture); break;
                case "--ram" when i + 1 < a.Length: ram = uint.Parse(a[++i], CultureInfo.InvariantCulture); break;
                case "--mode" when i + 1 < a.Length: mode = a[++i]; break;
                case "--kernel" when i + 1 < a.Length: kernel = a[++i]; break;
                case "--out" when i + 1 < a.Length: outJson = a[++i]; break;
                default: throw new ArgumentException("unknown audit image option: " + a[i]);
            }
            var (ec, report) = AuditImage(file, fsType, timeout, ram, mode, kernel, outJson);
            Console.WriteLine(JsonSerializer.Serialize(report, Workspace.Json));
            return ec;
        }
        throw new ArgumentException("unknown audit action: " + sub);
    }
}
