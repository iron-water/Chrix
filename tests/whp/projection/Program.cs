// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.WhpTests;

static class Program
{
    static void PrintUsage()
    {
        Console.WriteLine(
            """
            Chrix.WhpProjection.Tests — real WHP Linux guest FUSE + overlayfs experiment

            Usage:
              Chrix.WhpProjection.Tests [options]

            Options:
              --repo <dir>        repository root (default: auto-detect from cwd / binary)
              --work <dir>        output directory (default: <repo>/.work/whp-projection)
              --initrd <file>     guest initramfs (default: <work>/initramfs.cpio)
              --kernel <file>     Linux bzImage (default: .work/chrix-linux/linux/bzImage, then
                                  .work/whp-stream, .work/whp-assets)
              --vmm <file>        chrix-whp.exe (default: .work/chrix-linux/linux/chrix-whp.exe, then
                                  .work/whp-stream, .work/whp-assets)
              --report <file>     JSON report path (default: <work>/report.json)
              --timeout <sec>     host deadline in seconds (default: 120)
              --verbose           echo guest logs while running
              --self-test         run host-only frame parser / fixture checks and exit
              --help              show this help

            The initramfs must contain the static guest program built by build_guest.sh
            (fuse-guest at /task/fuse-guest, overlay.ko at /task/overlay.ko, task-init
            at /init).  Run via run.ps1 to build it first.
            """);
    }

    static string? Next(string[] args, ref int i)
    {
        if (i + 1 >= args.Length)
        {
            Console.Error.WriteLine($"missing value for {args[i]}");
            return null;
        }
        return args[++i];
    }

    static string? FindRepo()
    {
        foreach (string start in new[] { Environment.CurrentDirectory, AppContext.BaseDirectory })
        {
            string? dir = Path.GetFullPath(start);
            for (int depth = 0; depth < 12 && dir != null; depth++)
            {
                if (File.Exists(Path.Combine(dir, "product", "Tasks", "Projection", "FuseProtocol.cs")))
                    return dir;
                dir = Path.GetDirectoryName(dir);
            }
        }
        return null;
    }

    static string? FirstExisting(params string[] paths) => paths.FirstOrDefault(File.Exists);

    static string Sha256File(string path)
    {
        try
        {
            using FileStream fs = File.OpenRead(path);
            return Convert.ToHexStringLower(SHA256.HashData(fs));
        }
        catch (Exception)
        {
            return "";
        }
    }

    static int Main(string[] args)
    {
        string? repo = null, initrd = null, kernel = null, vmmExe = null, reportPath = null, work = null;
        string? cmdline = null;
        int timeoutSec = 120;
        bool verbose = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--repo": repo = Next(args, ref i); break;
                case "--work": work = Next(args, ref i); break;
                case "--initrd": initrd = Next(args, ref i); break;
                case "--kernel": kernel = Next(args, ref i); break;
                case "--vmm": vmmExe = Next(args, ref i); break;
                case "--report": reportPath = Next(args, ref i); break;
                case "--cmdline": cmdline = Next(args, ref i); break;
                case "--timeout":
                    if (!int.TryParse(Next(args, ref i), out timeoutSec) || timeoutSec <= 0)
                    {
                        Console.Error.WriteLine("--timeout expects a positive number of seconds");
                        return 2;
                    }
                    break;
                case "--verbose": verbose = true; break;
                case "--self-test": return SelfTest.Run();
                case "--help":
                case "-h":
                    PrintUsage();
                    return 0;
                default:
                    Console.Error.WriteLine($"unknown argument: {args[i]}");
                    PrintUsage();
                    return 2;
            }
        }

        repo ??= FindRepo();
        if (repo == null)
        {
            Console.Error.WriteLine("cannot locate the repository root (looked for product/Tasks/Projection); pass --repo <dir>");
            return 2;
        }
        repo = Path.GetFullPath(repo);
        work ??= Path.Combine(repo, ".work", "whp-projection");
        // Prefer the verified task package (periodic stdout
        // fflush for binary COM1 frames, bounded RX, stdin thread stops on
        // close, THRI re-arm).  Older builds remain as fallbacks.
        kernel ??= FirstExisting(
            Path.Combine(repo, ".work", "chrix-linux", "linux", "bzImage"),
            Path.Combine(repo, ".work", "whp-stream", "bzImage"),
            Path.Combine(repo, ".work", "whp-assets", "bzImage")) ?? "";
        vmmExe ??= FirstExisting(
            Path.Combine(repo, ".work", "chrix-linux", "linux", "chrix-whp.exe"),
            Path.Combine(repo, ".work", "whp-stream", "chrix-whp.exe"),
            Path.Combine(repo, ".work", "whp-assets", "chrix-whp.exe")) ?? "";
        initrd ??= Path.Combine(work, "initramfs.cpio");
        reportPath ??= Path.Combine(work, "report.json");

        bool assetsOk = true;
        foreach (var (what, path, hint) in new[]
                 {
                     ("kernel", kernel, "expected .work/whp-stream/bzImage or .work/chrix-linux/linux/bzImage"),
                     ("vmm", vmmExe, "expected .work/whp-stream/chrix-whp.exe or .work/chrix-linux/linux/chrix-whp.exe"),
                     ("initrd", initrd, "run tests/whp/projection/run.ps1 (or build_guest.sh in WSL) first"),
                 })
        {
            if (!string.IsNullOrEmpty(path) && File.Exists(path)) continue;
            Console.Error.WriteLine($"missing {what}: {path} ({hint})");
            assetsOk = false;
        }
        if (!assetsOk) return 2;

        Directory.CreateDirectory(work);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(reportPath))!);

        var fixtures = FixtureSet.Create();
        var store = new ProjectionStore(fixtures.Objects);
        ProjectionGeneration initialGeneration = store.Publish(fixtures.ManifestA, "whp-projection-genA");
        ReadOnlyFuseProjection session = store.OpenSession(initialGeneration, coldWindow: true);

        string guestSource = Path.Combine(repo, "tests", "whp", "projection", "guest", "fuse-guest.c");
        string guestBinary = Path.Combine(work, "fuse-guest");
        var assets = new AssetsRecord
        {
            Kernel = kernel,
            KernelSha256 = Sha256File(kernel),
            Vmm = vmmExe,
            VmmSha256 = Sha256File(vmmExe),
            Initrd = Path.GetFullPath(initrd),
            InitrdSha256 = Sha256File(initrd),
            GuestSource = guestSource,
            GuestSourceSha256 = Sha256File(guestSource),
            GuestBinary = guestBinary,
            GuestBinarySha256 = Sha256File(guestBinary),
        };

        var options = new VmmOptions
        {
            Exe = vmmExe,
            Kernel = kernel,
            Initrd = Path.GetFullPath(initrd),
            TimeoutMs = Math.Min((timeoutSec + 20) * 1000, 600000),
        };
        if (!string.IsNullOrEmpty(cmdline))
        {
            Console.WriteLine($"[host] cmdline override = {cmdline}");
            options = new VmmOptions
            {
                Exe = options.Exe,
                Kernel = options.Kernel,
                Initrd = options.Initrd,
                TimeoutMs = options.TimeoutMs,
                MemoryMiB = options.MemoryMiB,
                Cpus = options.Cpus,
                Debug = options.Debug,
                Cmdline = cmdline,
            };
        }

        Console.WriteLine($"[host] repo      = {repo}");
        Console.WriteLine($"[host] kernel    = {kernel} sha256={assets.KernelSha256}");
        Console.WriteLine($"[host] vmm       = {vmmExe} sha256={assets.VmmSha256}");
        Console.WriteLine($"[host] initrd    = {assets.Initrd} sha256={assets.InitrdSha256}");
        Console.WriteLine($"[host] guest-src = {guestSource} sha256={assets.GuestSourceSha256}");
        Console.WriteLine($"[host] report    = {reportPath}");

        var sw = Stopwatch.StartNew();
        Experiment experiment;
        using (var vmm = new VmmProcess(options))
        {
            experiment = new Experiment(fixtures, session, initialGeneration, vmm);
            experiment.Run(timeoutSec);
            sw.Stop();

            int? exitCode = vmm.ExitCode;
            Report report = experiment.BuildReport(assets, repo, exitCode, sw.ElapsedMilliseconds);

            File.WriteAllText(reportPath, JsonSerializer.Serialize(report, new JsonSerializerOptions
            {
                WriteIndented = true,
                Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            }));
            File.WriteAllText(Path.Combine(work, "serial-text.log"), vmm.SerialText.Snapshot());
            File.WriteAllBytes(Path.Combine(work, "serial-raw.bin"), vmm.RawCapture);
            File.WriteAllText(Path.Combine(work, "vmm-stderr.log"), vmm.StderrText);
            var guestLog = new StringBuilder();
            foreach (string line in experiment.GuestLogs) guestLog.Append(line).Append('\n');
            File.WriteAllText(Path.Combine(work, "guest-log.txt"), guestLog.ToString());

            if (verbose)
            {
                foreach (string line in experiment.GuestLogs) Console.WriteLine("[guest-log] " + line);
            }

            foreach (GuestResultRecord r in report.GuestResults)
                Console.WriteLine($"[guest] {(r.Ok ? "PASS" : "FAIL")} {r.Name}  {r.Detail}");
            foreach (HostCheckRecord c in report.HostChecks)
                Console.WriteLine($"[host ] {(c.Ok ? "PASS" : "FAIL")} {c.Name}  {c.Detail}");

            int guestPass = report.GuestResults.Count(r => r.Ok);
            int hostPass = report.HostChecks.Count(c => c.Ok);
            Console.WriteLine($"=== guest {guestPass}/{report.GuestResults.Count} passed, " +
                              $"host {hostPass}/{report.HostChecks.Count} passed, vmmExit={report.VmmExitCode}, " +
                              $"fuseRequests={report.TotalFuseRequests}, protocolFaults={report.ProtocolFaults}, " +
                              $"duration={report.DurationMs} ms");
            if (report.Ok)
            {
                Console.WriteLine("RESULT: PASS");
                return 0;
            }
            Console.WriteLine("RESULT: FAIL — " + (report.FailureReason ?? "unknown failure"));
            if (report.TimedOut && verbose == false)
            {
                string serial = vmm.SerialText.Snapshot();
                Console.WriteLine("--- serial text tail ---");
                Console.WriteLine(serial.Length > 1500 ? serial[^1500..] : serial);
            }
            return 1;
        }
    }
}
