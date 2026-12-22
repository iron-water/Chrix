// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;

namespace Chrix.Product;

internal sealed class CliDirectoryGrant : IDisposable
{
    sealed record DirectoryApproval(int Index, string Directory);
    readonly CliApproval? approval;
    internal string[] Arguments { get; }

    internal CliDirectoryGrant(string[] args)
    {
        Arguments = args;
        if (args.Length < 4 || args[0] is not ("create" or "configure")) return;
        for (int i = 2; i < args.Length; i++)
        {
            if (args[i] is "--arch" or "--disk-size" or "--distro" or "--egress-policy" or "--ram" or "--cpus" or "--forward") { i++; continue; }
            if (args[i] is not ("--share-ro" or "--share-rw" or "--cache")) continue;
            if (++i >= args.Length) throw new ArgumentException("directory required");
            string path = CliApproval.CheckDirectory(Path.GetFullPath(args[i]));
            approval = CliApproval.Issue(args, [i], new DirectoryApproval(i, path));
            Arguments = approval.Arguments;
            return;
        }
    }

    internal static string? Consume(string[] args, int index, string cwd)
    {
        if (!CliApproval.IsReference(args[index])) return null;
        if (args[0] is not ("create" or "configure") || args[index - 1] is not ("--share-ro" or "--share-rw" or "--cache"))
            throw CliApproval.Denied();
        var approved = CliApproval.Consume<DirectoryApproval>(args, index, cwd);
        if (approved.Index != index) throw CliApproval.Denied();
        return CliApproval.CheckDirectory(approved.Directory);
    }

    public void Dispose() => approval?.Dispose();
}

// A short-lived local record authorizes one argv on one daemon endpoint. The
// named pipe and approval directory both operate within one Windows account.
internal sealed class CliApproval : IDisposable
{
    const string Prefix = "/workspace/.chrix-grant-";
    const int LifetimeMs = 30000;
    static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix", "approvals");
    sealed record Approval<T>(string[] Arguments, string Endpoint, long Expires, T Data);
    readonly FileStream record;
    internal string[] Arguments { get; }

    CliApproval(string[] args, FileStream record) { Arguments = args; this.record = record; }

    internal static CliApproval Issue<T>(string[] original, IEnumerable<int> positions, T data)
    {
        string id = Guid.NewGuid().ToString("N");
        string[] args = (string[])original.Clone();
        foreach (int index in positions) args[index] = Prefix + id;
        Directory.CreateDirectory(Root);
        CheckDirectory(Root);
        var file = new FileStream(Path.Combine(Root, id), FileMode.CreateNew, FileAccess.ReadWrite,
            FileShare.Read | FileShare.Delete, 4096, FileOptions.DeleteOnClose);
        try
        {
            JsonSerializer.Serialize(file, new Approval<T>(args, DaemonServer.PipeName(), Environment.TickCount64 + LifetimeMs, data));
            file.Flush(true);
            return new CliApproval(args, file);
        }
        catch { file.Dispose(); throw; }
    }

    internal static bool IsReference(string argument) => argument.StartsWith(Prefix, StringComparison.Ordinal);

    internal static T Consume<T>(string[] args, int index, string cwd) where T : class
    {
        string id = args[index][Prefix.Length..];
        if (cwd != "/workspace" || !Guid.TryParseExact(id, "N", out _)) throw Denied();
        CheckDirectory(Root);
        string source = Path.Combine(Root, id);
        string claimed = Path.Combine(Root, Guid.NewGuid().ToString("N") + ".claimed");
        bool moved = false;
        try
        {
            File.Move(source, claimed); // Atomic claim, including concurrent requests.
            moved = true;
            if ((File.GetAttributes(claimed) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0) throw Denied();
            using var input = new FileStream(claimed, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (input.Length is <= 0 or > 262144) throw Denied();
            var grant = JsonSerializer.Deserialize<Approval<T>>(input);
            if (grant?.Data is null || grant.Arguments is null || !grant.Arguments.SequenceEqual(args, StringComparer.Ordinal) ||
                grant.Endpoint != ListeningEndpoint() || grant.Expires - Environment.TickCount64 is < 0 or > LifetimeMs)
                throw Denied();
            return grant.Data;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { throw Denied(); }
        finally { if (moved) File.Delete(claimed); }
    }

    static string ListeningEndpoint()
    {
        string? endpoint = null;
        string[] argv = Environment.GetCommandLineArgs();
        if (argv is [_, "daemon", ..])
            for (int i = 2; i + 1 < argv.Length; i++)
                if (argv[i] == "--pipe") endpoint = argv[++i];
        return endpoint ?? DaemonServer.PipeName();
    }

    internal static RpcFault Denied() => new(-32005, "missing, invalid or stale local CLI approval");

    internal static string CheckDirectory(string dir)
    {
        if (!Path.IsPathFullyQualified(dir) || Path.GetPathRoot(dir)?.Length != 3 || !Directory.Exists(dir)) throw Denied();
        for (string? current = dir; current != null; current = Path.GetDirectoryName(current))
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) throw Denied();
        return dir;
    }

    public void Dispose() => record.Dispose();
}
