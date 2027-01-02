// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Starry;
using Starry.Store;

namespace StarryTasks.Tests;

internal sealed class TestFailureException(string message) : Exception(message);

internal sealed class SkipTestException(string message) : Exception(message);

internal sealed record TestCase(string Name, Func<TestContext, Task> Run);

internal sealed class TestContext(string root, string? srbkDll)
{
    public string Root { get; } = root;
    public string? SrbkDll { get; } = srbkDll;

    public string Subdirectory(string name)
    {
        string path = Path.Combine(Root, name);
        Directory.CreateDirectory(path);
        return path;
    }

    public string SubPath(string name) => Path.Combine(Root, name);

    public void Skip(string reason) => throw new SkipTestException(reason);
}

internal static class Assert
{
    public static void True(bool condition, string message)
    {
        if (!condition) throw new TestFailureException(message);
    }

    public static void Equal<T>(T expected, T actual, string label)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new TestFailureException($"{label}: expected '{expected}', got '{actual}'");
    }

    public static void NotEqual<T>(T unexpected, T actual, string label)
    {
        if (EqualityComparer<T>.Default.Equals(unexpected, actual))
            throw new TestFailureException($"{label}: did not expect '{actual}'");
    }

    public static void Contains(string needle, string? haystack, string label)
    {
        if (haystack is null || !haystack.Contains(needle, StringComparison.Ordinal))
            throw new TestFailureException($"{label}: missing text '{needle}' in '{haystack}'");
    }

    public static void SequenceEqual<T>(IEnumerable<T> expected, IEnumerable<T> actual, string label)
    {
        T[] left = [.. expected];
        T[] right = [.. actual];
        if (!left.SequenceEqual(right))
            throw new TestFailureException($"{label}: expected [{string.Join(", ", left)}], got [{string.Join(", ", right)}]");
    }

    public static TException Throws<TException>(Action action, string label) where TException : Exception
    {
        try { action(); }
        catch (TException e) { return e; }
        catch (Exception e)
        {
            throw new TestFailureException($"{label}: expected {typeof(TException).Name}, got {e.GetType().Name}: {e.Message}");
        }
        throw new TestFailureException($"{label}: expected {typeof(TException).Name}, but nothing was thrown");
    }

    public static async Task<TException> ThrowsAsync<TException>(Func<Task> action, string label) where TException : Exception
    {
        try { await action().ConfigureAwait(false); }
        catch (TException e) { return e; }
        catch (Exception e)
        {
            throw new TestFailureException($"{label}: expected {typeof(TException).Name}, got {e.GetType().Name}: {e.Message}");
        }
        throw new TestFailureException($"{label}: expected {typeof(TException).Name}, but nothing was thrown");
    }
}

internal sealed record ShellRunResult(int ExitCode, byte[] Stdout, byte[] Stderr, bool TimedOut)
{
    public string StdoutText => Encoding.UTF8.GetString(Stdout);
    public string StderrText => Encoding.UTF8.GetString(Stderr);
}

internal static class TestPlatform
{
    public static string Name => (OperatingSystem.IsWindows() ? "win-" : "linux-") +
        RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant();
}

internal static class TestShell
{
    public static async Task<ShellRunResult> RunAsync(CheckDefinition definition, string workingDirectory,
        TimeSpan timeout, IReadOnlyDictionary<string, string?>? extraEnvironment, CancellationToken ct)
    {
        var start = new ProcessStartInfo
        {
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        switch (definition.Shell)
        {
            case "cmd":
                if (!OperatingSystem.IsWindows()) throw new NotSupportedException("cmd shell requires Windows.");
                start.FileName = "cmd.exe";
                start.Arguments = "/d /s /c \"" + definition.Command + "\"";
                break;
            case "pwsh":
                start.FileName = OperatingSystem.IsWindows() ? "pwsh.exe" : "pwsh";
                start.ArgumentList.Add("-NoProfile");
                start.ArgumentList.Add("-NonInteractive");
                start.ArgumentList.Add("-Command");
                start.ArgumentList.Add(definition.Command);
                break;
            case "sh":
                start.FileName = OperatingSystem.IsWindows()
                    ? FirstExisting(@"C:\Program Files\Git\usr\bin\sh.exe", @"C:\Program Files\Git\bin\sh.exe") ?? "sh"
                    : "/bin/sh";
                start.ArgumentList.Add("-c");
                start.ArgumentList.Add(definition.Command);
                break;
            case "bash":
                start.FileName = OperatingSystem.IsWindows()
                    ? FirstExisting(@"C:\Program Files\Git\bin\bash.exe", @"C:\Program Files\Git\usr\bin\bash.exe") ?? "bash"
                    : "bash";
                start.ArgumentList.Add("-c");
                start.ArgumentList.Add(definition.Command);
                break;
            case "argv":
                if (definition.Argv is null || definition.Argv.Count == 0)
                    throw new InvalidOperationException("argv shell requires Argv.");
                start.FileName = definition.Argv[0];
                for (int i = 1; i < definition.Argv.Count; i++) start.ArgumentList.Add(definition.Argv[i]);
                break;
            default:
                throw new NotSupportedException("Host verifier does not support shell '" + definition.Shell + "'.");
        }
        if (extraEnvironment is not null)
            foreach ((string key, string? value) in extraEnvironment)
                start.Environment[key] = value;

        using var process = new Process { StartInfo = start };
        if (!process.Start()) throw new IOException("Failed to start " + start.FileName);
        try { process.StandardInput.Close(); } catch (IOException) { }
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(timeout);
        Task<byte[]> stdoutTask = ReadAllAsync(process.StandardOutput.BaseStream, deadline.Token);
        Task<byte[]> stderrTask = ReadAllAsync(process.StandardError.BaseStream, deadline.Token);
        bool timedOut = false;
        try
        {
            await process.WaitForExitAsync(deadline.Token).ConfigureAwait(false);
            await Task.WhenAll(stdoutTask, stderrTask).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            timedOut = true;
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { } catch (System.ComponentModel.Win32Exception) { }
            try { await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false); } catch (InvalidOperationException) { }
        }
        catch
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { } catch (System.ComponentModel.Win32Exception) { }
            throw;
        }
        byte[] stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : [];
        byte[] stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : [];
        return new ShellRunResult(timedOut ? -1 : process.ExitCode, stdout, stderr, timedOut);
    }

    private static async Task<byte[]> ReadAllAsync(Stream stream, CancellationToken ct)
    {
        using var memory = new MemoryStream();
        await stream.CopyToAsync(memory, ct).ConfigureAwait(false);
        return memory.ToArray();
    }

    private static string? FirstExisting(params string[] paths) => paths.FirstOrDefault(File.Exists);
}

/// <summary>Real trusted verifier used by tests: materializes the bound generation through
/// SnapshotStore.Fork, executes the target check for real, rewinds via Workspace.Checkpoint to
/// observe input writes, and only attests observations that match the actual execution.</summary>
internal sealed class HostProcessVerifier : ITrustedVerifier
{
    public const string VerifierIdentity = "starry-tasks-host-verifier-v1";

    private readonly SnapshotStore store;
    private readonly string scratchRoot;
    private readonly string machineIdentity;
    private readonly IReadOnlyDictionary<string, string?>? extraEnvironment;
    private int calls;

    public bool IncompleteObservation { get; init; }

    public int Calls => Volatile.Read(ref calls);

    public HostProcessVerifier(SnapshotStore store, string scratchRoot, string machineIdentity,
        IReadOnlyDictionary<string, string?>? extraEnvironment = null)
    {
        this.store = store;
        this.scratchRoot = Path.GetFullPath(scratchRoot);
        this.machineIdentity = machineIdentity;
        this.extraEnvironment = extraEnvironment;
    }

    public async Task<ExecutionObservation> ObserveAsync(VerificationTicket ticket, CheckDefinition definition,
        CancellationToken ct = default) => await ExecuteAsync(ticket, definition, ct).ConfigureAwait(false);

    public async ValueTask<VerificationVerdict> VerifyAsync(VerificationRequest request, CancellationToken ct = default)
    {
        Interlocked.Increment(ref calls);
        VerificationTicket ticket = request.Ticket;
        CheckDefinition definition = request.Definition;
        ExecutionObservation? claim = request.Claim;
        try
        {
            definition.Validate();
            if (!string.Equals(definition.Digest, ticket.DefinitionDigest, StringComparison.Ordinal))
                return VerificationVerdict.Rejected(VerifierIdentity, "DefinitionMismatch");
            if (ticket.Environment.Runtime != Runtimes.Host ||
                !string.Equals(ticket.Environment.Platform, TestPlatform.Name, StringComparison.OrdinalIgnoreCase))
                return VerificationVerdict.Unverifiable(VerifierIdentity, "EnvironmentUnavailable");
            if (!string.Equals(definition.MachineIdentity, machineIdentity, StringComparison.Ordinal))
                return VerificationVerdict.Unverifiable(VerifierIdentity, "MachineIdentityMismatch");
            if (claim is not null && !string.Equals(claim.TicketId, ticket.TicketId, StringComparison.Ordinal))
                return VerificationVerdict.Rejected(VerifierIdentity, "TicketMismatch");

            ExecutionObservation actual = await ExecuteAsync(ticket, definition, ct).ConfigureAwait(false);
            if (claim is not null && !Equals(claim, actual))
                return VerificationVerdict.Rejected(VerifierIdentity, "ClaimMismatch");
            string proof = Canonical.HashDomain("host-verifier-proof-v1",
                VerifierIdentity, ticket.TicketId, ticket.SubjectGeneration.Value, ticket.SubjectState.Value,
                actual.BeforeState.Value, actual.AfterState.Value, actual.DefinitionDigest, actual.EnvironmentDigest,
                actual.Command, actual.Shell, actual.ExitCode.ToString(CultureInfo.InvariantCulture),
                actual.OutputDigest, actual.CleanObservation ? "1" : "0", actual.MachineIdentity, actual.Runtime);
            return VerificationVerdict.Verified(VerifierIdentity, actual, proof);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception e)
        {
            Console.Error.WriteLine("VERIFIER EXCEPTION: " + e);
            return VerificationVerdict.Unverifiable(VerifierIdentity, e.GetType().Name + ": " + e.Message);
        }
    }

    private async Task<ExecutionObservation> ExecuteAsync(VerificationTicket ticket, CheckDefinition definition,
        CancellationToken ct)
    {
        StateId actualSubject = store.GetStateId(ticket.SubjectGeneration, ct);
        if (actualSubject != ticket.SubjectState)
            throw new InvalidOperationException("Subject state does not match the bound generation.");

        Directory.CreateDirectory(scratchRoot);
        string work = Path.Combine(scratchRoot, "v-" + Guid.NewGuid().ToString("N")[..12]);
        string afterState;
        ShellRunResult run;
        using (Workspace workspace = store.Fork(ticket.SubjectGeneration, work, ct))
        {
            try
            {
                run = await TestShell.RunAsync(definition, workspace.Root, TimeSpan.FromSeconds(90),
                    extraEnvironment, ct).ConfigureAwait(false);
                if (run.TimedOut) throw new TimeoutException("Check process timed out.");
                workspace.Checkpoint(ct);
                afterState = store.GetStateId(workspace.Current, ct).Value;
            }
            finally
            {
                try { workspace.Destroy(); }
                catch (IOException) { }
                catch (InvalidOperationException) { }
            }
        }
        string outputDigest = Canonical.Sha256Hex(run.Stdout);
        return new ExecutionObservation(
            ticket.TicketId, ticket.TaskId, ticket.AttemptId, ticket.Kind,
            ticket.Target.TargetGeneration, ticket.Target.TargetState,
            ticket.SubjectGeneration, ticket.SubjectState, new StateId(afterState),
            ticket.DefinitionDigest, ticket.EnvironmentDigest,
            definition.Command, definition.Shell, run.ExitCode, outputDigest,
            CleanObservation: !IncompleteObservation,
            machineIdentity, ticket.Environment.Runtime, "host-fork");
    }
}

internal sealed class CountingVerifier(ITrustedVerifier inner) : ITrustedVerifier
{
    private int calls;
    public int Calls => Volatile.Read(ref calls);

    public ValueTask<VerificationVerdict> VerifyAsync(VerificationRequest request, CancellationToken ct = default)
    {
        Interlocked.Increment(ref calls);
        return inner.VerifyAsync(request, ct);
    }
}

internal sealed class RejectingVerifier(VerificationOutcome outcome, string reason) : ITrustedVerifier
{
    public ValueTask<VerificationVerdict> VerifyAsync(VerificationRequest request, CancellationToken ct = default) =>
        ValueTask.FromResult(outcome == VerificationOutcome.Rejected
            ? VerificationVerdict.Rejected("rejecting-verifier", reason)
            : VerificationVerdict.Unverifiable("rejecting-verifier", reason));
}

internal sealed class ThrowingVerifier : ITrustedVerifier
{
    public ValueTask<VerificationVerdict> VerifyAsync(VerificationRequest request, CancellationToken ct = default) =>
        throw new InvalidOperationException("verifier backend unavailable");
}

internal sealed class FixedVerdictVerifier(VerificationVerdict verdict) : ITrustedVerifier
{
    public ValueTask<VerificationVerdict> VerifyAsync(VerificationRequest request, CancellationToken ct = default) =>
        ValueTask.FromResult(verdict);
}

internal enum CheckMode
{
    ExactlyOne,
    Dirty,
    FlakyEnvironment,
    ArgvVersion,
}

/// <summary>A small real Starry SnapshotStore project fixture with a target definition and helpers.</summary>
internal sealed class CheckFixture
{
    public const string TaskId = "task-1";
    public const string MachineIdentity = "test-machine:local";

    public string Root { get; }
    public string Source { get; }
    public string StoreRoot { get; }
    public string LedgerRoot { get; }
    public string Scratch { get; }
    public SnapshotStore Store { get; }
    public TaskEvidenceLedger Ledger { get; }
    public RefName TargetRef { get; } = new("main");
    public string DefinitionPath { get; } = "checks/definition.json";
    public CheckDefinition Definition { get; }
    public EnvironmentFingerprint Environment { get; }
    public GenerationId Base { get; }
    public TargetDefinition Target { get; }
    public HostProcessVerifier Verifier { get; }
    public CheckMode Mode { get; }

    private CheckFixture(string root, CheckMode mode, string dataBaseline)
    {
        Root = Path.GetFullPath(root);
        Mode = mode;
        Source = Path.Combine(Root, "source");
        StoreRoot = Path.Combine(Root, "store");
        LedgerRoot = Path.Combine(Root, "ledger");
        Scratch = Path.Combine(Root, "scratch");
        Directory.CreateDirectory(Source);
        Directory.CreateDirectory(Scratch);

        WriteSource("a.txt", "0");
        WriteSource("b.txt", "0");
        WriteSource("app.txt", "base");
        WriteSource("notes.txt", "base");
        WriteSource("tests/expected.txt", "protected");
        WriteSource("secret/hidden.txt", "secret");

        string checkFileName;
        string command;
        string shell;
        string script;
        switch (mode)
        {
            case CheckMode.ArgvVersion:
                shell = "argv";
                command = "dotnet --version";
                Definition = new CheckDefinition("argv-version", command, shell, ["checks/**"], MachineIdentity,
                    ["dotnet", "--version"]);
                checkFileName = "";
                script = "";
                break;
            default:
                if (OperatingSystem.IsWindows())
                {
                    shell = "cmd";
                    checkFileName = "check.cmd";
                    command = "checks\\" + checkFileName;
                    script = mode switch
                    {
                        CheckMode.ExactlyOne => "@echo off\r\nset /p A=<a.txt\r\nset /p B=<b.txt\r\nif \"%A%%B%\"==\"10\" goto pass\r\nif \"%A%%B%\"==\"01\" goto pass\r\necho FAIL\r\nexit /b 1\r\n:pass\r\necho PASS\r\nexit /b 0\r\n",
                        CheckMode.Dirty => "@echo off\r\necho changed>side-effect.txt\r\necho PASS\r\nexit /b 0\r\n",
                        CheckMode.FlakyEnvironment => "@echo off\r\nif \"%STARRY_TASK_FLAG%\"==\"pass\" goto pass\r\necho FAIL\r\nexit /b 1\r\n:pass\r\necho PASS\r\nexit /b 0\r\n",
                        _ => throw new ArgumentOutOfRangeException(nameof(mode)),
                    };
                }
                else
                {
                    shell = "sh";
                    checkFileName = "check.sh";
                    command = "sh checks/" + checkFileName;
                    script = mode switch
                    {
                        CheckMode.ExactlyOne => "a=$(cat a.txt)\nb=$(cat b.txt)\nif [ \"$a$b\" = \"10\" ] || [ \"$a$b\" = \"01\" ]; then echo PASS; exit 0; fi\necho FAIL; exit 1\n",
                        CheckMode.Dirty => "printf 'changed\\n' > side-effect.txt\necho PASS\nexit 0\n",
                        CheckMode.FlakyEnvironment => "if [ \"$STARRY_TASK_FLAG\" = \"pass\" ]; then echo PASS; exit 0; fi\necho FAIL; exit 1\n",
                        _ => throw new ArgumentOutOfRangeException(nameof(mode)),
                    };
                }
                Definition = new CheckDefinition(mode switch
                {
                    CheckMode.ExactlyOne => "exactly-one",
                    CheckMode.Dirty => "dirty-check",
                    CheckMode.FlakyEnvironment => "flaky-env-check",
                    _ => "check",
                }, command, shell, ["checks/**", "tests/**"], MachineIdentity);
                break;
        }
        if (checkFileName.Length != 0)
            WriteSource("checks/" + checkFileName, script);
        WriteSource(DefinitionPath, Encoding.UTF8.GetString(DefinitionCodec.ToUtf8(Definition)));

        Environment = new EnvironmentFingerprint(
            Runtime: Runtimes.Host,
            Platform: TestPlatform.Name,
            Image: "host-current",
            Toolchain: "test-toolchain",
            Dependencies: "none",
            DataBaseline: dataBaseline,
            ServiceRecipe: "none",
            ShellBuild: shell == "cmd" ? "host-cmd" : "host-" + shell,
            Network: "deny",
            Simulation: "none");
        Store = SnapshotStore.Open(StoreRoot);
        Base = Store.Initialize("main", Source);
        Ledger = new TaskEvidenceLedger(Store, LedgerRoot);
        Target = Ledger.LoadTarget(TargetRef, DefinitionPath, Environment);
        Verifier = new HostProcessVerifier(Store, Scratch, MachineIdentity);
    }

    public static CheckFixture Create(string root, CheckMode mode = CheckMode.ExactlyOne, string dataBaseline = "D0") =>
        new(root, mode, dataBaseline);

    public EnvironmentFingerprint WithDataBaseline(string dataBaseline) => Environment with { DataBaseline = dataBaseline };
    public EnvironmentFingerprint LinuxEnvironment() => Environment with
    {
        Runtime = Runtimes.ChrixLinux, Platform = "linux-x64", Image = "ubuntu-24.04-test",
        ShellBuild = "guest-bash",
    };
    public EnvironmentFingerprint OtherMachine(string machineImage = "guest-worker-2") => Environment with
    {
        Image = machineImage, Toolchain = "other-toolchain",
    };

    private void WriteSource(string relative, string text)
    {
        string path = Canonical.UnderRoot(Source, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text, new UTF8Encoding(false));
    }

    public RefName PrivateRef(string suffix) => PrivateRefs.For(TaskId, "candidates", suffix);

    public GenerationId CommitRef(RefName @ref, GenerationId parent, bool create, params (string Path, string Content)[] edits)
    {
        if (create)
        {
            if (!Store.TryUpdateRef(@ref, null, parent))
                throw new InvalidOperationException("Private ref already exists: " + @ref);
        }
        else if (!Store.TryGetRef(@ref, out GenerationId current) || current != parent)
        {
            throw new InvalidOperationException("Ref head changed for " + @ref);
        }
        using var changes = Store.BeginChanges(@ref.Value, parent);
        foreach ((string path, string content) in edits)
            changes.Write(path, Encoding.UTF8.GetBytes(content));
        PublishResult result = changes.Commit();
        if (!result.Published) throw new InvalidOperationException("Commit did not publish for " + @ref);
        return result.Head;
    }

    public GenerationId CommitCandidate(string name, GenerationId parent, params (string Path, string Content)[] edits) =>
        CommitRef(PrivateRef(name), parent, create: true, edits);

    public GenerationId CommitMain(GenerationId parent, params (string Path, string Content)[] edits) =>
        CommitRef(TargetRef, parent, create: false, edits);

    public GenerationId BranchAt(string branchName, GenerationId generation)
    {
        Store.CreateBranch(branchName, generation);
        return generation;
    }

    public VerificationTicket BindCandidate(GenerationId candidate, string attemptId = "attempt-1") =>
        Ledger.BindCandidate(Target, candidate, TaskId, attemptId);

    public string ReadGeneration(GenerationId generation, string path)
    {
        using Stream stream = Store.OpenRead(generation, path);
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    public string? ReadWorkspaceFile(GenerationId generation, string path) =>
        Store.Manifest(generation).GetEntry(path) is null ? null : ReadGeneration(generation, path);
}

internal static class TestPaths
{
    public static string RepoRoot()
    {
        foreach (string start in new[] { Environment.CurrentDirectory, AppContext.BaseDirectory })
        {
            var directory = new DirectoryInfo(start);
            while (directory is not null)
            {
                if (File.Exists(Path.Combine(directory.FullName, "integrations", "StarryTasks", "StarryTasks.csproj")))
                    return directory.FullName;
                directory = directory.Parent;
            }
        }
        throw new DirectoryNotFoundException("Could not locate the workspace root containing integrations/StarryTasks.");
    }
}
