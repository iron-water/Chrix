// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace StarryTasks;

public sealed record ShirobakoCheckpoint(
    string Name,
    string Status,
    int Committed,
    int CompletedItems,
    int Total,
    int? FailedIndex,
    bool ReplayBlocked,
    IReadOnlyList<string> Actions);

/// <summary>Defensively parsed single-line Shirobako CLI envelope. Raw output is always retained.</summary>
public sealed record ShirobakoRunResult(
    bool Parsed,
    string? ParseError,
    bool AutoResumeDisabled,
    bool TimedOut,
    int ExitCode,
    string RawStdout,
    string RawStderr,
    string StateDirectory,
    string Command,
    bool? Ok,
    string? Status,
    string? ExecutionId,
    int? Attempts,
    int? ReusedCalls,
    int? CallCount,
    bool? DecisionRequired,
    string? DataId,
    string? ValueJson,
    int? DiagnosticCount,
    ShirobakoCheckpoint? Checkpoint,
    string? PreviousStatus,
    string? ResumeCommand);

public sealed record ShirobakoStoredAttempt(
    int Attempt,
    string Status,
    int ReusedCalls,
    int CallCount,
    IReadOnlyList<string> DataFiles,
    bool HasResult);

public sealed record ShirobakoStoredExecution(
    string Id,
    string Schema,
    string Status,
    int Attempts,
    int ReusedCalls,
    int CallCount,
    bool DecisionRequired,
    string RecordPath,
    string ExecutionDirectory,
    IReadOnlyList<ShirobakoStoredAttempt> AttemptRecords);

/// <summary>State-directory layout and record inspection for Shirobako v3 executions.</summary>
public static class ShirobakoState
{
    private static readonly Regex IdPattern = new(@"\A[A-Za-z0-9_-]{1,128}\z", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);

    public static string DefaultStateDirectory()
    {
        string? configured = Environment.GetEnvironmentVariable("SRBK_STATE");
        if (!string.IsNullOrWhiteSpace(configured)) return Path.GetFullPath(configured);
        string baseDirectory = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDirectory))
            baseDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "share");
        return Path.Combine(baseDirectory, "Shirobako", "state");
    }

    public static string ResolveStateDirectory(string? explicitState, bool useEnvironment = true)
    {
        if (!string.IsNullOrWhiteSpace(explicitState)) return Path.GetFullPath(explicitState);
        if (useEnvironment)
        {
            string? configured = Environment.GetEnvironmentVariable("SRBK_STATE");
            if (!string.IsNullOrWhiteSpace(configured)) return Path.GetFullPath(configured);
        }
        return DefaultStateDirectory();
    }

    /// <summary>Allocates a new, not-yet-existing state directory path under <paramref name="parent"/>.</summary>
    public static string CreateFreshStateDirectory(string parent, string? prefix = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(parent);
        string fullParent = Path.GetFullPath(parent);
        Directory.CreateDirectory(fullParent);
        string stem = string.IsNullOrWhiteSpace(prefix) ? "srbk-state-" : prefix;
        if (stem.IndexOfAny([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar, ':']) >= 0)
            throw new ArgumentException("State directory prefix must not contain path separators.", nameof(prefix));
        for (int i = 0; i < 32; i++)
        {
            string candidate = Path.Combine(fullParent, stem + Guid.NewGuid().ToString("N"));
            if (!Directory.Exists(candidate) && !File.Exists(candidate)) return candidate;
        }
        throw new IOException("Could not allocate a fresh Shirobako state directory.");
    }

    /// <summary>New verification runs must not reuse an old execution's state directory.</summary>
    public static string RequireFresh(string stateDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);
        string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(stateDirectory));
        if (File.Exists(full)) throw new TaskBindingException(TaskReasons.StateDirectoryNotFresh, "State path is a file: " + full);
        if (Directory.Exists(full))
        {
            if ((File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0)
                throw new TaskBindingException(TaskReasons.StateDirectoryNotFresh, "State directory is a link: " + full);
            if (Directory.EnumerateFileSystemEntries(full).Any())
                throw new TaskBindingException(TaskReasons.StateDirectoryNotFresh, "State directory already holds prior executions: " + full);
        }
        return full;
    }

    public static bool IsExecutionId(string? id) => id is not null && IdPattern.IsMatch(id);

    public static string ExecutionDirectory(string stateDirectory, string executionId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);
        if (!IsExecutionId(executionId))
            throw new TaskBindingException(TaskReasons.StateInvalid, "Invalid Shirobako execution id: " + executionId);
        string root = Path.GetFullPath(stateDirectory);
        string directory = Path.GetFullPath(Path.Combine(root, "executions", executionId));
        if (!directory.StartsWith(root + Path.DirectorySeparatorChar, OperatingSystem.IsWindows()
                ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            throw new TaskBindingException(TaskReasons.StateInvalid, "Execution directory escapes the state root.");
        return directory;
    }

    public static IReadOnlyList<string> ListExecutionIds(string stateDirectory)
    {
        string executions = Path.Combine(Path.GetFullPath(stateDirectory), "executions");
        if (!Directory.Exists(executions)) return [];
        return Directory.GetDirectories(executions).Select(Path.GetFileName).Where(IsExecutionId)
            .Select(static name => name!).Order(StringComparer.Ordinal).ToArray();
    }

    public static ShirobakoStoredExecution Read(string stateDirectory, string executionId)
    {
        string directory = ExecutionDirectory(stateDirectory, executionId);
        string recordPath = Path.Combine(directory, "record.json");
        if (!File.Exists(recordPath))
            throw new TaskBindingException(TaskReasons.ExecutionNotFound, "Shirobako execution was not found: " + executionId);
        using (JsonDocument document = ReadDocument(recordPath))
        {
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw Invalid(recordPath);
            string id = RequiredString(root, "id", recordPath);
            if (id != executionId) throw new TaskBindingException(TaskReasons.StateInvalid, "Stored execution id does not match its directory.");
            string schema = RequiredString(root, "schema", recordPath);
            string status = RequiredString(root, "status", recordPath);
            int attempts = RequiredInt(root, "attempts", recordPath);
            int reusedCalls = OptionalInt(root, "reusedCalls", recordPath) ?? 0;
            int callCount = OptionalInt(root, "callCount", recordPath) ?? 0;
            bool decisionRequired = OptionalBool(root, "decisionRequired", recordPath) ?? false;
            if (attempts < 1 || attempts > 100_000) throw Invalid(recordPath);

            var attemptRecords = new List<ShirobakoStoredAttempt>();
            for (int attempt = 1; attempt <= attempts; attempt++)
            {
                string attemptDir = Path.Combine(directory, "attempts", attempt.ToString(CultureInfo.InvariantCulture));
                string dataDir = Path.Combine(attemptDir, "data");
                string callsDir = Path.Combine(attemptDir, "calls");
                var dataFiles = Directory.Exists(dataDir)
                    ? Directory.GetFiles(dataDir, "*.json").Select(Path.GetFileName).Select(static name => name!).Order(StringComparer.Ordinal).ToArray()
                    : [];
                int calls = Directory.Exists(callsDir) ? Directory.GetFiles(callsDir, "*.json").Length : 0;
                string attemptStatus = status;
                int attemptReused = attempt == attempts ? reusedCalls : 0;
                int attemptCalls = attempt == attempts ? callCount : calls;
                string archived = Path.Combine(attemptDir, "record.json");
                if (attempt < attempts)
                {
                    if (!File.Exists(archived))
                        throw new TaskBindingException(TaskReasons.StateInvalid, "Archived attempt record is missing: " + archived);
                    using JsonDocument archivedDoc = ReadDocument(archived);
                    JsonElement archivedRoot = archivedDoc.RootElement;
                    if (archivedRoot.ValueKind != JsonValueKind.Object) throw Invalid(archived);
                    attemptStatus = OptionalString(archivedRoot, "status") ?? attemptStatus;
                    attemptReused = OptionalInt(archivedRoot, "reusedCalls", archived) ?? 0;
                    attemptCalls = OptionalInt(archivedRoot, "callCount", archived) ?? attemptCalls;
                }
                attemptRecords.Add(new ShirobakoStoredAttempt(attempt, attemptStatus, attemptReused, attemptCalls,
                    dataFiles, dataFiles.Contains("result.json", StringComparer.Ordinal)));
            }
            return new ShirobakoStoredExecution(id, schema, status, attempts, reusedCalls, callCount,
                decisionRequired, recordPath, directory, attemptRecords);
        }
    }

    internal static JsonDocument ReadDocument(string path)
    {
        try
        {
            using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            return JsonDocument.Parse(stream, new JsonDocumentOptions { AllowTrailingCommas = false, CommentHandling = JsonCommentHandling.Disallow, MaxDepth = 32 });
        }
        catch (JsonException e) { throw new InvalidDataException("Invalid Shirobako records JSON: " + path, e); }
    }

    internal static InvalidDataException Invalid(string path) => new("Malformed Shirobako record: " + path);

    internal static string RequiredString(JsonElement root, string name, string path) =>
        OptionalString(root, name) ?? throw Invalid(path);

    internal static bool TryGetProperty(JsonElement root, string name, out JsonElement value)
    {
        if (root.TryGetProperty(name, out value)) return true;
        foreach (JsonProperty property in root.EnumerateObject())
        {
            if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = property.Value;
                return true;
            }
        }
        value = default;
        return false;
    }

    internal static string? OptionalString(JsonElement root, string name)
    {
        if (!TryGetProperty(root, name, out JsonElement value)) return null;
        if (value.ValueKind == JsonValueKind.Null) return null;
        if (value.ValueKind != JsonValueKind.String) throw new InvalidDataException("Expected string for " + name);
        return value.GetString();
    }

    internal static int RequiredInt(JsonElement root, string name, string path) =>
        OptionalInt(root, name, path) ?? throw Invalid(path);

    internal static int? OptionalInt(JsonElement root, string name, string path)
    {
        if (!TryGetProperty(root, name, out JsonElement value)) return null;
        if (value.ValueKind == JsonValueKind.Null) return null;
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out int result)) throw Invalid(path);
        return result;
    }

    internal static bool? OptionalBool(JsonElement root, string name, string path)
    {
        if (!TryGetProperty(root, name, out JsonElement value)) return null;
        if (value.ValueKind == JsonValueKind.Null) return null;
        if (value.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) throw Invalid(path);
        return value.GetBoolean();
    }
}

/// <summary>Parses Shirobako's single-line JSON envelope without hiding malformed output.</summary>
public static class ShirobakoEnvelope
{
    public static ShirobakoRunResult Parse(string stdout, string stderr, int exitCode, string stateDirectory, string command)
    {
        stdout ??= "";
        stderr ??= "";
        string trimmed = stdout.Trim();
        if (trimmed.Length == 0) return Invalid("empty stdout");
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(trimmed, new JsonDocumentOptions
            {
                AllowTrailingCommas = false, CommentHandling = JsonCommentHandling.Disallow, MaxDepth = 32,
            });
        }
        catch (JsonException e) { return Invalid("invalid JSON: " + e.Message); }
        using (document)
        {
            try
            {
                JsonElement root = document.RootElement;
                if (root.ValueKind != JsonValueKind.Object) return Invalid("envelope is not an object");
                bool? ok = ShirobakoState.OptionalBool(root, "ok", "stdout");
                string? status = ShirobakoState.OptionalString(root, "status");
                if (ok is null || status is null) return Invalid("envelope lacks ok/status");
                string? executionId = ShirobakoState.OptionalString(root, "executionId");
                if (executionId is not null && !ShirobakoState.IsExecutionId(executionId))
                    return Invalid("invalid executionId");
                if (status is "succeeded" or "failed" or "suspended" or "interrupted" or "cancelled" or "running" && executionId is null)
                    return Invalid("execution envelope lacks executionId");

                string? previousStatus = ShirobakoState.OptionalString(root, "previousStatus");
                string? resumeCommand = ShirobakoState.OptionalString(root, "resumeCommand");
                string? dataId = ShirobakoState.OptionalString(root, "dataId");
                int? attempts = ShirobakoState.OptionalInt(root, "attempts", "stdout");
                int? reusedCalls = ShirobakoState.OptionalInt(root, "reusedCalls", "stdout");
                int? callCount = ShirobakoState.OptionalInt(root, "callCount", "stdout");
                bool? decisionRequired = ShirobakoState.OptionalBool(root, "decisionRequired", "stdout");
                if (attempts is < 1) return Invalid("invalid attempts");
                if (reusedCalls is < 0 || callCount is < 0) return Invalid("invalid call counters");

                string? valueJson = null;
                if (ShirobakoState.TryGetProperty(root, "value", out JsonElement value)) valueJson = value.GetRawText();

                int? diagnostics = null;
                if (ShirobakoState.TryGetProperty(root, "diagnostics", out JsonElement diagnosticsElement))
                {
                    if (diagnosticsElement.ValueKind == JsonValueKind.Array) diagnostics = diagnosticsElement.GetArrayLength();
                    else if (diagnosticsElement.ValueKind != JsonValueKind.Null) return Invalid("invalid diagnostics");
                }

                ShirobakoCheckpoint? checkpoint = null;
                if (ShirobakoState.TryGetProperty(root, "checkpoint", out JsonElement checkpointElement) && checkpointElement.ValueKind != JsonValueKind.Null)
                {
                    if (checkpointElement.ValueKind != JsonValueKind.Object) return Invalid("invalid checkpoint");
                    string name = ShirobakoState.OptionalString(checkpointElement, "name") ?? "";
                    string checkpointStatus = ShirobakoState.OptionalString(checkpointElement, "status") ?? "";
                    int committed = ShirobakoState.OptionalInt(checkpointElement, "committed", "stdout") ?? 0;
                    int completedItems = ShirobakoState.OptionalInt(checkpointElement, "completedItems", "stdout") ?? 0;
                    int total = ShirobakoState.OptionalInt(checkpointElement, "total", "stdout") ?? 0;
                    int? failedIndex = ShirobakoState.OptionalInt(checkpointElement, "failedIndex", "stdout");
                    bool replayBlocked = ShirobakoState.OptionalBool(checkpointElement, "replayBlocked", "stdout") ?? false;
                    var actions = new List<string>();
                    if (ShirobakoState.TryGetProperty(checkpointElement, "actions", out JsonElement actionsElement) &&
                        actionsElement.ValueKind != JsonValueKind.Null)
                    {
                        if (actionsElement.ValueKind != JsonValueKind.Array) return Invalid("invalid checkpoint actions");
                        foreach (JsonElement action in actionsElement.EnumerateArray())
                        {
                            if (action.ValueKind != JsonValueKind.String) return Invalid("invalid checkpoint action");
                            actions.Add(action.GetString() ?? "");
                        }
                    }
                    checkpoint = new ShirobakoCheckpoint(name, checkpointStatus, committed, completedItems, total,
                        failedIndex, replayBlocked, actions);
                }

                return new ShirobakoRunResult(true, null, false, false, exitCode, stdout, stderr,
                    stateDirectory, command, ok, status, executionId, attempts, reusedCalls, callCount,
                    decisionRequired, dataId, valueJson, diagnostics, checkpoint, previousStatus, resumeCommand);
            }
            catch (Exception e) when (e is InvalidDataException or InvalidOperationException or FormatException)
            {
                return Invalid(e.Message);
            }
        }

        ShirobakoRunResult Invalid(string error) => new(false, error, true, false, exitCode, stdout, stderr,
            stateDirectory, command, null, null, null, null, null, null, null, null, null, null, null, null, null);
    }
}

/// <summary>Runs a real Shirobako CLI (srbk.dll or executable) with a leading --state directory.</summary>
public sealed class ShirobakoClient
{
    private readonly bool isDll;

    public string CliPath { get; }
    public string Launcher { get; }

    public ShirobakoClient(string cliPath, string? dotnetPath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(cliPath);
        CliPath = Path.GetFullPath(cliPath);
        if (!File.Exists(CliPath)) throw new FileNotFoundException("Shirobako CLI not found.", CliPath);
        isDll = Path.GetExtension(CliPath).Equals(".dll", StringComparison.OrdinalIgnoreCase);
        Launcher = isDll ? (string.IsNullOrWhiteSpace(dotnetPath) ? "dotnet" : dotnetPath) : CliPath;
    }

    /// <summary>Run a new script in a caller-provided state directory. Use CreateFreshStateDirectory for verification runs.</summary>
    public Task<ShirobakoRunResult> RunAsync(string script, string workingDirectory, string stateDirectory,
        TimeSpan? timeout = null, CancellationToken ct = default) =>
        ExecuteAsync(["run", "-c", script], workingDirectory, stateDirectory, "run", timeout, ct);

    public Task<ShirobakoRunResult> ResumeAsync(string executionId, string workingDirectory, string stateDirectory,
        IReadOnlyList<string>? extraArguments = null, TimeSpan? timeout = null, CancellationToken ct = default)
    {
        if (!ShirobakoState.IsExecutionId(executionId))
            throw new TaskBindingException(TaskReasons.StateInvalid, "Invalid Shirobako execution id: " + executionId);
        var arguments = new List<string> { "resume", executionId };
        if (extraArguments is not null) arguments.AddRange(extraArguments);
        return ExecuteAsync(arguments, workingDirectory, stateDirectory, "resume", timeout, ct);
    }

    private async Task<ShirobakoRunResult> ExecuteAsync(IReadOnlyList<string> commandArguments,
        string workingDirectory, string stateDirectory, string command, TimeSpan? timeout, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(commandArguments);
        ArgumentException.ThrowIfNullOrWhiteSpace(workingDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);
        string cwd = Path.GetFullPath(workingDirectory);
        string state = Path.GetFullPath(stateDirectory);
        if (!Directory.Exists(cwd)) throw new DirectoryNotFoundException(cwd);
        TimeSpan limit = timeout ?? TimeSpan.FromSeconds(120);
        if (limit <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(timeout));

        var start = new ProcessStartInfo
        {
            FileName = Launcher,
            WorkingDirectory = cwd,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = new UTF8Encoding(false),
            StandardErrorEncoding = new UTF8Encoding(false),
        };
        if (isDll) start.ArgumentList.Add(CliPath);
        start.ArgumentList.Add("--state");
        start.ArgumentList.Add(state);
        foreach (string argument in commandArguments) start.ArgumentList.Add(argument);

        using var process = new Process { StartInfo = start };
        if (!process.Start()) throw new InvalidOperationException("Failed to start Shirobako CLI.");
        try { process.StandardInput.Close(); } catch (IOException) { }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(limit);
        Task<byte[]> stdoutTask = ReadAllBytesAsync(process.StandardOutput.BaseStream, deadline.Token);
        Task<byte[]> stderrTask = ReadAllBytesAsync(process.StandardError.BaseStream, deadline.Token);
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

        byte[] stdoutBytes = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : [];
        byte[] stderrBytes = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : [];
        string stdout = Encoding.UTF8.GetString(stdoutBytes);
        string stderr = Encoding.UTF8.GetString(stderrBytes);
        if (timedOut)
        {
            ShirobakoRunResult raw = ShirobakoEnvelope.Parse(stdout, stderr, -1, state, command);
            return raw with { Parsed = false, ParseError = raw.ParseError ?? "timeout", AutoResumeDisabled = true, TimedOut = true };
        }
        int exitCode = process.ExitCode;
        return ShirobakoEnvelope.Parse(stdout, stderr, exitCode, state, command);
    }

    private static async Task<byte[]> ReadAllBytesAsync(Stream stream, CancellationToken ct)
    {
        using var memory = new MemoryStream();
        await stream.CopyToAsync(memory, ct).ConfigureAwait(false);
        return memory.ToArray();
    }
}
