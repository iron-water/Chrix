// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Chrix.Sdk;

/// <summary>Base class for every Chrix task RPC client failure.</summary>
public class TaskClientException : Exception
{
    public TaskClientException(string message, Exception? innerException = null) : base(message, innerException)
    {
    }
}

/// <summary>The task service answered <c>{"ok":false,"error":{"code":...,"message":...}}</c>.</summary>
public sealed class TaskRpcException : TaskClientException
{
    public TaskRpcException(string code, string message, string method) : base(message)
    {
        Code = code;
        Method = method;
    }

    /// <summary>The non-empty <c>error.code</c> string reported by the task service.</summary>
    public string Code { get; }

    /// <summary>The task method that produced the error response.</summary>
    public string Method { get; }
}

/// <summary>Stdout was malformed, truncated, non-UTF-8, oversized or not a valid response envelope.</summary>
public sealed class TaskProtocolException : TaskClientException
{
    public TaskProtocolException(string message, Exception? innerException = null) : base(message, innerException)
    {
    }
}

/// <summary>The task RPC process did not finish within the call timeout (it was killed, never retried).</summary>
public sealed class TaskTimeoutException : TaskClientException
{
    public TaskTimeoutException(string message) : base(message)
    {
    }
}

/// <summary>The child could not be started or exited without a usable response.</summary>
public sealed class TaskTransportException : TaskClientException
{
    public TaskTransportException(string message, int? exitCode = null, Exception? innerException = null)
        : base(message, innerException)
    {
        ExitCode = exitCode;
    }

    /// <summary>Process exit code when the child ran and exited; <c>null</c> when it could not be started.</summary>
    public int? ExitCode { get; }
}

/// <summary>
/// Zero-dependency .NET client for the Chrix task RPC (<c>chrix task rpc</c>).
/// <para>
/// Transport: one child process per call. The caller supplies an argv prefix (for example
/// <c>["dotnet", "C:/Chrix/chrix.dll"]</c>); the client appends <c>task rpc</c>, writes one UTF-8
/// JSON object <c>{"method":...,"params":{...}}</c> to stdin and closes it, then reads one JSON
/// response from stdout: <c>{"ok":true,"result":{...}}</c> or
/// <c>{"ok":false,"error":{"code":...,"message":...}}</c>.
/// </para>
/// <para>
/// Malformed, truncated, non-UTF-8, non-JSON or oversized stdout is rejected with
/// <see cref="TaskProtocolException"/>; timeouts kill the child and raise
/// <see cref="TaskTimeoutException"/>; nothing is ever retried. Parameter names are passed through
/// verbatim (camelCase as given; dictionary and <see cref="JsonElement"/> keys are never renamed).
/// Authorization travels only through the child environment variable <c>CHRIX_TASK_TOKEN</c>
/// (inherited or set with <c>token</c>) and the state directory through <c>CHRIX_HOME</c>; the
/// token never appears in argv, stdin JSON, public properties or exception messages (diagnostic
/// text is redacted). The client is stateless and safe for concurrent calls.
/// </para>
/// </summary>
public sealed class TaskClient
{
    public const int DefaultMaxOutputBytes = 1024 * 1024;
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(60);
    private const int StderrLimit = 64 * 1024;
    private const int SnippetChars = 512;
    private const string Redacted = "[redacted]";

    private static readonly JsonSerializerOptions ParameterJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    };

    private static readonly HashSet<string> KnownMethods = new(StringComparer.Ordinal)
    {
        "task.run",
        "task.observe",
        "case.capture",
        "case.try",
        "case.compare",
        "artifact.take",
        "task.handover",
        "task.release",
        "task.cancel",
        "task.exec",
        "task.output",
        "effect.request",
        "effect.status",
        "effect.decide",
        "effect.send",
    };

    private static readonly JsonElement EmptyObject = JsonDocument.Parse("{}").RootElement.Clone();
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly string[] _commandPrefix;
    private readonly string? _token;
    private readonly string? _home;
    private readonly Dictionary<string, string>? _environment;
    private readonly string? _workingDirectory;

    /// <summary>The task RPC methods understood by this client.</summary>
    public static IReadOnlyList<string> Methods { get; } = new ReadOnlyCollection<string>(
    [
        "task.run",
        "task.observe",
        "case.capture",
        "case.try",
        "case.compare",
        "artifact.take",
        "task.handover",
        "task.release",
        "task.cancel",
        "task.exec",
        "task.output",
        "effect.request",
        "effect.status",
        "effect.decide",
        "effect.send",
    ]);

    /// <summary>
    /// Create a client for an explicitly given command argv prefix. Every call runs
    /// <c>prefix + ["task", "rpc"]</c> without a shell.
    /// </summary>
    /// <param name="commandPrefix">Executable and leading arguments, for example <c>["dotnet", "chrix.dll"]</c>.</param>
    /// <param name="token">When non-null, sets the child's <c>CHRIX_TASK_TOKEN</c>; null inherits the caller's environment.</param>
    /// <param name="home">When non-null, sets the child's <c>CHRIX_HOME</c>; null inherits the caller's environment.</param>
    /// <param name="environment">When non-null, replaces the child environment entirely (inherited variables are dropped).</param>
    /// <param name="timeout">Default per-call timeout; <see cref="DefaultTimeout"/> when null.</param>
    /// <param name="maxOutputBytes">Maximum accepted stdout size in bytes; default 1 MiB.</param>
    /// <param name="workingDirectory">Optional child working directory; null inherits the current directory.</param>
    public TaskClient(
        IEnumerable<string> commandPrefix,
        string? token = null,
        string? home = null,
        IReadOnlyDictionary<string, string>? environment = null,
        TimeSpan? timeout = null,
        int maxOutputBytes = DefaultMaxOutputBytes,
        string? workingDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(commandPrefix);
        string[] prefix;
        try
        {
            prefix = commandPrefix.ToArray();
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            throw new ArgumentException("commandPrefix must be an enumerable of strings", nameof(commandPrefix), ex);
        }

        if (prefix.Length == 0)
        {
            throw new ArgumentException("commandPrefix must not be empty", nameof(commandPrefix));
        }

        for (int i = 0; i < prefix.Length; i++)
        {
            if (prefix[i] is null)
            {
                throw new ArgumentException($"commandPrefix[{i}] must be a non-null string", nameof(commandPrefix));
            }

            if (prefix[i].Contains('\0'))
            {
                throw new ArgumentException($"commandPrefix[{i}] must not contain NUL", nameof(commandPrefix));
            }
        }

        if (string.IsNullOrWhiteSpace(prefix[0]))
        {
            throw new ArgumentException("commandPrefix[0] must be a non-empty executable", nameof(commandPrefix));
        }

        if (token is not null)
        {
            ValidateEnvText(token, nameof(token), allowEmpty: false);
        }

        if (home is not null)
        {
            ValidateEnvText(home, nameof(home), allowEmpty: true);
        }

        Dictionary<string, string>? checkedEnvironment = null;
        if (environment is not null)
        {
            var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
            checkedEnvironment = new Dictionary<string, string>(comparer);
            foreach (var pair in environment)
            {
                if (string.IsNullOrEmpty(pair.Key) || pair.Key.Contains('\0') || pair.Key.Contains('='))
                {
                    throw new ArgumentException("environment keys must be non-empty strings without NUL or '='", nameof(environment));
                }

                if (pair.Value is null)
                {
                    throw new ArgumentException("environment values must be non-null strings", nameof(environment));
                }

                ValidateEnvText(pair.Value, nameof(environment), allowEmpty: true);
                checkedEnvironment[pair.Key] = pair.Value;
            }
        }

        if (workingDirectory is not null && (workingDirectory.Length == 0 || workingDirectory.Contains('\0')))
        {
            throw new ArgumentException("workingDirectory must be a non-empty path without NUL", nameof(workingDirectory));
        }

        var effectiveTimeout = timeout ?? DefaultTimeout;
        if (effectiveTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout), "timeout must be positive");
        }

        if (effectiveTimeout.TotalMilliseconds > uint.MaxValue - 1)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout), "timeout is too large");
        }

        if (maxOutputBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxOutputBytes), "maxOutputBytes must be positive");
        }

        _commandPrefix = prefix;
        _token = token;
        _home = home;
        _environment = checkedEnvironment;
        _workingDirectory = workingDirectory;
        Timeout = effectiveTimeout;
        MaxOutputBytes = maxOutputBytes;
    }

    /// <summary>The argv prefix passed by the caller (without the appended <c>task rpc</c>).</summary>
    public IReadOnlyList<string> CommandPrefix => Array.AsReadOnly(_commandPrefix);

    /// <summary>Default per-call timeout.</summary>
    public TimeSpan Timeout { get; }

    /// <summary>Maximum accepted stdout size in bytes.</summary>
    public int MaxOutputBytes { get; }

    /// <summary>True when <paramref name="method"/> is one of the eight supported task methods.</summary>
    public static bool IsSupportedMethod(string method) => method is not null && KnownMethods.Contains(method);

    /// <summary>
    /// Execute one task RPC request and return the <c>result</c> JSON object. The returned element
    /// is an independent clone. <paramref name="parameters"/> may be null/undefined (sent as
    /// <c>{}</c>), a <see cref="JsonElement"/> object, a dictionary (keys passed verbatim) or a
    /// serializable object (property names camelCase, null members preserved).
    /// </summary>
    /// <exception cref="ArgumentException">The method is unknown or the parameters are not a JSON object.</exception>
    /// <exception cref="TaskRpcException">The service answered with a structured error.</exception>
    /// <exception cref="TaskProtocolException">Stdout was malformed, truncated or over the output cap.</exception>
    /// <exception cref="TaskTimeoutException">The timeout expired; the child was killed.</exception>
    /// <exception cref="TaskTransportException">The child could not start or produced no response.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<JsonElement> CallAsync(
        string method,
        object? parameters = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(method);
        if (!KnownMethods.Contains(method))
        {
            throw new ArgumentException($"unsupported task method: {method}", nameof(method));
        }

        var effectiveTimeout = timeout ?? Timeout;
        if (effectiveTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout), "timeout must be positive");
        }

        if (effectiveTimeout.TotalMilliseconds > uint.MaxValue - 1)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout), "timeout is too large");
        }

        byte[] request = BuildRequest(method, parameters);
        cancellationToken.ThrowIfCancellationRequested();
        return await ExecuteAsync(request, method, effectiveTimeout, cancellationToken).ConfigureAwait(false);
    }

    public Task<JsonElement> TaskRunAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("task.run", parameters, timeout, cancellationToken);

    public Task<JsonElement> TaskObserveAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("task.observe", parameters, timeout, cancellationToken);

    public Task<JsonElement> CaseCaptureAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("case.capture", parameters, timeout, cancellationToken);

    public Task<JsonElement> CaseTryAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("case.try", parameters, timeout, cancellationToken);

    public Task<JsonElement> CaseCompareAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("case.compare", parameters, timeout, cancellationToken);

    public Task<JsonElement> ArtifactTakeAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("artifact.take", parameters, timeout, cancellationToken);

    public Task<JsonElement> TaskHandoverAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("task.handover", parameters, timeout, cancellationToken);

    public Task<JsonElement> TaskReleaseAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("task.release", parameters, timeout, cancellationToken);

    public Task<JsonElement> TaskCancelAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("task.cancel", parameters, timeout, cancellationToken);

    public Task<JsonElement> TaskExecAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("task.exec", parameters, timeout, cancellationToken);

    public Task<JsonElement> TaskOutputAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("task.output", parameters, timeout, cancellationToken);

    public Task<JsonElement> EffectRequestAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("effect.request", parameters, timeout, cancellationToken);

    public Task<JsonElement> EffectStatusAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("effect.status", parameters, timeout, cancellationToken);

    public Task<JsonElement> EffectDecideAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("effect.decide", parameters, timeout, cancellationToken);

    public Task<JsonElement> EffectSendAsync(object? parameters = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CallAsync("effect.send", parameters, timeout, cancellationToken);

    private static void ValidateEnvText(string value, string name, bool allowEmpty)
    {
        if (value.Contains('\0'))
        {
            throw new ArgumentException($"{name} must not contain NUL", name);
        }

        if (!allowEmpty && string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException($"{name} must be non-empty", name);
        }
    }

    private static JsonElement SerializeParameters(object? parameters)
    {
        switch (parameters)
        {
            case null:
                return EmptyObject;
            case JsonElement element:
                if (element.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
                {
                    return EmptyObject;
                }

                if (element.ValueKind != JsonValueKind.Object)
                {
                    throw new ArgumentException("parameters must be a JSON object", nameof(parameters));
                }

                return element;
            default:
                JsonElement serialized;
                try
                {
                    serialized = JsonSerializer.SerializeToElement(parameters, parameters.GetType(), ParameterJsonOptions);
                }
                catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException or ArgumentException)
                {
                    throw new ArgumentException("parameters could not be serialized as a JSON object", nameof(parameters), ex);
                }

                if (serialized.ValueKind != JsonValueKind.Object)
                {
                    throw new ArgumentException("parameters must serialize to a JSON object", nameof(parameters));
                }

                return serialized;
        }
    }

    private static byte[] BuildRequest(string method, object? parameters)
    {
        JsonElement paramsElement = SerializeParameters(parameters);
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("method", method);
            writer.WritePropertyName("params");
            paramsElement.WriteTo(writer);
            writer.WriteEndObject();
        }

        return buffer.ToArray();
    }

    private static void SetEnvironmentVariable(ProcessStartInfo psi, string name, string value)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var existing = new List<string>();
        foreach (var key in psi.Environment.Keys)
        {
            if (string.Equals(key, name, comparison))
            {
                existing.Add(key);
            }
        }

        foreach (var key in existing)
        {
            psi.Environment.Remove(key);
        }

        psi.Environment[name] = value;
    }

    private static string EffectiveToken(ProcessStartInfo psi)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        foreach (var pair in psi.Environment)
        {
            if (string.Equals(pair.Key, "CHRIX_TASK_TOKEN", comparison) && !string.IsNullOrEmpty(pair.Value))
            {
                return pair.Value!;
            }
        }

        return "";
    }

    private ProcessStartInfo BuildStartInfo()
    {
        var psi = new ProcessStartInfo
        {
            FileName = _commandPrefix[0],
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        for (int i = 1; i < _commandPrefix.Length; i++)
        {
            psi.ArgumentList.Add(_commandPrefix[i]);
        }

        psi.ArgumentList.Add("task");
        psi.ArgumentList.Add("rpc");
        if (_workingDirectory is not null)
        {
            psi.WorkingDirectory = _workingDirectory;
        }

        if (_environment is not null)
        {
            psi.Environment.Clear();
            foreach (var pair in _environment)
            {
                psi.Environment[pair.Key] = pair.Value;
            }
        }

        if (_token is not null)
        {
            SetEnvironmentVariable(psi, "CHRIX_TASK_TOKEN", _token);
        }

        if (_home is not null)
        {
            SetEnvironmentVariable(psi, "CHRIX_HOME", _home);
        }

        return psi;
    }

    private async Task<JsonElement> ExecuteAsync(byte[] request, string method, TimeSpan timeout, CancellationToken cancellationToken)
    {
        ProcessStartInfo psi = BuildStartInfo();
        string effectiveToken = EffectiveToken(psi);
        Process? process = null;
        try
        {
            try
            {
                process = Process.Start(psi);
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException or PlatformNotSupportedException)
            {
                throw new TaskTransportException("could not start task RPC command: " + ex.Message, null, ex);
            }

            if (process is null)
            {
                throw new TaskTransportException("could not start task RPC command");
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(timeout);
            CancellationToken token = timeoutCts.Token;

            Task<byte[]> stdoutTask = ReadCappedAsync(
                process.StandardOutput.BaseStream, MaxOutputBytes, failOnLimit: true, () => Kill(process), token);
            Task<byte[]> stderrTask = ReadCappedAsync(
                process.StandardError.BaseStream, StderrLimit, failOnLimit: false, null, token);

            try
            {
                try
                {
                    await process.StandardInput.BaseStream.WriteAsync(request, token).ConfigureAwait(false);
                    await process.StandardInput.BaseStream.FlushAsync(token).ConfigureAwait(false);
                }
                catch (IOException)
                {
                    // The child may exit without reading stdin; stdout remains authoritative.
                }
                catch (ObjectDisposedException)
                {
                }
                finally
                {
                    try
                    {
                        process.StandardInput.Close();
                    }
                    catch (Exception ex) when (ex is IOException or ObjectDisposedException)
                    {
                    }
                }

                await Task.WhenAll(stdoutTask, stderrTask, process.WaitForExitAsync(token)).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                Kill(process);
                throw new OperationCanceledException("task RPC was cancelled", cancellationToken);
            }
            catch (OperationCanceledException)
            {
                Kill(process);
                throw new TaskTimeoutException($"task RPC timed out after {timeout.TotalSeconds:0.###}s");
            }
            catch (TaskProtocolException)
            {
                Kill(process);
                throw;
            }

            byte[] stdout = await stdoutTask.ConfigureAwait(false);
            byte[] stderr = await stderrTask.ConfigureAwait(false);
            int exitCode = process.ExitCode;
            return ParseResponse(stdout, stderr, exitCode, method, effectiveToken);
        }
        finally
        {
            if (process is not null)
            {
                Kill(process);
                process.Dispose();
            }
        }
    }

    private static void Kill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception)
        {
            // The process may have exited or been disposed concurrently.
        }
    }

    private static async Task<byte[]> ReadCappedAsync(
        Stream stream, int maxBytes, bool failOnLimit, Action? onLimit, CancellationToken cancellationToken)
    {
        int bufferSize = (int)Math.Min((long)maxBytes + 1, 64 * 1024);
        if (bufferSize < 1)
        {
            bufferSize = 1;
        }

        var buffer = new byte[bufferSize];
        using var collected = new MemoryStream();
        while (true)
        {
            int read;
            try
            {
                read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken).ConfigureAwait(false);
            }
            catch (IOException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            if (read == 0)
            {
                break;
            }

            if (collected.Length + read > maxBytes)
            {
                if (failOnLimit)
                {
                    onLimit?.Invoke();
                    throw new TaskProtocolException($"task RPC output exceeded {maxBytes} bytes");
                }

                int room = maxBytes - (int)collected.Length;
                if (room > 0)
                {
                    collected.Write(buffer, 0, Math.Min(room, read));
                }

                continue;
            }

            collected.Write(buffer, 0, read);
        }

        return collected.ToArray();
    }

    private static JsonElement ParseResponse(
        byte[] stdout, byte[] stderr, int exitCode, string method, string token)
    {
        if (stdout.Length == 0)
        {
            string snippet = Snippet(stderr, token);
            string message = $"task RPC process exited with code {exitCode} without a response";
            if (snippet.Length > 0)
            {
                message += ": " + snippet;
            }

            throw new TaskTransportException(message, exitCode);
        }

        ReadOnlyMemory<byte> payload = stdout;
        if (payload.Length >= 3 && payload.Span[0] == 0xEF && payload.Span[1] == 0xBB && payload.Span[2] == 0xBF)
        {
            payload = payload[3..];
        }

        try
        {
            StrictUtf8.GetCharCount(payload.Span);
        }
        catch (DecoderFallbackException)
        {
            throw new TaskProtocolException("task RPC stdout is not valid UTF-8");
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(payload);
        }
        catch (JsonException ex)
        {
            throw new TaskProtocolException("task RPC stdout is not a single valid JSON value", ex);
        }

        using (document)
        {
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new TaskProtocolException("task RPC response must be a JSON object");
            }

            if (!root.TryGetProperty("ok", out JsonElement ok) ||
                (ok.ValueKind != JsonValueKind.True && ok.ValueKind != JsonValueKind.False))
            {
                throw new TaskProtocolException("task RPC response must contain a boolean 'ok'");
            }

            bool hasError = root.TryGetProperty("error", out JsonElement error) && error.ValueKind != JsonValueKind.Null;
            bool hasResult = root.TryGetProperty("result", out JsonElement result) && result.ValueKind != JsonValueKind.Null;

            if (ok.ValueKind == JsonValueKind.True)
            {
                if (hasError)
                {
                    throw new TaskProtocolException("task RPC success response must not contain 'error'");
                }

                if (!hasResult || result.ValueKind != JsonValueKind.Object)
                {
                    throw new TaskProtocolException("task RPC success response must contain an object 'result'");
                }

                return result.Clone();
            }

            if (hasResult)
            {
                throw new TaskProtocolException("task RPC error response must not contain 'result'");
            }

            if (!hasError || error.ValueKind != JsonValueKind.Object)
            {
                throw new TaskProtocolException("task RPC error response must contain an object 'error'");
            }

            if (!error.TryGetProperty("code", out JsonElement codeElement) || codeElement.ValueKind != JsonValueKind.String)
            {
                throw new TaskProtocolException("task RPC error.code must be a non-empty string");
            }

            if (!error.TryGetProperty("message", out JsonElement messageElement) || messageElement.ValueKind != JsonValueKind.String)
            {
                throw new TaskProtocolException("task RPC error.message must be a non-empty string");
            }

            string code = codeElement.GetString() ?? "";
            string message = messageElement.GetString() ?? "";
            if (code.Length == 0)
            {
                throw new TaskProtocolException("task RPC error.code must be a non-empty string");
            }

            if (message.Length == 0)
            {
                throw new TaskProtocolException("task RPC error.message must be a non-empty string");
            }

            throw new TaskRpcException(code, Redact(message, token), method);
        }
    }

    private static string Redact(string text, string token)
    {
        if (string.IsNullOrEmpty(token) || text.Length == 0)
        {
            return text;
        }

        return text.Replace(token, Redacted, StringComparison.Ordinal);
    }

    private static string Snippet(byte[] stderr, string token)
    {
        if (stderr.Length == 0)
        {
            return "";
        }

        string text = Encoding.UTF8.GetString(stderr);
        text = Redact(text, token);
        var parts = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        text = string.Join(' ', parts);
        if (text.Length > SnippetChars)
        {
            text = text[..SnippetChars] + "…";
        }

        return text;
    }
}
