// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Chrix.Product;

// P0-02: durable per-task journal.
//
// One directory per task holds an exclusive cross-process lock (task.lock) and
// one atomically replaced JSON document (journal.json). The document contains
// the caller-owned State object and the request admission table used to make
// request handling idempotent across reconnects and process interruptions:
//
//   Replay(s, r, d)  -> null                 (never seen)
//                    -> {status:executionUnknown, executionId}  (admitted, not completed)
//                    -> stored receipt      (completed)
//                    -> throws InvalidOperationException("requestConflict") when d differs
//
// Commit(s, r, d, receipt) is the one-shot path for non-execution operations
// (handover, capture, release, take): it writes State and a completed receipt
// atomically without ever exposing an intermediate pending record.
//
// The lock is held from Open until Dispose. A second Open of the same task
// (same process or another process) fails fast with IOException("taskLocked").
internal sealed class TaskJournal : IDisposable
{
    const int FormatVersion = 1;
    const int MaxJournalBytes = 32 * 1024 * 1024;
    const int MaxIdLength = 64;
    const int MaxTokenLength = 256;
    const int MaxDigestLength = 256;
    const int MaxExecutionIdLength = 128;
    const string JournalFile = "journal.json";
    const string LockFile = "task.lock";
    const string PendingStatus = "pending";
    const string CompletedStatus = "completed";

    static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    sealed record RequestRecord(string Subject, string RequestId, string Digest, string ExecutionId,
        string Status, JsonObject? Receipt);

    readonly object gate = new();
    readonly string taskId;
    readonly string directory;
    readonly string journalPath;
    FileStream? lockStream;
    JsonObject state;
    Dictionary<(string Subject, string RequestId), RequestRecord> requests;
    bool disposed;

    TaskJournal(string taskId, string directory, string journalPath, FileStream lockStream, JsonObject state,
        Dictionary<(string Subject, string RequestId), RequestRecord> requests)
    {
        this.taskId = taskId;
        this.directory = directory;
        this.journalPath = journalPath;
        this.lockStream = lockStream;
        this.state = state;
        this.requests = requests;
    }

    internal string DirectoryPath => directory;

    // Caller-owned task state. A new task starts with an empty object; the
    // returned instance is live and is persisted by Save/Admit/Complete.
    internal JsonObject State
    {
        get
        {
            lock (gate)
            {
                CheckOpen();
                return state;
            }
        }
    }

    internal bool HasPending
    {
        get
        {
            lock (gate)
            {
                CheckOpen();
                foreach (var record in requests.Values)
                    if (record.Status == PendingStatus) return true;
                return false;
            }
        }
    }

    // Opens (creating if needed) the journal directory for taskId under root
    // and holds the per-task exclusive lock until Dispose.
    internal static TaskJournal Open(string root, string taskId)
    {
        ValidateId(taskId);
        if (string.IsNullOrWhiteSpace(root)) throw new ArgumentException("root is required", nameof(root));
        string fullRoot;
        try
        {
            fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new ArgumentException("invalid journal root", nameof(root), e);
        }
        if (fullRoot.Length == 0) throw new ArgumentException("invalid journal root", nameof(root));
        Directory.CreateDirectory(fullRoot);

        // The task directory is exactly Path.Combine(root, taskId); the full-path
        // check below only confirms the validated id did not escape the root.
        string dir = Path.Combine(root, taskId);
        string dirFull;
        try
        {
            dirFull = Path.TrimEndingDirectorySeparator(Path.GetFullPath(dir));
        }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new ArgumentException("invalid journal root", nameof(root), e);
        }
        string? parent = Path.GetDirectoryName(dirFull);
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (parent is null || !string.Equals(Path.TrimEndingDirectorySeparator(parent), fullRoot, comparison))
            throw new ArgumentException("task id escapes the journal root", nameof(taskId));

        RejectLink(dir);
        if (File.Exists(dir)) throw new IOException("task journal path is not a directory");
        Directory.CreateDirectory(dir);
        RejectLink(dir);

        string lockPath = Path.Combine(dir, LockFile);
        RejectLink(lockPath);
        if (Directory.Exists(lockPath)) throw new IOException("task journal lock path is a directory");

        FileStream? stream = null;
        try
        {
            try
            {
                stream = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1,
                    FileOptions.None);
            }
            catch (IOException e) when (IsLockConflict(e))
            {
                throw new IOException("taskLocked", e);
            }

            string path = Path.Combine(dir, JournalFile);
            RejectLink(path);
            if (Directory.Exists(path)) throw new IOException("task journal path is a directory");

            JsonObject loadedState;
            Dictionary<(string Subject, string RequestId), RequestRecord> loadedRequests;
            if (File.Exists(path))
            {
                (loadedState, loadedRequests) = Load(path, taskId);
            }
            else
            {
                loadedState = new JsonObject();
                loadedRequests = new Dictionary<(string, string), RequestRecord>();
            }
            return new TaskJournal(taskId, dir, path, stream, loadedState, loadedRequests);
        }
        catch
        {
            stream?.Dispose();
            throw;
        }
    }

    // Persists State together with the current request table atomically.
    internal void Save()
    {
        lock (gate)
        {
            CheckOpen();
            WriteDocument(requests);
        }
    }

    // Deterministic canonical JSON digest (lowercase SHA-256 hex). Object
    // properties are sorted by ordinal name, duplicate property names are
    // rejected, arrays keep their order, numbers are normalized exactly, and
    // strings use a single canonical escaping form.
    internal static string Digest(JsonElement parameters)
    {
        if (parameters.ValueKind == JsonValueKind.Undefined)
            throw new ArgumentException("JSON parameters are undefined", nameof(parameters));
        var canonical = new StringBuilder();
        WriteCanonical(parameters, canonical);
        byte[] bytes = Encoding.UTF8.GetBytes(canonical.ToString());
        return Convert.ToHexStringLower(SHA256.HashData(bytes));
    }

    // Conservative task id validation: one ASCII path segment, starting with a
    // letter or digit, no control characters, no trailing dot, and not a
    // Windows reserved device name (including "NAME.ext" forms).
    internal static void ValidateId(string id)
    {
        ArgumentNullException.ThrowIfNull(id);
        if (!IsValidId(id)) throw new ArgumentException("invalid task id", nameof(id));
    }

    // Looks up the request under the same subject and request id only.
    // Returns null when no admission exists, the stored receipt when complete,
    // or {status:"executionUnknown", executionId} while the request is admitted
    // but not completed. A digest mismatch throws requestConflict.
    internal JsonObject? Replay(string subject, string requestId, string digest)
    {
        RequireToken(subject, MaxTokenLength, nameof(subject));
        RequireToken(requestId, MaxTokenLength, nameof(requestId));
        RequireToken(digest, MaxDigestLength, nameof(digest));
        lock (gate)
        {
            CheckOpen();
            if (!requests.TryGetValue((subject, requestId), out var record)) return null;
            if (!string.Equals(record.Digest, digest, StringComparison.Ordinal))
                throw new InvalidOperationException("requestConflict");
            if (record.Status == PendingStatus)
                return new JsonObject { ["status"] = "executionUnknown", ["executionId"] = record.ExecutionId };
            return (JsonObject)record.Receipt!.DeepClone();
        }
    }

    // Records a request before its execution starts. The whole document
    // (including State) is persisted atomically. Re-admitting the identical
    // (subject, requestId, digest, executionId) is idempotent; any other
    // combination for an existing key throws requestConflict.
    internal void Admit(string subject, string requestId, string digest, string executionId)
    {
        RequireToken(subject, MaxTokenLength, nameof(subject));
        RequireToken(requestId, MaxTokenLength, nameof(requestId));
        RequireToken(digest, MaxDigestLength, nameof(digest));
        RequireToken(executionId, MaxExecutionIdLength, nameof(executionId));
        lock (gate)
        {
            CheckOpen();
            var key = (subject, requestId);
            if (requests.TryGetValue(key, out var existing))
            {
                if (!string.Equals(existing.Digest, digest, StringComparison.Ordinal) ||
                    !string.Equals(existing.ExecutionId, executionId, StringComparison.Ordinal))
                    throw new InvalidOperationException("requestConflict");
                WriteDocument(requests);
                return;
            }
            var next = new Dictionary<(string, string), RequestRecord>(requests)
            {
                [key] = new RequestRecord(subject, requestId, digest, executionId, PendingStatus, null),
            };
            WriteDocument(next);
            requests = next;
        }
    }

    // Stores the receipt for an admitted request and persists the whole
    // document (including State) atomically. Completing an unknown request
    // throws requestUnknown. Re-completing with an equal receipt is
    // idempotent; a different receipt throws requestConflict.
    internal void Complete(string subject, string requestId, JsonObject receipt)
    {
        RequireToken(subject, MaxTokenLength, nameof(subject));
        RequireToken(requestId, MaxTokenLength, nameof(requestId));
        ArgumentNullException.ThrowIfNull(receipt);
        lock (gate)
        {
            CheckOpen();
            var key = (subject, requestId);
            if (!requests.TryGetValue(key, out var existing))
                throw new InvalidOperationException("requestUnknown");
            var clone = (JsonObject)receipt.DeepClone();
            if (existing.Status == CompletedStatus)
            {
                if (!JsonNode.DeepEquals(existing.Receipt, clone))
                    throw new InvalidOperationException("requestConflict");
                WriteDocument(requests);
                return;
            }
            var next = new Dictionary<(string, string), RequestRecord>(requests)
            {
                [key] = existing with { Status = CompletedStatus, Receipt = clone },
            };
            WriteDocument(next);
            requests = next;
        }
    }

    // One-shot atomic commit for non-execution operations (handover, capture,
    // release, take): State and receipt are persisted in one write without an
    // intermediate pending admission. A previously unseen key is created as
    // completed. An existing record with the same digest is resolved/verified
    // idempotently; a digest or receipt mismatch throws requestConflict.
    internal void Commit(string subject, string requestId, string digest, JsonObject receipt)
    {
        RequireToken(subject, MaxTokenLength, nameof(subject));
        RequireToken(requestId, MaxTokenLength, nameof(requestId));
        RequireToken(digest, MaxDigestLength, nameof(digest));
        ArgumentNullException.ThrowIfNull(receipt);
        lock (gate)
        {
            CheckOpen();
            var key = (subject, requestId);
            var clone = (JsonObject)receipt.DeepClone();
            if (requests.TryGetValue(key, out var existing))
            {
                if (!string.Equals(existing.Digest, digest, StringComparison.Ordinal))
                    throw new InvalidOperationException("requestConflict");
                if (existing.Status == CompletedStatus)
                {
                    if (!JsonNode.DeepEquals(existing.Receipt, clone))
                        throw new InvalidOperationException("requestConflict");
                    WriteDocument(requests);
                    return;
                }
                var resolved = new Dictionary<(string, string), RequestRecord>(requests)
                {
                    [key] = existing with { Status = CompletedStatus, Receipt = clone },
                };
                WriteDocument(resolved);
                requests = resolved;
                return;
            }
            var next = new Dictionary<(string, string), RequestRecord>(requests)
            {
                [key] = new RequestRecord(subject, requestId, digest, "", CompletedStatus, clone),
            };
            WriteDocument(next);
            requests = next;
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            var stream = lockStream;
            lockStream = null;
            stream?.Dispose();
        }
    }

    void CheckOpen() => ObjectDisposedException.ThrowIf(disposed, this);

    void WriteDocument(Dictionary<(string Subject, string RequestId), RequestRecord> snapshot)
    {
        var ordered = snapshot.Values
            .OrderBy(r => r.Subject, StringComparer.Ordinal)
            .ThenBy(r => r.RequestId, StringComparer.Ordinal);
        var array = new JsonArray();
        foreach (var record in ordered)
        {
            var item = new JsonObject
            {
                ["subject"] = record.Subject,
                ["requestId"] = record.RequestId,
                ["digest"] = record.Digest,
                ["executionId"] = record.ExecutionId,
                ["status"] = record.Status,
            };
            if (record.Status == CompletedStatus) item["receipt"] = record.Receipt!.DeepClone();
            array.Add(item);
        }
        var document = new JsonObject
        {
            ["version"] = FormatVersion,
            ["taskId"] = taskId,
            ["state"] = state.DeepClone(),
            ["requests"] = array,
        };
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(document);
        if (bytes.Length > MaxJournalBytes) throw new InvalidOperationException("journalTooLarge");

        string temp = Path.Combine(directory, "journal." + Guid.NewGuid().ToString("N") + ".tmp");
        bool moved = false;
        try
        {
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(bytes);
                file.Flush(flushToDisk: true);
            }
            RejectLink(journalPath);
            if (Directory.Exists(journalPath)) throw new IOException("task journal path is a directory");
            File.Move(temp, journalPath, overwrite: true);
            moved = true;
        }
        finally
        {
            if (!moved)
            {
                try { File.Delete(temp); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
        }
    }

    static (JsonObject State, Dictionary<(string Subject, string RequestId), RequestRecord> Requests) Load(
        string path, string taskId)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length > MaxJournalBytes) throw new InvalidDataException("journalTooLarge");
        byte[] bytes = new byte[checked((int)stream.Length)];
        stream.ReadExactly(bytes);
        try
        {
            using var document = JsonDocument.Parse(bytes);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw new InvalidDataException("journal root must be an object");
            RejectDuplicateProperties(root);
            if (!root.TryGetProperty("version", out var version) || version.ValueKind != JsonValueKind.Number ||
                !version.TryGetInt32(out int parsedVersion) || parsedVersion != FormatVersion)
                throw new InvalidDataException("unsupported journal version");
            if (!root.TryGetProperty("taskId", out var storedTask) || storedTask.ValueKind != JsonValueKind.String ||
                !string.Equals(storedTask.GetString(), taskId, StringComparison.Ordinal))
                throw new InvalidDataException("journal task id mismatch");
            if (!root.TryGetProperty("state", out var stateElement) || stateElement.ValueKind != JsonValueKind.Object)
                throw new InvalidDataException("journal state must be an object");
            var state = JsonNode.Parse(stateElement.GetRawText()) as JsonObject
                ?? throw new InvalidDataException("journal state must be an object");
            if (!root.TryGetProperty("requests", out var requestsElement) || requestsElement.ValueKind != JsonValueKind.Array)
                throw new InvalidDataException("journal requests must be an array");

            var requests = new Dictionary<(string Subject, string RequestId), RequestRecord>();
            foreach (var item in requestsElement.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) throw new InvalidDataException("journal request must be an object");
                RejectDuplicateProperties(item);
                string subject = ReadToken(item, "subject", MaxTokenLength);
                string requestId = ReadToken(item, "requestId", MaxTokenLength);
                string digest = ReadToken(item, "digest", MaxDigestLength);
                string executionId = ReadString(item, "executionId");
                string status = ReadString(item, "status");
                if (status is not (PendingStatus or CompletedStatus))
                    throw new InvalidDataException("journal request status is invalid");
                // Commit()-only records carry no execution id; pending records always do.
                if (executionId.Length > MaxExecutionIdLength || ContainsControl(executionId) ||
                    (status == PendingStatus && !IsToken(executionId, MaxExecutionIdLength)))
                    throw new InvalidDataException("journal field is invalid: executionId");
                JsonObject? receipt = null;
                if (item.TryGetProperty("receipt", out var receiptElement) && receiptElement.ValueKind != JsonValueKind.Null)
                {
                    if (receiptElement.ValueKind != JsonValueKind.Object)
                        throw new InvalidDataException("journal receipt must be an object");
                    receipt = JsonNode.Parse(receiptElement.GetRawText()) as JsonObject
                        ?? throw new InvalidDataException("journal receipt must be an object");
                }
                if (status == CompletedStatus && receipt is null)
                    throw new InvalidDataException("completed journal request is missing its receipt");
                if (status == PendingStatus && receipt is not null)
                    throw new InvalidDataException("pending journal request must not carry a receipt");
                if (!requests.TryAdd((subject, requestId),
                        new RequestRecord(subject, requestId, digest, executionId, status, receipt)))
                    throw new InvalidDataException("duplicate journal request record");
            }
            return (state, requests);
        }
        catch (JsonException e)
        {
            throw new InvalidDataException("journal is not valid JSON", e);
        }
    }

    static string ReadString(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
            throw new InvalidDataException("journal field missing or not a string: " + name);
        return value.GetString()!;
    }

    static string ReadToken(JsonElement item, string name, int max)
    {
        string value = ReadString(item, name);
        if (!IsToken(value, max)) throw new InvalidDataException("journal field is invalid: " + name);
        return value;
    }

    static void RejectDuplicateProperties(JsonElement item)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in item.EnumerateObject())
            if (!seen.Add(property.Name)) throw new InvalidDataException("duplicate journal property: " + property.Name);
    }

    static bool IsToken(string? value, int max) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= max && !ContainsControl(value);

    static bool ContainsControl(string value)
    {
        foreach (char c in value)
            if (char.IsControl(c)) return true;
        return false;
    }

    static void RequireToken(string? value, int max, string name)
    {
        ArgumentNullException.ThrowIfNull(value, name);
        if (!IsToken(value, max)) throw new ArgumentException("invalid " + name, name);
    }

    static bool IsValidId(string? id)
    {
        if (id is null || id.Length is < 1 or > MaxIdLength) return false;
        if (!char.IsAsciiLetterOrDigit(id[0])) return false;
        foreach (char c in id)
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_')) return false;
        if (id[^1] == '.') return false;
        int dot = id.IndexOf('.');
        string stem = dot >= 0 ? id[..dot] : id;
        return !ReservedNames.Contains(stem);
    }

    static bool IsLockConflict(IOException error)
    {
        int code = error.HResult & 0xFFFF;
        return code is 32 or 33 || (!OperatingSystem.IsWindows() && code is 11 or 35);
    }

    static void RejectLink(string path)
    {
        FileAttributes attributes;
        try
        {
            attributes = File.GetAttributes(path);
        }
        catch (FileNotFoundException) { return; }
        catch (DirectoryNotFoundException) { return; }
        if ((attributes & FileAttributes.ReparsePoint) != 0)
            throw new IOException("task journal path must not be a link: " + Path.GetFileName(path));
    }

    static void WriteCanonical(JsonElement element, StringBuilder output)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                var properties = new List<JsonProperty>();
                var names = new HashSet<string>(StringComparer.Ordinal);
                foreach (var property in element.EnumerateObject())
                {
                    if (!names.Add(property.Name))
                        throw new ArgumentException("duplicate JSON property name: " + property.Name);
                    properties.Add(property);
                }
                properties.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
                output.Append('{');
                for (int i = 0; i < properties.Count; i++)
                {
                    if (i != 0) output.Append(',');
                    WriteCanonicalString(output, properties[i].Name);
                    output.Append(':');
                    WriteCanonical(properties[i].Value, output);
                }
                output.Append('}');
                break;
            case JsonValueKind.Array:
                output.Append('[');
                bool first = true;
                foreach (var item in element.EnumerateArray())
                {
                    if (!first) output.Append(',');
                    first = false;
                    WriteCanonical(item, output);
                }
                output.Append(']');
                break;
            case JsonValueKind.String:
                WriteCanonicalString(output, element.GetString()!);
                break;
            case JsonValueKind.Number:
                output.Append(CanonicalNumber(element.GetRawText()));
                break;
            case JsonValueKind.True:
                output.Append("true");
                break;
            case JsonValueKind.False:
                output.Append("false");
                break;
            case JsonValueKind.Null:
                output.Append("null");
                break;
            default:
                throw new ArgumentException("unsupported JSON value kind: " + element.ValueKind);
        }
    }

    static void WriteCanonicalString(StringBuilder output, string value)
    {
        output.Append('"');
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            switch (c)
            {
                case '"': output.Append("\\\""); break;
                case '\\': output.Append("\\\\"); break;
                case '\b': output.Append("\\b"); break;
                case '\f': output.Append("\\f"); break;
                case '\n': output.Append("\\n"); break;
                case '\r': output.Append("\\r"); break;
                case '\t': output.Append("\\t"); break;
                default:
                    if (c < 0x20)
                    {
                        AppendUnicodeEscape(output, c);
                    }
                    else if (char.IsHighSurrogate(c))
                    {
                        if (i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
                        {
                            output.Append(c).Append(value[++i]);
                        }
                        else
                        {
                            AppendUnicodeEscape(output, c);
                        }
                    }
                    else if (char.IsLowSurrogate(c))
                    {
                        AppendUnicodeEscape(output, c);
                    }
                    else
                    {
                        output.Append(c);
                    }
                    break;
            }
        }
        output.Append('"');
    }

    static void AppendUnicodeEscape(StringBuilder output, char c) =>
        output.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));

    // Exact numeric normalization of a JSON number lexeme: strips leading and
    // trailing zeros, folds the decimal point and exponent into one canonical
    // form, and never loses integer precision. Falls back to the original
    // lexeme only for exponents too large to index.
    static string CanonicalNumber(string raw)
    {
        int index = 0;
        bool negative = false;
        if (raw[index] == '-')
        {
            negative = true;
            index++;
        }
        int integerStart = index;
        while (index < raw.Length && char.IsAsciiDigit(raw[index])) index++;
        string integerPart = raw[integerStart..index];
        string fractionPart = "";
        if (index < raw.Length && raw[index] == '.')
        {
            index++;
            int fractionStart = index;
            while (index < raw.Length && char.IsAsciiDigit(raw[index])) index++;
            fractionPart = raw[fractionStart..index];
        }
        long exponent = 0;
        if (index < raw.Length && (raw[index] == 'e' || raw[index] == 'E'))
        {
            index++;
            bool exponentNegative = false;
            if (index < raw.Length && (raw[index] == '+' || raw[index] == '-'))
            {
                exponentNegative = raw[index] == '-';
                index++;
            }
            int exponentStart = index;
            while (index < raw.Length && char.IsAsciiDigit(raw[index])) index++;
            string exponentDigits = raw[exponentStart..index].TrimStart('0');
            if (exponentDigits.Length == 0)
            {
                exponent = 0;
            }
            else
            {
                if (exponentDigits.Length > 9 ||
                    !long.TryParse(exponentDigits, NumberStyles.None, CultureInfo.InvariantCulture, out exponent))
                    return raw;
                if (exponentNegative) exponent = -exponent;
            }
        }
        string digits = integerPart + fractionPart;
        int leading = 0;
        while (leading < digits.Length && digits[leading] == '0') leading++;
        if (leading == digits.Length) return "0";
        digits = digits[leading..];
        int trailing = 0;
        while (trailing < digits.Length && digits[digits.Length - 1 - trailing] == '0') trailing++;
        long scale = exponent - fractionPart.Length;
        if (trailing > 0)
        {
            digits = digits[..^trailing];
            scale += trailing;
        }
        string sign = negative ? "-" : "";
        if (scale == 0) return sign + digits;
        if (scale > 0 && scale <= 30 && digits.Length + scale <= 64)
            return sign + digits + new string('0', (int)scale);
        if (scale < 0 && -scale <= 30)
        {
            int fractionDigits = (int)-scale;
            if (digits.Length > fractionDigits)
                return sign + digits[..^fractionDigits] + "." + digits[^fractionDigits..];
            return sign + "0." + new string('0', fractionDigits - digits.Length) + digits;
        }
        string mantissa = digits.Length == 1 ? digits : digits[..1] + "." + digits[1..];
        return sign + mantissa + "e" + scale.ToString(CultureInfo.InvariantCulture);
    }
}
