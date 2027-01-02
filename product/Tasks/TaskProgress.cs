// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using static Chrix.Product.TaskEndpoint;

namespace Chrix.Product;

internal static partial class TaskService
{
    // Progress belongs to an already-admitted execution, never to the client that launched it.
    // It is provisional until the terminal receipt verifies the retained byte stream.
    static readonly ConcurrentDictionary<string, ProgressBuffer> Progress = new(StringComparer.Ordinal);

    static JsonObject ServiceSpec(JsonObject spec, int timeout)
    {
        Only(spec, "argv", "port", "path", "expectedSha256", "readySeconds");
        var argv = spec["argv"]?.AsArray().Select(n => n!.GetValue<string>()).ToArray() ?? [];
        Require(argv.Length is > 0 and <= 128 && argv[0].Length > 0 && argv.All(a => !a.Contains('\0')) &&
            argv.Sum(Encoding.UTF8.GetByteCount) <= 16384, "invalidService");
        string expected = Text(spec, "expectedSha256");
        Require(expected.Length == 64 && expected.All(char.IsAsciiHexDigitLower), "invalidService");
        string path = Text(spec, "path");
        Require(path.Length is > 0 and <= 256 && path[0] == '/' && !path.StartsWith("//", StringComparison.Ordinal) &&
            path.All(c => c is >= '!' and <= '~' && c is not ('#' or '?' or '\\')), "invalidService");
        int port = Number(spec, "port", 1024, 65535);
        Require(timeout >= 2, "invalidService");
        int readySeconds = Number(spec, "readySeconds", 1, Math.Min(60, timeout - 1), Math.Min(10, timeout - 1));
        return Object(new { argv, port, path, expectedSha256 = expected, readySeconds });
    }

    sealed class ProgressBuffer(JsonObject? service)
    {
        readonly Lock gate = new();
        readonly MemoryStream log = new();
        JsonObject? receipt;
        bool booted;

        internal void Accept(string frame)
        {
            lock (gate)
            {
                if (frame == "CHRIX_READY") { booted = true; return; }
                if (frame.StartsWith("CHRIX_LOG=", StringComparison.Ordinal))
                {
                    byte[] part = Convert.FromBase64String(frame[10..]);
                    Require(booted && part.Length <= 3000 && log.Length + part.Length <= 65536, "unverifiedOutput");
                    log.Write(part);
                }
                if (!frame.StartsWith("CHRIX_SERVICE=", StringComparison.Ordinal)) return;
                if (service == null || receipt != null || !booted || frame.Length > 4096) throw new TaskFault("unverifiedService");
                var r = JsonNode.Parse(frame[14..])?.AsObject() ?? throw new TaskFault("unverifiedService");
                string state = Text(r,"state");
                Require(state is "ready" or "notReady" or "exited" or "versionMismatch" or "responseLimit" or "startFailed", "unverifiedService");
                int status = Number(r, "httpStatus", 0, 599);
                int size = Number(r, "size", 0, 65536);
                string? digest = r["digest"]?.GetValue<string>();
                byte[] preview = Convert.FromBase64String(Text(r,"preview"));
                bool ready = state == "ready";
                Require(preview.Length == (ready ? Math.Min(1024, size) : 0), "unverifiedService");
                if (ready) Require(status == 200 && digest == Text(service,"expectedSha256"), "unverifiedService");
                receipt = Object(new { state, httpStatus = status, size, digest, scope = "guest-loopback",
                    port = service["port"], path = service["path"], preview = Convert.ToBase64String(preview),
                    previewTruncated = ready && preview.Length < size, dependentStarted = ready });
            }
        }

        internal JsonObject Snapshot()
        {
            lock (gate) return Object(new { phase = !booted ? "booting" : service != null && receipt == null ? "waitingForService" : "running",
                retainedBytes = log.Length, service = receipt, provisional = true });
        }

        internal JsonObject Page(string execution, JsonObject request)
        {
            lock (gate)
            {
                int offset = Number(request, "offset", 0, (int)log.Length, 0);
                int count = Math.Min(Number(request,"length",1,32768,8192), (int)log.Length-offset);
                return Object(new { executionId = execution, offset, nextOffset = offset + count, eof = false,
                    data = Convert.ToBase64String(log.GetBuffer(), offset, count), retainedBytes = log.Length,
                    totalBytes = (long?)null, provisional = true });
            }
        }

        internal JsonObject? Finish(byte[] bytes)
        {
            lock (gate)
            {
                Require(log.Length == 0 || bytes.AsSpan().SequenceEqual(log.GetBuffer().AsSpan(0,(int)log.Length)), "unverifiedOutput");
                if (service != null) Require(receipt != null, "unverifiedService");
                return receipt?.DeepClone().AsObject();
            }
        }
    }
}
