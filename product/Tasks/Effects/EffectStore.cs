// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Chrix.Product.Tasks.Effects;

// Append-only, checksummed journal plus an atomically replaced snapshot.
// Every append is flushed to disk before it returns, so a consumed approval is
// durable before the transport is allowed to write a single byte. A torn tail
// from a host crash is discarded on the next open; events already covered by a
// snapshot are skipped, which makes "replace snapshot then truncate journal"
// crash-safe in either order.
internal sealed class EffectStore : IDisposable
{
    static readonly JsonSerializerOptions CompactJson = new() { WriteIndented = false };
    readonly string snapshotPath, journalPath;
    readonly FileStream journal;
    long seq;

    public JsonObject? Snapshot { get; private set; }
    public List<JsonObject> Replay { get; } = [];
    public long Seq => seq;

    public EffectStore(string directory)
    {
        ArgumentException.ThrowIfNullOrEmpty(directory);
        Directory.CreateDirectory(directory);
        journalPath = Path.Combine(directory, "effects.log");
        snapshotPath = Path.Combine(directory, "snapshot.json");
        journal = new FileStream(journalPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);
        try { Load(); }
        catch { journal.Dispose(); throw; }
    }

    void Load()
    {
        long snapshotSeq = 0;
        if (File.Exists(snapshotPath))
        {
            Snapshot = JsonNode.Parse(File.ReadAllText(snapshotPath)) as JsonObject
                ?? throw new InvalidDataException("effect snapshot is not a JSON object");
            snapshotSeq = JsonText.OptionalLong(Snapshot, "seq") ?? 0;
        }
        if (journal.Length > 64 * 1024 * 1024) throw new InvalidDataException("effect journal is too large");
        byte[] data = new byte[journal.Length];
        journal.ReadExactly(data, 0, data.Length);
        int start = 0;
        long good = 0;
        while (start < data.Length)
        {
            int end = Array.IndexOf(data, (byte)'\n', start);
            if (end < 0) break; // torn trailing line: no newline yet
            string line = Encoding.UTF8.GetString(data, start, end - start);
            // A newline-terminated corrupt record may contain a consumed approval. Dropping it
            // would re-enable a send. Only an incomplete trailing write can be discarded.
            if (!TryParseLine(line, out long lineSeq, out JsonObject? body) ||
                (seq != 0 && lineSeq != seq + 1) || (seq == 0 && lineSeq > snapshotSeq + 1))
                throw new InvalidDataException("effect journal is damaged");
            if (lineSeq > snapshotSeq) Replay.Add(body!);
            seq = Math.Max(seq, lineSeq);
            good = end + 1;
            start = end + 1;
        }
        if (good < data.Length)
        {
            journal.SetLength(good);
            journal.Flush(true);
        }
        journal.Seek(0, SeekOrigin.End);
        seq = Math.Max(seq, snapshotSeq);
    }

    public long Append(JsonObject body)
    {
        string json = body.ToJsonString(CompactJson);
        string sum = Checksum(json);
        long next = seq + 1;
        byte[] line = Encoding.UTF8.GetBytes($"{next}:{sum}:{json}\n");
        long position = journal.Position;
        try
        {
            journal.Write(line);
            journal.Flush(true);
            seq = next;
            return next;
        }
        catch
        {
            // Never leave a torn line in front of the next append.
            try { journal.SetLength(position); journal.Seek(position, SeekOrigin.Begin); journal.Flush(true); }
            catch { /* the stream is already failing; the next open repairs the tail */ }
            throw;
        }
    }

    public void Compact(JsonObject snapshot)
    {
        snapshot["seq"] = seq;
        byte[] bytes = Encoding.UTF8.GetBytes(snapshot.ToJsonString(CompactJson));
        string temp = snapshotPath + ".tmp";
        using (var file = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            file.Write(bytes);
            file.Flush(true);
        }
        File.Move(temp, snapshotPath, overwrite: true);
        // If the host dies before this truncation, the next open skips every
        // journal line whose sequence is already covered by the snapshot.
        journal.SetLength(0);
        journal.Seek(0, SeekOrigin.Begin);
        journal.Flush(true);
    }

    public void Dispose() => journal.Dispose();

    static bool TryParseLine(string line, out long lineSeq, out JsonObject? body)
    {
        lineSeq = 0;
        body = null;
        int first = line.IndexOf(':');
        if (first <= 0) return false;
        int second = line.IndexOf(':', first + 1);
        if (second <= first + 1) return false;
        if (!long.TryParse(line.AsSpan(0, first), out lineSeq) || lineSeq <= 0) return false;
        string sum = line.Substring(first + 1, second - first - 1);
        string json = line.Substring(second + 1);
        if (!string.Equals(Checksum(json), sum, StringComparison.Ordinal)) return false;
        try { body = JsonNode.Parse(json) as JsonObject; }
        catch (JsonException) { return false; }
        return body != null;
    }

    static string Checksum(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16];
}
