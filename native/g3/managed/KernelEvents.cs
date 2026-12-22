// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Chrix.Devices;

internal static class EventWire
{
    // ResourceSession limits[23] uses bit 0 for live, bit 1 for P7. Operations are
    // on that exact session only; no guest op, file or caller-supplied host PID.
    internal const int LimitFlag = 2, BatchBytes = 304, HeaderBytes = 48, RecordBytes = 32, PolicyBytes = 2080;
    internal const int NativeBatches = 15, BrokerBatches = 24, BrokerReports = 24, OwnerReports = 15, ReportBytes = 2048;
    internal const byte Paused = 1, AdmissionDenied = 2;
    internal const byte CaptureSupport = 1, BudgetSupport = 2;
    internal const uint OwnerTailUncertain = 1u << 31;
    internal const ushort Hello = 64, Poll = 65, Batch = 66, Ack = 67, Report = 68, Warn = 69, End = 70;
    internal const int Unsupported = -32003, NotFound = -32004, Conflict = -32005, Invalid = -32602;
    internal static bool Op(ushort value) => value is >= Hello and <= End;
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false, PropertyNameCaseInsensitive = false,
        RespectNullableAnnotations = true, RespectRequiredConstructorParameters = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };
    internal static byte[] Bytes<T>(T item) => JsonSerializer.SerializeToUtf8Bytes(item, Json);
    internal static T Read<T>(ReadOnlySpan<byte> item) => JsonSerializer.Deserialize<T>(item, Json) ?? throw InvalidFrame();
    internal static JsonElement Value<T>(T item) => JsonSerializer.SerializeToElement(item, Json);
    internal static InvalidDataException InvalidFrame() => new("invalid private telemetry frame");
    internal static string U64(ulong value) => value.ToString(CultureInfo.InvariantCulture);
    internal static bool TryU64(string? text, out ulong value)
    {
        value = 0;
        return text is { Length: >= 1 and <= 20 } && (text.Length == 1 || text[0] != '0') &&
            text.All(char.IsAsciiDigit) && ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value);
    }
    internal static bool Opaque(string? text) => text is { Length: 32 } && text.Any(c => c != '0') &&
        text.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    internal static bool Correlation(string? text) => text is { Length: >= 1 and <= 128 } &&
        char.IsAsciiLetterOrDigit(text[0]) && text.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_');

    static readonly UTF8Encoding Utf8 = new(false, true);
    internal static byte[][] Prefixes(string[] values)
    {
        if (values.Length > 8 || values.Distinct(StringComparer.Ordinal).Count() != values.Length) throw InvalidFrame();
        var literal = new byte[values.Length][];
        for (int i = 0; i < values.Length; i++)
        {
            string s = values[i];
            if (s is not { Length: >= 1 and <= 256 } || s[0] != '/' || s.Length > 1 && s[^1] == '/' ||
                s.Any(c => c < 32 || c == 127 || c == '\\') || s[1..].Split('/').Any(x => x is "." or ".." || s.Length > 1 && x.Length == 0))
                throw InvalidFrame();
            try { literal[i] = Utf8.GetBytes(s); }
            catch (EncoderFallbackException) { throw InvalidFrame(); }
            if (literal[i].Length > 256) throw InvalidFrame();
        }
        return literal;
    }

    internal static byte[] NativePolicy(EventCapture capture)
    {
        if (!TryU64(capture.CaptureRevision, out ulong revision) || revision == 0) throw InvalidFrame();
        var prefixes = Prefixes(capture.WritePrefixes);
        byte[] data = new byte[PolicyBytes];
        BinaryPrimitives.WriteUInt64LittleEndian(data, revision);
        data[8] = capture.Enabled ? (byte)1 : (byte)0;
        data[9] = (byte)prefixes.Length;
        for (int i = 0; i < prefixes.Length; i++)
        {
            int at = 16 + 258 * i;
            BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(at), (ushort)prefixes[i].Length);
            prefixes[i].CopyTo(data, at + 2);
        }
        return data;
    }
}

internal sealed record EventCapture(bool Enabled, string[] WritePrefixes, string CaptureRevision);
internal sealed record EventCommand(ulong Id, string Operation, string? Task = null, EventCapture? Capture = null,
    Dictionary<string, string>? Limits = null, string? Action = null);
internal sealed record EventAck(ulong Id, int Status, JsonElement? Value = null, uint Uncertain = 0, byte State = 0);
internal sealed record OwnerReport(string RunId, string ReportSeq, string Kind, JsonElement Data);
internal sealed record EventDelivery(string RunId, EventBatchFrame[] Batches, OwnerReport[] Reports, EventLoss[] Loss,
    bool Ended, bool Paused, int Cpus, string DeliveryId, int RetentionSeconds, string? CaptureRevision = null,
    EventSourceBase[]? AcknowledgedSources = null, string? AcknowledgedOwner = null);
internal sealed record EventSourceBase(uint VcpuId, string CaptureRevision, string Through);
internal sealed record EventBatchFrame(byte[] Bytes, int Cpus, int Prefixes);
internal sealed record EventLoss(string Reason, uint? VcpuId = null, string? CaptureRevision = null, string? Through = null);
internal sealed record EventHello(string RunId, int Cpus, EventCapture Capture, int Protocol);

internal sealed record KernelBatch(uint Vcpu, ulong Revision, ulong First, ulong Through, KernelRecord[] Records)
{
    static ushort U16(ReadOnlySpan<byte> b) => BinaryPrimitives.ReadUInt16LittleEndian(b);
    static uint U32(ReadOnlySpan<byte> b) => BinaryPrimitives.ReadUInt32LittleEndian(b);
    static ulong U64(ReadOnlySpan<byte> b) => BinaryPrimitives.ReadUInt64LittleEndian(b);

    internal static bool TryParse(ReadOnlySpan<byte> b, int cpus, ulong revision, int prefixes, out KernelBatch? batch)
    {
        batch = null;
        if (cpus is < 1 or > 8 || revision == 0 || prefixes is < 0 or > 8 ||
            b.Length is < EventWire.HeaderBytes or > EventWire.BatchBytes || !b[..8].SequenceEqual("CHRXEVT1"u8) ||
            U16(b[8..]) != 1 || U16(b[10..]) != EventWire.HeaderBytes || U16(b[12..]) != EventWire.RecordBytes || U32(b[20..]) != 0)
            return false;
        int count = U16(b[14..]);
        uint vcpu = U32(b[16..]);
        ulong first = U64(b[32..]), through = U64(b[40..]);
        if (count > 8 || b.Length != EventWire.HeaderBytes + count * EventWire.RecordBytes || vcpu >= cpus ||
            U64(b[24..]) != revision || first == 0 || through < first || through - first + 1 < (ulong)count) return false;
        var rows = new KernelRecord[count];
        ulong last = first - 1;
        for (int i = 0; i < rows.Length; i++)
        {
            var row = b.Slice(EventWire.HeaderBytes + i * EventWire.RecordBytes, EventWire.RecordBytes);
            ulong seq = U64(row), wrote = U64(row[24..]);
            uint pid = U32(row[12..]);
            ushort prefix = U16(row[16..]);
            int kind = row[8], family = row[9], scope = row[10];
            if (seq <= last || seq > through || pid == 0 || row[11] != 0 || U16(row[18..]) != 0 || U32(row[20..]) != 0) return false;
            bool valid = kind switch
            {
                1 => family == 0 && scope == 0 && prefix == 0 && wrote == 0,
                2 => family == 0 && scope == 0 && prefix < prefixes && wrote is > 0 and <= int.MaxValue,
                3 => family is 4 or 6 && scope is >= 1 and <= 4 && prefix == 0 && wrote == 0,
                _ => false,
            };
            if (!valid) return false;
            rows[i] = new KernelRecord(kind, pid, family, scope, prefix, (int)wrote);
            last = seq;
        }
        batch = new(vcpu, revision, first, through, rows);
        return true;
    }
}

internal readonly record struct KernelRecord(int Kind, uint Pid, int Family, int Scope, int Prefix, int Written)
{
    internal (string Kind, object Data) Public(uint cpu, string revision) => Kind switch
    {
        1 => ("kernel.exec", new { vcpuId = cpu, pid = Pid, captureRevision = revision }),
        2 => ("kernel.fileWrite", new { vcpuId = cpu, pid = Pid, captureRevision = revision, prefixIndex = Prefix, bytesWritten = Written }),
        3 => ("kernel.connect", new { vcpuId = cpu, pid = Pid, captureRevision = revision, family = Family == 4 ? "ipv4" : "ipv6",
            peerScope = Scope switch { 1 => "loopback", 2 => "linkLocal", 3 => "private", _ => "other" } }),
        _ => throw EventWire.InvalidFrame(),
    };
}

internal sealed class KernelWatermark
{
    readonly ulong[] seen = new ulong[8];
    readonly bool[] uncertain = new bool[8];
    internal ulong Seen(uint cpu) => seen[cpu];
    internal void SetAcknowledged(uint cpu, ulong through) => seen[cpu] = Math.Max(seen[cpu], through);
    internal int Advance(KernelBatch batch, out ulong lost)
    {
        uint cpu = batch.Vcpu;
        lost = 0;
        if (batch.Through <= seen[cpu]) return 0;
        if (batch.First <= seen[cpu]) return -1;
        lost = batch.Through - seen[cpu] - (uint)batch.Records.Length;
        seen[cpu] = batch.Through;
        uncertain[cpu] = false;
        return 1;
    }
    internal bool MarkUnknown(uint cpu)
    {
        if (cpu >= 8 || uncertain[cpu]) return false;
        return uncertain[cpu] = true;
    }
}
