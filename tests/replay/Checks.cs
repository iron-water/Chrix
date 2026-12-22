// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;
using Chrix.Devices;
using Chrix.Product;

if (args is not [var directory]) throw new ArgumentException("supply an existing private test directory");
string file = Path.Combine(directory, "trace-" + Guid.NewGuid().ToString("N") + ".bin");
var first = new ReplayPosition(1, 0, 5);
var packet = new ReplayPosition(8, 152, 3000);
var last = new ReplayPosition(64, 973, 9000);
var request = "guest control request"u8.ToArray();
var data = "private captured reply"u8.ToArray();
int sources = 0, checks = 0;

void Check(bool condition, string name)
{
    if (!condition) throw new InvalidOperationException(name);
    ++checks;
}

T Reject<T>(Action operation) where T : Exception
{
    try { operation(); }
    catch (T e) { ++checks; return e; }
    throw new InvalidOperationException("expected " + typeof(T).Name);
}

byte[] Point(ReplayPosition position, ulong rip)
{
    var bytes = new byte[ReplayWire.PointBytes];
    ReplayWire.WritePosition(bytes, position);
    BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(ReplayWire.PositionBytes), rip);
    SHA256.HashData("cpu checkpoint"u8, bytes.AsSpan(ReplayWire.PositionBytes + 8));
    return bytes;
}

byte[] Seal()
{
    var bytes = new byte[ReplayWire.SealBytes];
    ReplayWire.WritePosition(bytes, last);
    SHA256.HashData("guest pages"u8, bytes.AsSpan(ReplayWire.PositionBytes, ReplayWire.HashBytes));
    SHA256.HashData("device queues"u8, bytes.AsSpan(ReplayWire.DeviceDigestOffset, ReplayWire.HashBytes));
    SHA256.HashData("console output"u8, bytes.AsSpan(ReplayWire.ConsoleDigestOffset, ReplayWire.HashBytes));
    return bytes;
}

ReplayTrace Open() => new(new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read), writing: false);
byte[] Live()
{
    ++sources;
    return data;
}

byte[] Memory(ReadOnlySpan<ulong> ranges, params ulong[] words)
{
    byte[] chunk = new byte[words.Length * sizeof(ulong)];
    for (int i = 0; i < words.Length; ++i) BinaryPrimitives.WriteUInt64LittleEndian(chunk.AsSpan(8 * i), words[i]);
    using var digest = new ReplayMemoryDigest(ranges);
    byte[] hash = new byte[ReplayWire.HashBytes];
    digest.Append(0x8000, chunk);
    digest.Finish(hash);
    return hash;
}

void ReadThrough(ReplayTrace player)
{
    player.Check(Point(first, 0));
    Check(player.Exchange(packet, 7, request, null).AsSpan().SequenceEqual([(byte)0, .. data]), "recorded response bytes");
    Check(player.Exchange(packet, 4, [19, 55], null) is [1], "recorded denial");
    player.Check(Point(last, 0x400006));
}

try
{
    ulong[] firstMap = [0x1000000, 0x10f0000, 0x1100000, 0x10fff10, 0x2000000, 0x20f0000, 0x2100000, 0x20ffc00];
    ulong[] movedMap = [0x3000000, 0x30f0000, 0x3100000, 0x30ff800, 0x1000000, 0x10f0000, 0x1100000, 0x10ffc28];
    byte[] originalRam = Memory(firstMap, 0x22334455, 0x10ffed0, 0x2000001, 0x20ffbf8);
    Check(originalRam.AsSpan().SequenceEqual(Memory(movedMap, 0x22334455, 0x30ff7c0, 0x2000001, 0x10ffc20)),
        "native Fiber slot and displacement survive ASLR and stack bias");
    Check(!originalRam.AsSpan().SequenceEqual(Memory(movedMap, 0x22334456, 0x30ff7c0, 0x2000001, 0x10ffc20)),
        "ordinary guest bytes remain exact");
    Check(!originalRam.AsSpan().SequenceEqual(Memory(movedMap, 0x22334455, 0x30ff7c0, 0x2000001, 0x10ffc28)),
        "different displacement is a divergence");
    Check(!originalRam.AsSpan().SequenceEqual(Memory(movedMap, 0x22334455, 0x30ff7c0, 0x2000001, 0)),
        "literal zeros cannot imitate a removed host reference");
    Check(!originalRam.AsSpan().SequenceEqual(Memory(movedMap, 0x22334455, 0x30ff7c0, 0x1000001, 0x10ffc20)),
        "ordinary words inside a reservation remain exact");
    Reject<InvalidDataException>(() => Memory([0x1000, 0x1000, 0x3000, 0x2000, 0x2000, 0x2000, 0x4000, 0x3000], 1));

    using (var writer = new ReplayTrace(new FileStream(file, FileMode.CreateNew, FileAccess.ReadWrite), writing: true))
    {
        Check(ReplayWire.Position(Point(packet, 0x400004)) == packet, "wire position round trip");
        writer.Check(Point(first, 0));
        Check(writer.Exchange(packet, 7, request, Live).AsSpan().SequenceEqual([(byte)0, .. data]), "record receives real input");
        Check(writer.Exchange(packet, 4, [19, 55], () => throw new UnauthorizedAccessException()) is [1], "record receives real denial");
        Reject<InvalidDataException>(() => writer.Check(Point(first, 0)));
        writer.Check(Point(last, 0x400006));
        Reject<InvalidOperationException>(() => writer.Commit());
        writer.Seal(Seal());
        var seal = writer.Commit();
        Check(writer.Records == 5 && writer.LastPosition == last && seal.Bytes > data.Length && seal.Sha256.Length == 64, "terminal trace receipt");
    }
    var intact = File.ReadAllBytes(file);
    Check(intact.AsSpan().IndexOf(request) < 0 && intact.AsSpan().IndexOf(data) >= 0, "requests are digests, responses are inputs");

    using (var player = Open())
    {
        ReadThrough(player);
        player.Seal(Seal());
        Check(player.LastPosition == last && player.Records == 5 && sources == 1, "complete playback performs no external calls");
    }
    using (var player = Open())
    {
        player.Check(Point(first, 0));
        Reject<InvalidOperationException>(() => player.Exchange(packet, 7, request, Live));
        Check(sources == 1, "supplied host callback was never invoked during playback");
        var error = Reject<ReplayDiverged>(() => player.Exchange(packet, 7, "different guest request"u8, null));
        Check(error.Mismatch is { Record: 2, Reason: "guest request differs", ExpectedOperation: 7 } &&
            error.Mismatch.ActualPosition == packet, "mismatched request diagnostic");
    }
    using (var player = Open())
    {
        player.Check(Point(first, 0));
        var error = Reject<ReplayDiverged>(() => player.Exchange(packet with { Retired = 153 }, 7, request, null));
        Check(error.Mismatch.ExpectedPosition == packet && error.Mismatch.ActualPosition.Retired == 153, "instruction boundary diagnostic");
    }
    using (var player = Open())
    {
        var error = Reject<ReplayDiverged>(() => player.Check(Point(first, 17)));
        Check(error.Mismatch is { Record: 1, ExpectedRip: 0, ActualRip: 17 }, "execution divergence diagnostic");
    }
    using (var player = Open())
    {
        ReadThrough(player);
        var altered = Seal();
        altered[ReplayWire.DeviceDigestOffset] ^= 1;
        var error = Reject<ReplayDiverged>(() => player.Seal(altered));
        Check(error.Mismatch.Reason == "final device state differs", "terminal device state diagnostic");
    }
    using (var player = Open())
    {
        ReadThrough(player);
        var altered = Seal();
        altered[ReplayWire.PositionBytes] ^= 1;
        var error = Reject<ReplayDiverged>(() => player.Seal(altered));
        Check(error.Mismatch.Reason == "final guest RAM differs", "terminal RAM diagnostic");
    }
    using (var player = Open())
    {
        ReadThrough(player);
        var altered = Seal();
        altered[ReplayWire.ConsoleDigestOffset] ^= 1;
        var error = Reject<ReplayDiverged>(() => player.Seal(altered));
        Check(error.Mismatch.Reason == "final console output differs", "terminal guest output diagnostic");
    }
    File.WriteAllBytes(file, intact[..^1]);
    using (var player = Open())
    {
        ReadThrough(player);
        Reject<InvalidDataException>(() => player.Seal(Seal()));
    }
    File.WriteAllBytes(file, [.. intact, 255]);
    using (var player = Open())
    {
        ReadThrough(player);
        Reject<InvalidDataException>(() => player.Seal(Seal()));
    }
    intact[8 + 32] = 3;
    File.WriteAllBytes(file, intact);
    using (var player = Open()) Reject<InvalidDataException>(() => player.Check(Point(first, 0)));
    Console.WriteLine($"{checks} replay assertions passed");
}
finally { File.Delete(file); }
