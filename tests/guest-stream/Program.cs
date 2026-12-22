// SPDX-License-Identifier: GPL-2.0-or-later
// Targeted regression for product/GuestStream.cs ReadRange/ReadFile, driving the real product
// source against the file-stream.h state machine in GuestAgent via the injected Control fixture.
using System.Buffers.Binary;
using Chrix.Product;
using Chrix.Product.Tests;

var tests = new List<(string Name, Action Body)>();
void Test(string name, Action body) => tests.Add((name, body));

Test("fixture_read_state_machine", FixtureStateMachine);
Test("readrange_nonzero_offset_single_block", NonZeroOffset);
Test("readrange_crosses_block_boundary", CrossesBlock);
Test("readrange_spans_blocks_to_eof_and_seals", SpansBlocksToEof);
Test("readrange_beyond_eof_reads_nothing_and_aborts", BeyondEof);
Test("readrange_partial_tail_seals", PartialTail);
Test("readrange_zero_length_and_empty_file", ZeroLengthAndEmpty);
Test("readrange_huge_length_and_offset_edges", HugeLengthAndOffset);
Test("readrange_argument_validation", ArgumentValidation);
Test("missing_file_reports_open_failure", MissingFile);
Test("readfile_multiblock_and_exact_block_multiple", MultiBlockAndExactMultiple);
Test("readfile_empty_and_maxbytes_boundary", EmptyAndMaxBytes);
Test("readfile_oversize_and_negative_total", OversizeAndNegativeTotal);
Test("readfile_growth_during_read_is_stale", GrowthDuringRead);
Test("readfile_change_during_read_is_stale", ChangeDuringRead);
Test("readfile_replaced_path_keeps_open_inode", ReplacedPathKeepsInode);
Test("readfile_wrong_length_reply_is_rejected", WrongLengthReply);
Test("readfile_revoked_or_expired_mid_read", RevokedOrExpired);
Test("repeated_reads_recycle_slots", RepeatedReadsRecycleSlots);

string? filter = args.Length == 2 && args[0] == "--filter" ? args[1] : null;
int ran = 0, failed = 0;
foreach (var (name, body) in tests)
{
    if (filter is not null && !name.Contains(filter, StringComparison.Ordinal)) continue;
    ran++;
    try { body(); Console.WriteLine($"PASS {name}"); }
    catch (Exception e) { failed++; Console.WriteLine($"FAIL {name}: {e.GetType().Name}: {e.Message}"); }
}
Console.WriteLine($"{ran - failed} passed, {failed} failed" + (filter is null ? "" : $" (filter {filter})"));
return failed == 0 ? 0 : 1;

// ---------------------------------------------------------------------------------------------
// Fixture self-check: the fake peer itself must enforce file-stream.h's ordering/length/seal/abort
// rules, otherwise the client assertions below would not mean anything.
// ---------------------------------------------------------------------------------------------
static void FixtureStateMachine()
{
    var g = new GuestAgent();
    byte[] file = Pattern(100000);
    g.Put("/f", file);

    // malformed file-read: relative path or non-empty payload is EINVAL and takes no slot
    Check.Eq(g.Handle(new Operation("file-read", "relative")).Exit, 22, "relative path -> EINVAL");
    Check.Eq(g.Handle(new Operation("file-read", "/f", B64([0]))).Exit, 22, "file-read payload -> EINVAL");
    Check.Eq(g.ActiveSlots, 0, "no slot taken by rejected opens");

    // sequential 48 KiB blocks; the requested offset must equal the transfer offset exactly
    var (h, size) = Open(g, "/f");
    Check.Eq(size, 100000L, "advertised size");
    var first = DataAt(g, h, 0);
    Check.Eq(first.Exit, 0, "data@0 exit");
    Check.Bytes(Convert.FromBase64String(first.Base64), file.AsSpan(0, 49152), "block 0 payload");
    Check.Eq(DataAt(g, h, 1).Exit, 22, "offset != transfer offset -> EINVAL");
    Check.Eq(DataAt(g, h, 49152).Exit, 2, "EINVAL closed the transfer (next data ENOENT)");

    // the file-data payload must be exactly 8 bytes
    (h, _) = Open(g, "/f");
    Check.Eq(g.Handle(new Operation("file-data", h, B64(new byte[7]))).Exit, 22, "7-byte payload -> EINVAL");
    Check.Eq(DataAt(g, h, 0).Exit, 2, "closed after short payload");
    (h, _) = Open(g, "/f");
    Check.Eq(g.Handle(new Operation("file-data", h, B64([.. Size(0), 0]))).Exit, 22, "9-byte payload -> EINVAL");
    Check.Eq(DataAt(g, h, 0).Exit, 2, "closed after long payload");

    // four slots: a fifth concurrent open is EBUSY; abort frees one
    string[] handles = Enumerable.Range(0, 4).Select(_ => Open(g, "/f").Handle).ToArray();
    Check.Eq(g.ActiveSlots, 4, "four active slots");
    Check.Eq(g.Handle(new Operation("file-read", "/f")).Exit, 16, "fifth open -> EBUSY");
    Check.Eq(g.Handle(new Operation("file-abort", handles[0])).Exit, 0, "abort frees a slot");
    string fifth = Open(g, "/f").Handle;
    Check.Eq(g.ActiveSlots, 4, "slot reused after abort");
    foreach (string id in handles.Skip(1).Append(fifth)) Check.Eq(g.Handle(new Operation("file-abort", id)).Exit, 0, "cleanup abort");
    Check.Eq(g.ActiveSlots, 0, "all slots freed");

    // seal requires offset == size and an empty payload; it closes the transfer on success and failure
    (h, _) = Open(g, "/f");
    Check.Eq(g.Handle(new Operation("file-seal", h, B64([1]))).Exit, 22, "seal payload -> EINVAL");
    Check.Eq(DataAt(g, h, 0).Exit, 2, "seal EINVAL closed the transfer");
    (h, _) = Open(g, "/f");
    Check.Eq(g.Handle(new Operation("file-seal", h)).Exit, 22, "seal before EOF -> EINVAL");
    Check.Eq(g.Handle(new Operation("file-seal", h)).Exit, 2, "early seal closed the transfer");
    (h, _) = Open(g, "/f");
    foreach (long off in new[] { 0L, 49152L, 98304L }) Check.Eq(DataAt(g, h, off).Exit, 0, $"read block at {off}");
    Check.Eq(g.Handle(new Operation("file-seal", h)).Exit, 0, "seal at offset == size succeeds");
    Check.Eq(g.Handle(new Operation("file-seal", h)).Exit, 2, "second seal -> ENOENT");
    Check.Eq(DataAt(g, h, 0).Exit, 2, "data after seal -> ENOENT");

    // a data request once offset == size is EINVAL and closes the transfer
    (h, _) = Open(g, "/f");
    foreach (long off in new[] { 0L, 49152L, 98304L }) Check.Eq(DataAt(g, h, off).Exit, 0, $"read block at {off}");
    Check.Eq(DataAt(g, h, 100000).Exit, 22, "data at EOF -> EINVAL");
    Check.Eq(g.ActiveSlots, 0, "closed by data at EOF");

    // abort needs an empty payload: a non-empty one is EINVAL without closing; empty frees the slot
    (h, _) = Open(g, "/f");
    Check.Eq(g.Handle(new Operation("file-abort", h, B64([1]))).Exit, 22, "abort payload -> EINVAL");
    Check.Eq(DataAt(g, h, 0).Exit, 0, "rejected abort kept the transfer alive");
    Check.Eq(g.Handle(new Operation("file-abort", h)).Exit, 0, "abort succeeds");
    Check.Eq(g.Handle(new Operation("file-abort", h)).Exit, 2, "second abort -> ENOENT");

    // malformed tokens are EINVAL and leave live transfers alone
    (h, _) = Open(g, "/f");
    foreach (string bad in new[] { new string('A', 32), h[..31], h[..31] + "g", "\\\\.\\pipe\\" + h })
        Check.Eq(g.Handle(new Operation("file-data", bad, B64(Size(0)))).Exit, 22, $"bad token '{bad}' -> EINVAL");
    Check.Eq(g.Handle(new Operation("file-data", new string('0', 32), B64(Size(0)))).Exit, 2, "valid unknown token -> ENOENT");
    Check.Eq(g.Handle(new Operation("file-abort", h)).Exit, 0, "live transfer untouched by bad tokens");

    // 60 s inactivity expiry runs at the start of the next request
    (h, _) = Open(g, "/f");
    g.Clock += 60001;
    Check.Eq(DataAt(g, h, 0).Exit, 2, "expired transfer -> ENOENT");
    Check.Eq(g.ActiveSlots, 0, "expired slot freed");
    Check.True(g.Log.Contains("expired"), "expiry logged");

    // seal compares size and ctime with the open snapshot; a changed inode is ESTALE and closed
    g.Put("/stale", Pattern(50000, 3));
    (h, _) = Open(g, "/stale");
    g.Append("/stale", [1, 2, 3]);
    foreach (long off in new[] { 0L, 49152L }) Check.Eq(DataAt(g, h, off).Exit, 0, $"stale block at {off}");
    Check.Eq(g.Handle(new Operation("file-seal", h)).Exit, 116, "grown inode -> ESTALE");
    Check.Eq(g.ActiveSlots, 0, "ESTALE closed the transfer");
}

// ---------------------------------------------------------------------------------------------
// ReadRange
// ---------------------------------------------------------------------------------------------
static void NonZeroOffset()
{
    using var f = new Fixture();
    byte[] data = Pattern(100000);
    f.Agent.Put("/f", data);
    byte[] got = f.Stream.ReadRange("/f", 100, 50);
    Check.Bytes(got, data.AsSpan(100, 50), "ReadRange(100, 50)");
    f.Expect("read:/f:0:size=100000", "data:0:0:49152", "abort:0");
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by abort");
}

static void CrossesBlock()
{
    using var f = new Fixture();
    byte[] data = Pattern(100000);
    f.Agent.Put("/f", data);
    byte[] got = f.Stream.ReadRange("/f", 49000, 400);
    Check.Bytes(got, data.AsSpan(49000, 400), "slice crossing the 48 KiB boundary");
    f.Expect("read:/f:0:size=100000", "data:0:0:49152", "data:49152:0:49152", "abort:0");
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by abort");
}

static void SpansBlocksToEof()
{
    using var f = new Fixture();
    byte[] data = Pattern(150000);
    f.Agent.Put("/f", data);
    byte[] got = f.Stream.ReadRange("/f", 49000, 200000);
    Check.Bytes(got, data.AsSpan(49000), "window clamped at EOF");
    f.Expect("read:/f:0:size=150000", "data:0:0:49152", "data:49152:0:49152", "data:98304:0:49152",
        "data:147456:0:2544", "seal:0");
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by seal");
}

static void BeyondEof()
{
    using var f = new Fixture();
    byte[] data = Pattern(100000);
    f.Agent.Put("/f", data);
    foreach (long offset in new[] { 100000L, 150000L, long.MaxValue })
    {
        f.Agent.ClearLog();
        byte[] got = f.Stream.ReadRange("/f", offset, 10);
        Check.Eq(got.Length, 0, $"offset {offset} -> empty");
        f.Expect("read:/f:0:size=100000", "abort:0");
        Check.Eq(f.Agent.ActiveSlots, 0, "slot released by abort");
    }
}

static void PartialTail()
{
    using var f = new Fixture();
    byte[] data = Pattern(100000);
    f.Agent.Put("/f", data);
    byte[] got = f.Stream.ReadRange("/f", 90000, 50000);
    Check.Bytes(got, data.AsSpan(90000), "tail slice");
    f.Expect("read:/f:0:size=100000", "data:0:0:49152", "data:49152:0:49152", "data:98304:0:1696", "seal:0");
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by seal");
}

static void ZeroLengthAndEmpty()
{
    using var f = new Fixture();
    f.Agent.Put("/empty", []);
    Check.Eq(f.Stream.ReadRange("/empty", 0, 10).Length, 0, "empty file");
    f.Expect("read:/empty:0:size=0", "seal:0");
    f.Agent.ClearLog();
    Check.Eq(f.Stream.ReadRange("/empty", 5, 10).Length, 0, "empty file beyond EOF");
    f.Expect("read:/empty:0:size=0", "seal:0");
    f.Agent.ClearLog();
    byte[] data = Pattern(100000);
    f.Agent.Put("/f", data);
    Check.Eq(f.Stream.ReadRange("/f", 10, 0).Length, 0, "zero-length window");
    f.Expect("read:/f:0:size=100000", "abort:0");
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by abort");
}

static void HugeLengthAndOffset()
{
    using var f = new Fixture();
    byte[] data = Pattern(100000);
    f.Agent.Put("/f", data);
    byte[] got = f.Stream.ReadRange("/f", 0, long.MaxValue);
    Check.Bytes(got, data, "length long.MaxValue -> whole file");
    f.Expect("read:/f:0:size=100000", "data:0:0:49152", "data:49152:0:49152", "data:98304:0:1696", "seal:0");
    f.Agent.ClearLog();
    got = f.Stream.ReadRange("/f", 49000, long.MaxValue);
    Check.Bytes(got, data.AsSpan(49000), "offset + long.MaxValue -> tail to EOF");
    f.Expect("read:/f:0:size=100000", "data:0:0:49152", "data:49152:0:49152", "data:98304:0:1696", "seal:0");
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by seal");
}

static void ArgumentValidation()
{
    using var f = new Fixture();
    Check.Throws<ArgumentOutOfRangeException>(() => f.Stream.ReadRange("/f", -1, 1), "offset", "negative offset");
    Check.Throws<ArgumentOutOfRangeException>(() => f.Stream.ReadRange("/f", 0, -1), "length", "negative length");
    Check.Throws<ArgumentException>(() => f.Stream.ReadRange("relative", 0, 1), "absolute", "relative path");
    Check.Throws<ArgumentException>(() => f.Stream.ReadRange("/dir/", 0, 1), "absolute", "trailing slash");
    Check.Throws<ArgumentException>(() => f.Stream.ReadRange("/a\0b", 0, 1), "absolute", "NUL in path");
    Check.Throws<ArgumentException>(() => f.Stream.ReadFile("relative"), "absolute", "ReadFile relative path");
    f.Expect(); // rejected arguments never reach the guest
}

static void MissingFile()
{
    using var f = new Fixture();
    Check.Throws<IOException>(() => f.Stream.ReadFile("/missing"), "guest open failed (2)", "ReadFile missing");
    f.Expect("read:/missing:2");
    f.Agent.ClearLog();
    Check.Throws<IOException>(() => f.Stream.ReadRange("/missing", 0, 10), "guest open failed (2)", "ReadRange missing");
    f.Expect("read:/missing:2");
    Check.Eq(f.Agent.ActiveSlots, 0, "no slot taken");
}

// ---------------------------------------------------------------------------------------------
// ReadFile
// ---------------------------------------------------------------------------------------------
static void MultiBlockAndExactMultiple()
{
    using var f = new Fixture();
    byte[] exact = Pattern(GuestAgent.Block * 2, 7);
    f.Agent.Put("/two", exact);
    Check.Bytes(f.Stream.ReadFile("/two"), exact, "two exact blocks");
    f.Expect("read:/two:0:size=98304", "data:0:0:49152", "data:49152:0:49152", "seal:0");
    f.Agent.ClearLog();
    byte[] full = Pattern(120000, 9);
    f.Agent.Put("/big", full);
    Check.Bytes(f.Stream.ReadFile("/big"), full, "120000 bytes");
    f.Expect("read:/big:0:size=120000", "data:0:0:49152", "data:49152:0:49152", "data:98304:0:21696", "seal:0");
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by seal");
}

static void EmptyAndMaxBytes()
{
    using var f = new Fixture();
    f.Agent.Put("/empty", []);
    Check.Eq(f.Stream.ReadFile("/empty").Length, 0, "empty ReadFile");
    f.Expect("read:/empty:0:size=0", "seal:0");
    f.Agent.ClearLog();
    byte[] data = Pattern(1000);
    f.Agent.Put("/f", data);
    Check.Bytes(f.Stream.ReadFile("/f", maxBytes: 1000), data, "total == maxBytes allowed");
    f.Expect("read:/f:0:size=1000", "data:0:0:1000", "seal:0");
    f.Agent.ClearLog();
    Check.Throws<IOException>(() => f.Stream.ReadFile("/f", maxBytes: 999), "invalid or excessive guest read length", "total > maxBytes");
    f.Expect("read:/f:0:size=1000", "abort:0");
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by abort");
    f.Agent.ClearLog();
    Check.Throws<IOException>(() => f.Stream.ReadFile("/f", maxBytes: -1), "invalid or excessive guest read length", "negative maxBytes");
    f.Expect("read:/f:0:size=1000", "abort:0");
}

static void OversizeAndNegativeTotal()
{
    using var f = new Fixture();
    byte[] data = Pattern(100000);
    f.Agent.Put("/f", data);
    f.Agent.ForcedSize = 2L << 30;
    Check.Throws<IOException>(() => f.Stream.ReadFile("/f"), "invalid or excessive guest read length", "oversize total");
    f.Expect("read:/f:0:size=2147483648", "abort:0");
    f.Agent.ClearLog();
    f.Agent.ForcedSize = -1;
    Check.Throws<IOException>(() => f.Stream.ReadFile("/f"), "invalid or excessive guest read length", "negative total");
    f.Expect("read:/f:0:size=-1", "abort:0");
    f.Agent.ClearLog();
    f.Agent.ForcedSize = 2L << 30;
    byte[] head = f.Stream.ReadRange("/f", 0, 10);
    Check.Bytes(head, data.AsSpan(0, 10), "ReadRange allocates only its window even when the peer reports 2 GiB");
    f.Expect("read:/f:0:size=2147483648", "data:0:0:49152", "abort:0");
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by abort");
}

static void GrowthDuringRead()
{
    using var f = new Fixture();
    byte[] data = Pattern(100000);
    f.Agent.Put("/f", data);
    int calls = 0;
    f.Agent.AfterData = () => { if (++calls == 1) f.Agent.Append("/f", new byte[50000]); };
    Check.Throws<IOException>(() => f.Stream.ReadFile("/f"), "guest file changed while reading (116)", "growth detected at seal");
    Check.Eq(calls, 3, "client still consumed the originally announced blocks");
    f.Expect("read:/f:0:size=100000", "data:0:0:49152", "data:49152:0:49152", "data:98304:0:1696",
        "seal:116", "abort:2");
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by seal");
}

static void ChangeDuringRead()
{
    using var f = new Fixture();
    byte[] data = Pattern(100000);
    f.Agent.Put("/f", data);
    int calls = 0;
    f.Agent.AfterData = () => { if (++calls == 2) f.Agent.Overwrite("/f", 5, [(byte)(data[5] ^ 0xFF)]); };
    Check.Throws<IOException>(() => f.Stream.ReadFile("/f"), "guest file changed while reading (116)", "same-size in-place change");
    f.Expect("read:/f:0:size=100000", "data:0:0:49152", "data:49152:0:49152", "data:98304:0:1696",
        "seal:116", "abort:2");
    f.Agent.ClearLog();
    f.Agent.Put("/f", data); // fresh inode with identical bytes
    calls = 0;
    f.Agent.AfterData = () => { if (++calls == 1) f.Agent.Touch("/f"); };
    Check.Throws<IOException>(() => f.Stream.ReadFile("/f"), "guest file changed while reading (116)", "ctime-only change");
    f.Expect("read:/f:0:size=100000", "data:0:0:49152", "data:49152:0:49152", "data:98304:0:1696",
        "seal:116", "abort:2");
    f.Agent.AfterData = null;
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by seal");
}

static void ReplacedPathKeepsInode()
{
    using var f = new Fixture();
    byte[] data = Pattern(100000);
    f.Agent.Put("/f", data);
    int calls = 0;
    f.Agent.AfterData = () => { if (++calls == 1) f.Agent.Put("/f", Pattern(10, 99)); }; // unlink + new inode at the same path
    Check.Bytes(f.Stream.ReadFile("/f"), data, "transfer keeps the inode it opened");
    f.Expect("read:/f:0:size=100000", "data:0:0:49152", "data:49152:0:49152", "data:98304:0:1696", "seal:0");
    f.Agent.AfterData = null;
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by seal");
}

static void WrongLengthReply()
{
    using var f = new Fixture();
    byte[] data = Pattern(100000);
    f.Agent.Put("/f", data);
    f.Agent.ChunkDelta = -1;
    Check.Throws<IOException>(() => f.Stream.ReadFile("/f"), "short guest read", "short chunk");
    f.Expect("read:/f:0:size=100000", "data:0:0:49151:wrong", "abort:0");
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by abort");
    f.Agent.ClearLog();
    f.Agent.ChunkDelta = 1;
    Check.Throws<IOException>(() => f.Stream.ReadFile("/f"), "short guest read", "long chunk");
    f.Expect("read:/f:0:size=100000", "data:0:0:49153:wrong", "abort:0");
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by abort");
    f.Agent.ClearLog();
    f.Agent.ChunkDelta = 0;
    int calls = 0;
    f.Agent.AfterData = () => { if (++calls == 2) f.Agent.ChunkDelta = -1; };
    Check.Throws<IOException>(() => f.Stream.ReadFile("/f"), "short guest read", "wrong chunk on third block");
    f.Expect("read:/f:0:size=100000", "data:0:0:49152", "data:49152:0:49152", "data:98304:0:1695:wrong", "abort:0");
    f.Agent.AfterData = null;
    f.Agent.ChunkDelta = 0;
    Check.Eq(f.Agent.ActiveSlots, 0, "slot released by abort");
}

static void RevokedOrExpired()
{
    using var f = new Fixture();
    byte[] data = Pattern(100000);
    f.Agent.Put("/f", data);
    int calls = 0;
    f.Agent.AfterData = () => { if (++calls == 1) Check.Eq(f.Agent.RevokeAll(), 1, "revoked the active transfer"); };
    Check.Throws<IOException>(() => f.Stream.ReadFile("/f"), "guest read failed (2)", "revoked mid-read");
    f.Expect("read:/f:0:size=100000", "data:0:0:49152", "data:err:2", "abort:2");
    Check.Eq(f.Agent.ActiveSlots, 0, "slot already gone");
    f.Agent.ClearLog();
    f.Agent.AfterData = null;

    // 60 s inactivity expiry: xfer_expire runs at the start of the next request
    calls = 0;
    f.Agent.AfterData = () => { if (++calls == 1) f.Agent.Clock += 60001; };
    Check.Throws<IOException>(() => f.Stream.ReadFile("/f"), "guest read failed (2)", "expired mid-read");
    f.Expect("read:/f:0:size=100000", "data:0:0:49152", "expired", "data:err:2", "abort:2");
    Check.Eq(f.Agent.ActiveSlots, 0, "expired slot freed");
    f.Agent.ClearLog();
    f.Agent.AfterData = null;

    // a transfer dropped between the last block and seal fails at seal with ENOENT
    calls = 0;
    f.Agent.AfterData = () => { if (++calls == 3) Check.Eq(f.Agent.RevokeAll(), 1, "revoked before seal"); };
    Check.Throws<IOException>(() => f.Stream.ReadFile("/f"), "guest file changed while reading (2)", "revoked before seal");
    f.Expect("read:/f:0:size=100000", "data:0:0:49152", "data:49152:0:49152", "data:98304:0:1696",
        "seal:2", "abort:2");
    f.Agent.AfterData = null;
    Check.Eq(f.Agent.ActiveSlots, 0, "slot already gone");
}

// More than XFER_SLOTS=4 sequential reads mixing seal and abort paths must never run out of slots.
static void RepeatedReadsRecycleSlots()
{
    using var f = new Fixture();
    byte[] data = Pattern(200000);
    f.Agent.Put("/f", data);
    for (int i = 0; i < 12; i++)
    {
        switch (i % 4)
        {
            case 0:
                Check.Bytes(f.Stream.ReadFile("/f"), data, $"full read #{i}");
                break;
            case 1:
                Check.Bytes(f.Stream.ReadRange("/f", 49000, 300), data.AsSpan(49000, 300), $"cross-block read #{i}");
                break;
            case 2:
                Check.Eq(f.Stream.ReadRange("/f", 300000, 10).Length, 0, $"beyond-EOF read #{i}");
                break;
            default:
                f.Agent.ChunkDelta = -1;
                Check.Throws<IOException>(() => f.Stream.ReadRange("/f", 0, 10), "short guest read", $"wrong-length read #{i}");
                f.Agent.ChunkDelta = 0;
                break;
        }
        Check.Eq(f.Agent.ActiveSlots, 0, $"slots released after read #{i}");
    }
    Check.True(!f.Agent.Log.Contains("read:/f:16"), "no EBUSY across 12 sequential reads");
    Check.Bytes(f.Stream.ReadFile("/f"), data, "fresh read after 12 mixed reads");
    Check.Eq(f.Agent.ActiveSlots, 0, "slots released after final read");
}

// ---------------------------------------------------------------------------------------------
static byte[] Pattern(int length, uint seed = 0x9E3779B9)
{
    byte[] data = new byte[length];
    uint x = seed;
    for (int i = 0; i < length; i++)
    {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        data[i] = (byte)x;
    }
    return data;
}

static byte[] Size(long value)
{
    byte[] buffer = new byte[8];
    BinaryPrimitives.WriteInt64LittleEndian(buffer, value);
    return buffer;
}

static string B64(byte[] data) => Convert.ToBase64String(data);

static (string Handle, long Size) Open(GuestAgent agent, string path)
{
    var hello = agent.Handle(new Operation("file-read", path));
    Check.Eq(hello.Exit, 0, $"open {path} exit");
    byte[] head = Convert.FromBase64String(hello.Base64);
    Check.Eq(head.Length, 24, "hello length");
    return (Convert.ToHexStringLower(head.AsSpan(0, 16)), BinaryPrimitives.ReadInt64LittleEndian(head.AsSpan(16)));
}

static Outcome DataAt(GuestAgent agent, string handle, long offset)
    => agent.Handle(new Operation("file-data", handle, B64(Size(offset))));
