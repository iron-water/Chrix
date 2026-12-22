// SPDX-License-Identifier: GPL-2.0-or-later
// Fake guest-agent side of native/g3/guest/file-stream.h for the GuestStream read tests.
//
// It mirrors the header's state machine: XFER_SLOTS=4, XFER_BLOCK=49152, XFER_MAX=1 GiB, a 60 s
// inactivity expiry checked at the start of every request, file-read/file-write start a transfer,
// file-data requires an 8-byte little-endian offset equal to the transfer offset and an exact
// 8-byte payload, file-seal requires offset == size (and compares size+ctime with the open
// snapshot, ESTALE on change), file-abort frees the slot, and any EINVAL/EIO path closes the
// transfer. An open transfer holds the inode it opened (fd semantics), not the path.
//
// Test-only knobs make the peer misbehave in ways the real agent would not (wrong reply length,
// forced size, clock jumps, revocation) so the client-side checks can be exercised.
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Chrix.Product.Tests;

internal sealed class GuestAgent
{
    internal const int Block = 49152, SlotCount = 4;
    internal const long MaxBytes = 1L << 30, IdleMs = 60000;
    internal const int Ok = 0, ENOENT = 2, EIO = 5, EBUSY = 16, EINVAL = 22, EFBIG = 27, ENOSYS = 38, ESTALE = 116;

    internal sealed class Inode
    {
        internal byte[] Data = [];
        internal long Ctime;
    }

    sealed class Slot
    {
        internal bool Active;
        internal byte[] Id = [];
        internal Inode? Inode;
        internal string Path = "";
        internal long Size, Offset, Expiry, OrigSize, OrigCtime;
    }

    readonly object gate = new();
    readonly Dictionary<string, Inode> files = new(StringComparer.Ordinal);
    readonly Slot[] slots = Enumerable.Range(0, SlotCount).Select(_ => new Slot()).ToArray();
    readonly List<string> log = [];
    long clock = 1000, ctime;

    // Test-only knobs.
    internal int ChunkDelta;      // reply with n + ChunkDelta bytes while still exiting 0
    internal long? ForcedSize;    // report this size from file-read instead of the inode size
    internal Action? AfterData;   // runs after each successful file-data reply

    internal long Clock { get => clock; set { lock (gate) clock = value; } }
    internal int ActiveSlots { get { lock (gate) return slots.Count(s => s.Active); } }
    internal string[] Log { get { lock (gate) return [.. log]; } }
    internal void ClearLog() { lock (gate) log.Clear(); }

    // ---- guest filesystem: Put replaces the inode at a path; Append/Overwrite/Touch mutate it ----
    internal void Put(string path, byte[] data)
    {
        lock (gate) files[path] = new Inode { Data = (byte[])data.Clone(), Ctime = ++ctime };
    }

    internal void Append(string path, byte[] extra)
    {
        lock (gate) { var f = InodeOf(path); f.Data = [.. f.Data, .. extra]; f.Ctime = ++ctime; }
    }

    internal void Overwrite(string path, int offset, byte[] bytes)
    {
        lock (gate) { var f = InodeOf(path); bytes.CopyTo(f.Data, offset); f.Ctime = ++ctime; }
    }

    internal void Touch(string path)
    {
        lock (gate) { InodeOf(path).Ctime = ++ctime; }
    }

    Inode InodeOf(string path) => files.TryGetValue(path, out var f) ? f : throw new KeyNotFoundException(path);

    // Simulates the guest dropping every active transfer (agent restart, explicit revoke).
    internal int RevokeAll()
    {
        lock (gate)
        {
            int n = 0;
            foreach (var s in slots) if (s.Active) { Close(s); n++; }
            return n;
        }
    }

    internal Outcome Handle(Operation req)
    {
        lock (gate)
        {
            Expire();
            return req.Op switch
            {
                "file-read" => StartRead(req),
                "file-data" => Data(req),
                "file-seal" => Seal(req),
                "file-abort" => Abort(req),
                "file-write" => Note($"write:{req.Path}:{ENOSYS}", ENOSYS),
                _ => Note($"unknown:{req.Op}:{EINVAL}", EINVAL),
            };
        }
    }

    Outcome StartRead(Operation req)
    {
        byte[] payload = Convert.FromBase64String(req.Base64 ?? "");
        if (!req.Path.StartsWith('/') || payload.Length != 0) return Note($"read:{req.Path}:{EINVAL}", EINVAL);
        Slot? slot = slots.FirstOrDefault(s => !s.Active);
        if (slot is null) return Note($"read:{req.Path}:{EBUSY}", EBUSY);
        if (!files.TryGetValue(req.Path, out var inode)) return Note($"read:{req.Path}:{ENOENT}", ENOENT);
        long size = ForcedSize ?? inode.Data.Length;
        if (ForcedSize is null && size > MaxBytes) return Note($"read:{req.Path}:{EFBIG}", EFBIG);
        slot.Active = true; slot.Id = RandomNumberGenerator.GetBytes(16); slot.Inode = inode; slot.Path = req.Path;
        slot.Size = size; slot.Offset = 0; slot.Expiry = clock + IdleMs;
        slot.OrigSize = inode.Data.Length; slot.OrigCtime = inode.Ctime;
        byte[] reply = new byte[24];
        slot.Id.CopyTo(reply, 0);
        BinaryPrimitives.WriteInt64LittleEndian(reply.AsSpan(16), size);
        log.Add($"read:{req.Path}:0:size={size}");
        return new Outcome(0, Convert.ToBase64String(reply));
    }

    Outcome Data(Operation req)
    {
        byte[] payload = Convert.FromBase64String(req.Base64 ?? "");
        if (!TryToken(req.Path, out byte[] id)) return Note($"data:err:{EINVAL}", EINVAL);
        Slot? slot = slots.FirstOrDefault(s => s.Active && s.Id.AsSpan().SequenceEqual(id));
        if (slot is null) return Note($"data:err:{ENOENT}", ENOENT);
        if (payload.Length < 8) return Quit(slot, "data:short", EINVAL);
        long offset = BinaryPrimitives.ReadInt64LittleEndian(payload);
        if (offset != slot.Offset) return Quit(slot, $"data:at={offset}", EINVAL);
        int n = (int)Math.Min(Block, slot.Size - slot.Offset);
        if (n == 0 || payload.Length != 8) return Quit(slot, $"data:at={offset}", EINVAL);
        byte[] source = slot.Inode!.Data;
        if (slot.Offset + n > source.Length) return Quit(slot, $"data:at={offset}", EIO);
        byte[] chunk = source.AsSpan((int)slot.Offset, n).ToArray();
        slot.Offset += n; slot.Expiry = clock + IdleMs;
        Outcome outcome;
        if (ChunkDelta != 0)
        {
            byte[] wrong = new byte[Math.Max(0, n + ChunkDelta)];
            Array.Copy(chunk, wrong, Math.Min(n, wrong.Length));
            log.Add($"data:{offset}:0:{wrong.Length}:wrong");
            outcome = new Outcome(0, Convert.ToBase64String(wrong));
        }
        else
        {
            log.Add($"data:{offset}:0:{n}");
            outcome = new Outcome(0, Convert.ToBase64String(chunk));
        }
        AfterData?.Invoke();
        return outcome;
    }

    Outcome Seal(Operation req)
    {
        byte[] payload = Convert.FromBase64String(req.Base64 ?? "");
        if (!TryToken(req.Path, out byte[] id)) return Note($"seal:{EINVAL}", EINVAL);
        Slot? slot = slots.FirstOrDefault(s => s.Active && s.Id.AsSpan().SequenceEqual(id));
        if (slot is null) return Note($"seal:{ENOENT}", ENOENT);
        int err = Ok;
        if (payload.Length != 0 || slot.Offset != slot.Size) err = EINVAL;
        else if (slot.Inode!.Data.Length != slot.OrigSize || slot.Inode.Ctime != slot.OrigCtime) err = ESTALE;
        Close(slot);
        log.Add($"seal:{err}");
        return new Outcome(err, "");
    }

    Outcome Abort(Operation req)
    {
        byte[] payload = Convert.FromBase64String(req.Base64 ?? "");
        if (!TryToken(req.Path, out byte[] id)) return Note($"abort:{EINVAL}", EINVAL);
        Slot? slot = slots.FirstOrDefault(s => s.Active && s.Id.AsSpan().SequenceEqual(id));
        if (slot is null) return Note($"abort:{ENOENT}", ENOENT);
        if (payload.Length != 0) return Note($"abort:{EINVAL}", EINVAL); // header returns EINVAL without closing
        Close(slot);
        log.Add("abort:0");
        return new Outcome(0, "");
    }

    void Expire()
    {
        foreach (var s in slots) if (s.Active && s.Expiry < clock) { Close(s); log.Add("expired"); }
    }

    Outcome Note(string entry, int exit) { log.Add(entry); return new Outcome(exit, ""); }

    Outcome Quit(Slot slot, string tag, int err)
    {
        Close(slot);
        log.Add($"{tag}:{err}");
        return new Outcome(err, "");
    }

    static void Close(Slot s)
    {
        s.Active = false; s.Inode = null; s.Id = []; s.Path = "";
        s.Size = s.Offset = 0;
    }

    // xfer_token: exactly 32 lowercase hex characters.
    static bool TryToken(string text, out byte[] id)
    {
        id = [];
        if (text.Length != 32) return false;
        byte[] bytes = new byte[16];
        for (int i = 0; i < 16; i++)
        {
            int hi = Hex(text[2 * i]), lo = Hex(text[2 * i + 1]);
            if (hi < 0 || lo < 0) return false;
            bytes[i] = (byte)(hi << 4 | lo);
        }
        id = bytes;
        return true;
    }

    static int Hex(char c) => c is >= '0' and <= '9' ? c - '0' : c is >= 'a' and <= 'f' ? c - 'a' + 10 : -1;
}
