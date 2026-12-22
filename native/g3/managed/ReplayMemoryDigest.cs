// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Chrix.Devices;

// Linux's native call frames can leave Fiber addresses in kernel RAM. Retain
// the exact byte sequence and separately hash the positions and identities of
// those references, substituting zero only for their process-specific addresses.
internal sealed class ReplayMemoryDigest : IDisposable
{
    readonly record struct Stack(ulong Allocation, ulong Committed, ulong Top, ulong Anchor, uint Id);
    readonly Stack[] stacks;
    readonly IncrementalHash memory = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    readonly IncrementalHash references = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

    internal ReplayMemoryDigest(ReadOnlySpan<ulong> ranges)
    {
        if (ranges.Length == 0 || ranges.Length % 4 != 0) throw new InvalidDataException("invalid replay stack map");
        stacks = new Stack[ranges.Length / 4];
        for (int i = 0; i < stacks.Length; ++i)
        {
            ulong low = ranges[4 * i], committed = ranges[4 * i + 1], top = ranges[4 * i + 2], anchor = ranges[4 * i + 3];
            if (low == 0 || low > committed || committed > anchor || anchor >= top || top - low > 1 << 20)
                throw new InvalidDataException("invalid replay stack bounds");
            stacks[i] = new(low, committed, top, anchor, (uint)(i + 1));
        }
        Array.Sort(stacks, (left, right) => left.Allocation.CompareTo(right.Allocation));
        for (int i = 1; i < stacks.Length; ++i)
            if (stacks[i - 1].Top > stacks[i].Allocation) throw new InvalidDataException("overlapping replay stack ranges");
    }

    Stack Find(ulong candidate)
    {
        int lo = 0, hi = stacks.Length - 1;
        while (lo <= hi)
        {
            int middle = lo + (hi - lo) / 2;
            Stack stack = stacks[middle];
            if (candidate < stack.Allocation) hi = middle - 1;
            else if (candidate >= stack.Top) lo = middle + 1;
            else return stack;
        }
        return default;
    }

    internal void Append(ulong offset, Span<byte> chunk)
    {
        if ((offset & 7) != 0 || (chunk.Length & 7) != 0 || !BitConverter.IsLittleEndian)
            throw new InvalidDataException("invalid replay RAM digest alignment");
        var words = MemoryMarshal.Cast<byte, ulong>(chunk);
        ulong min = stacks[0].Allocation, max = stacks[^1].Top;
        Span<byte> reference = stackalloc byte[24];
        for (int i = 0; i < words.Length; ++i)
        {
            ulong candidate = words[i];
            if (candidate < min || candidate >= max) continue;
            var stack = Find(candidate);
            if (stack.Id == 0 || candidate < stack.Committed) continue;
            // Actual stack addresses are relative to the Fiber entry return
            // slot. Uncommitted reservations can overlap unrelated RAM data.
            BinaryPrimitives.WriteUInt64LittleEndian(reference, offset + (uint)i * 8UL);
            BinaryPrimitives.WriteUInt32LittleEndian(reference[8..], stack.Id);
            BinaryPrimitives.WriteUInt32LittleEndian(reference[12..], 0);
            BinaryPrimitives.WriteUInt64LittleEndian(reference[16..], unchecked(candidate - stack.Anchor));
            references.AppendData(reference);
            words[i] = 0;
        }
        memory.AppendData(chunk);
    }

    internal void Finish(Span<byte> result)
    {
        Span<byte> digests = stackalloc byte[2 * ReplayWire.HashBytes];
        memory.GetHashAndReset(digests[..ReplayWire.HashBytes]);
        references.GetHashAndReset(digests[ReplayWire.HashBytes..]);
        SHA256.HashData(digests, result);
    }

    public void Dispose()
    {
        memory.Dispose();
        references.Dispose();
    }
}
