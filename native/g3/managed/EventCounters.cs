// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Devices;

// Attach to the existing block/Ethernet completion boundary, not syscalls,
// requested byte counts, or JSON stats. New object per activation.
internal sealed class EventCounters
{
    long written, received, transmitted;
    static void Add(ref long field, int bytes)
    {
        if (bytes <= 0) return;
        long old, next;
        do
        {
            old = Volatile.Read(ref field);
            if (old < 0) return;
            next = old > long.MaxValue - bytes ? -1 : old + bytes;
        } while (Interlocked.CompareExchange(ref field, next, old) != old);
    }
    internal int Metrics { get; private set; }
    internal Action<int> Disk() { Metrics |= EventBudgets.Disk; return bytes => Add(ref written, bytes); }
    internal Action<int> Receive() { Metrics |= EventBudgets.Rx; return bytes => Add(ref received, bytes); }
    internal Action<int> Transmit() { Metrics |= EventBudgets.Tx; return bytes => Add(ref transmitted, bytes); }
    ulong? Read(ref long slot, int bit) => (Metrics & bit) != 0 && Volatile.Read(ref slot) is long v && v >= 0 ? (ulong)v : null;
    internal ulong?[] Sample() => [null, null, null, Read(ref written, EventBudgets.Disk), Read(ref received, EventBudgets.Rx), Read(ref transmitted, EventBudgets.Tx)];
}
