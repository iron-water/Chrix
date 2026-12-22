// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Devices;

internal static class DeviceAccounting
{
    // Only the activation that owns the device queues can register byte sources.
    internal static int Attach(this EventCounters counters, IEnumerable<Virtio?> devices)
    {
        foreach (var device in devices)
        {
            if (device is BlockDevice block && !block.Store.ReadOnly)
                block.WriteCompleted = counters.Disk();
            else if (device is EthernetDevice ethernet)
            {
                ethernet.RxDelivered = counters.Receive();
                ethernet.TxAccepted = counters.Transmit();
            }
        }
        return counters.Metrics;
    }
}
