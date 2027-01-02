// SPDX-License-Identifier: GPL-2.0-or-later
// Umbrella header for the Chrix WHP virtio device stack.
//
// Integration surface for the VMM / Linux direct-boot path:
//   GuestMemory  - checked guest RAM contract (implement over WHP GPA memory)
//   Dma          - checked GPA accessor; every host write fires Dma.OnWrite
//   VirtioMmioDevice / VirtioMmioBus - MMIO window + GSI interrupt routing
//   VirtioBlockDevice, VirtioVsockDevice, VirtioNetDevice - concrete devices
#pragma once

#include "gpa.h"
#include "virtio_ring.h"
#include "virtio_mmio.h"
#include "virtio_blk.h"
#include "virtio_vsock.h"
#include "virtio_net.h"
#include "virtio_bus.h"
#include "device_set.h"
