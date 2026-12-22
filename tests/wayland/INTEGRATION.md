# G7 Wayland production wiring

status: current · 2026-12-22 · Guest and host integration checks

## Wiring

| Component | Production entry point |
| --- | --- |
| Daemon | `product/Daemon/Router.cs` routes `wayland.status` and `wayland.configure`. `Catalog.cs` reads the current broker's negotiated features. A stopped machine's preferences are written under the machine lease. A running machine applies them through its broker. The asset manifest's `WaylandRelay` field controls capability discovery. |
| Broker | `product/Workspace.cs` gives a compatible boot slot a fresh display resource session. `Broker.cs` binds it to the worker and installs its callbacks in `Control.cs`. `WaylandRuntime.cs` scopes the current-user presentation lease to one worker generation, with separate display and clipboard choices. Revoke or detach clears queued work and ends the private pipe. |
| Worker | `native/g3/managed/WaylandResource.cs` owns CHRX op **25** and availability byte **24**. `Rpc.cs` dispatches off/size as the device stream and command. `Vsock.cs` owns CID 2 port **4044**, length framing, credit-based reply segmentation, close/reset and bounded liveness checks. The broker queue and presentation task keep renderer I/O out of resource dispatch. |
| Desktop and workspace | `ui/Chrix.Desktop/Program.cs` composes the production `WaylandPresentationPresenter` with `ChrixManagementView`. `WaylandWorkspaceHost.cs` exposes that same view and presenter to the workspace page with the host display-policy callback, bindings, and lifecycle methods. This is the entry point for the separate FuFuCode extension. |
| Input and text | `GuestSurface.cs` maps the focused surface's pointer, wheel and evdev events. `Presenter.cs` gates both clipboard directions on an explicit Copy/Paste action and current focus. The Linux relay writes validated host text to the receiving pipe atomically. This implementation caps each paste at 4096 UTF-8 bytes. `g7-drop` adds the `zwp_text_input_v3` wiring (feature bit 4, `TextInput.cs`) and precision-touchpad finger axis events (`Seat.cs`). |
| Drop (g7-drop) | `GuestSurface.cs` accepts Avalonia file drops only for the focused, active window of the lease. `WaylandWindow.TryDropPermit` binds the permit to the machine instance, run and relay epoch. `WaylandPresentationPresenter.cs` forwards the request to the broker control pipe (`wayland-drop`); `product/WaylandDrop.cs` re-reads the approved share registry and live 9P anchor, copies only leaf names into `<share>/drop/` and returns guest-visible paths only. |
| Guest startup and X11 | `tools/chrix-ubuntu-amd64.py` and `tools/chrix-arm64-assets.py` package the static relay, unit and opt-in `wayland-xterm` script. `ubuntu-boot.c` and the ARM64 init path stage them for `chrix.wayland=1`. The systemd unit or `distro-init.c` supervises the relay under the guest root login, using `/run/chrix-wayland` mode `0700` and a user-owned socket mode `0600`. Guest root workloads can use `XDG_RUNTIME_DIR=/run/chrix-wayland WAYLAND_DISPLAY=chrix-wayland-0`. |
| Checkpoint and restore | `HotMachineStore.cs` acknowledges a display pause before exposing capture to the worker and resumes after capture or abort. The parent keeps its transport and clears focus. The restore worker issues a virtio transport-reset, and child registration starts with display and clipboard disabled. A newly authorized relay opens a fresh epoch. The opt-in `wayland-xterm --restart-on-relay-loss` supervisor can relaunch that predefined guest workload. |

The worker admits 4044 connections only while a display presenter is attached. The renderer uses one current-user named pipe per lease. CWLD epochs from replacement presenters occupy distinct ranges within the worker generation. Guest UID and CID do not authorize host clipboard access. Both architectures use the software `wl_shm` copy path. CHRX op 26 is assigned to G5 and op 27 to G8.

The op 25 header uses `off` for the device stream ID and `size` for the command. `Open=1` reserves a flow, `Frame=2` enqueues an unprefixed CWLD request, `Close=3` retires the flow, `IsOpen=4` checks liveness, and `ReadReply=5` obtains the action byte and unprefixed reply when ready. The worker adds the one guest-visible length prefix. The availability vector accepts the previous 24-byte form and trailing capabilities reserved by the other owners.

## Verification in G7

Builds used .NET SDK `11.0.101` in Release with separate `--artifacts-path` directories beneath `tests/g7/.artifacts`. Linux tests ran on the local WSL Linux user space. The logs below are local artifacts.

| Check | Evidence and scope |
| --- | --- |
| Release builds | `product/Chrix.csproj`, `native/g3/managed/Chrix.Worker.csproj`, `ui/Chrix.Desktop/Chrix.Desktop.csproj` and the Wayland test projects. See `product.log`, `worker.log`, `desktop.log` and `presenter.log`. `docs.log` contains both repository documentation checks. |
| Machine RPC and 4044 | `BrokerTests.cs` uses the shipping Machine RPC handler, the SDK, named pipes, `ResourceSession`, and `VsockDevice` with test DMA rings. It checks stopped and running preferences, negotiated features, 4040 coexistence, fragmentation, park/resume, both half-closes, revoke and reconnect, stale epochs, and virtio transport-reset. The fixture uses a temporary machine record and an emulated guest driver. |
| Headless | `PresenterTests.cs` uses Avalonia Headless/Skia to inspect actual software pixels, tab content, focused keyboard and pointer events, scrolling, and both directions of the Headless UTF-8 clipboard. The fixture sends CWLD messages through the compositor endpoint. |
| Linux relay | `relay-tests.c` exercises Linux `SCM_RIGHTS`, partial I/O, sealed keymaps, shm reads/truncation, and all-or-nothing clipboard writes. The production relay loop also serves two real AF_UNIX clients with overlapping Wayland IDs, clears their sockets and FDs on host EOF, and accepts a new hello. The host-side peer in this fixture uses a Unix socket pair. See `linux.log`. |
| Wire and packaging | Frozen v1 vectors cover 25 frames, 15 invalid frames, 3 streams, 7 traces and 11 buffers. Zig `0.16.0` produced static x86-64 and AArch64 relay ELFs and compiled the two guest supervisors. The XWayland script passed `sh -n`. See `linux.log`. |

## Guest acceptance and limits

The amd64 `--real-guest all` run uses the production relay, real guest file descriptors and an Avalonia Headless host. It checks pixel changes, focused input, two-way text transfer, restore and fork, foot, GTK3, XWayland with xterm and a Firefox content process with seccomp mode 2. The restored child needs fresh display approval. The probe reconnects and the opt-in xterm supervisor relaunches its workload. Other programs need their own reconnect support or a new launch.

A checkpoint may take longer than the relay’s five-second active deadline. Linux reports cumulative time in the native checkpoint barrier through the read-only `/sys/kernel/chrix_snapshot_ns` counter. The relay rechecks its original deadline on poll expiry and keeps partial byte offsets. Older kernels use the unadjusted monotonic clock. `relay-tests.c` covers interrupted transfers and a peer that remains silent after resume. `RealGuest.cs` verifies the original window and both parent process IDs before and after restoring a child.

The [audio bridge](../../api/audio-v1/) has separate PulseAudio and PipeWire-Pulse runs with real WASAPI silence. The [GPU check](../g7/virgl-live/) uses an explicitly authorized Mesa virgl context for a BGRA8 clear and readback. The Wayland software path still transfers bounded pixel copies. Physical IME and touchpad input, Windows clipboard integration, display scaling and ARM64 GUI applications are outside this automated guest run.
