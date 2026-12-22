# Chrix management UI (P5)

status: current · 2026-12-21 · standalone and shared UI; real G7 integration pending

`Chrix.Ui` is a .NET 11 / Avalonia 12.1.3 library. Both the standalone tray app and a FuFuCode workspace page host the same `ChrixManagementView`. It owns only transient selections, form drafts, connections and visual content. Machine state comes from the SDK's negotiated Machine API. Event notifications trigger bounded invalidation; initial reads, reconnects and periodic reads reconcile against the daemon rather than reconstructing state from events. No machine record, secret, terminal transcript or event journal is persisted by the UI.

| Page | What it does |
| --- | --- |
| Machines | Scoped list, creation wizard, start/stop/delete; destructive deletion needs confirmation. |
| Images | Catalog by guest architecture; a selected catalog identifier feeds the wizard. |
| Terminal | Guest `pty.open` over paired raw streams and an owned control connection; explicit shell open, input, resize, hangup. No host shell. |
| Snapshots & branches | Named checkpoint, explicit cold/live fork, restore, drop and switch through the visible branch tree; no implicit downgrade or adoption by name. |
| Statistics | Current machine/task API counters and retained execution/budget outcomes. The workspace view does not attribute history to an unverified run. No synthesized engine-tier counters. |
| Docker engine / Docker isolated | Separate daemon endpoint and bounded container inventories; no Docker context or environment mutation. |
| Settings | Stopped-machine configuration, advertised capabilities, bound grant summaries, and optional kernel capture controls. The extension additionally displays host-projected lock metadata. It does not mint grants or edit lock files. |
| Linux apps | Capability/status, explicit display preferences, an authorized P6 presentation slot. Without a P6 presenter it never claims to render guest applications. |

The built-in terminal is a bounded plain-text VT screen with basic cursor/erase handling, not full xterm emulation, scrollback, OSC, or clipboard transport. Inventory reads cap this view at four 64-item pages and show when more records exist. Missing capabilities disable relevant actions; network/transport failures do not replay mutations.

## Desktop

Build `ui/Chrix.Desktop/Chrix.Desktop.csproj` with the repository SDK. Supply a trusted `chrix.exe` next to the built desktop executable or pass `--chrix-exe C:\absolute\path\chrix.exe`. No PATH search, elevation, installer or Windows startup modification is performed. Closing the window hides it to the tray and releases the page's connections. Quit exits Desktop, not a separately running daemon.

- Default: connect/open the app; start chrixd only if the local pipe is absent. `--idle-seconds N` selects the timeout for a daemon started by this app (default 120).
- `--tray --resident`: open in the tray and request a resident daemon when the endpoint is absent. `--resident` and `--idle-seconds` are mutually exclusive. An existing daemon is never replaced or reconfigured.
- `--pipe NAME` selects an isolated local pipe; `--no-autostart` connects only. The normal default pipe is resolved by `MachineClient`, including its `CHRIX_HOME` rule. A busy pipe, failed handshake or denied operation does not trigger a replacement.

## FuFuCode host API (adapter belongs in `ext/chrix`, not here)

The current host's `src/FuFuCode.App.ExtensionUi/IWorkspacePage.cs` exposes `View`, `Show`, `Hide`, `SetProject`, `SetOccluded` and `Dispose`. On its UI thread, create `new ChrixManagementView(ChrixUiHostOptions.Workspace(connect, policy, presenter))` and expose it as `View`. Supply a **fresh, owned** `MachineClient` from the same selected daemon each time `connect` is called; use a non-launching connector for the extension. Map `Show/Hide` to `SetActive(true/false)` and `SetOccluded` to `SetPresentationOccluded`. Call `Dispose()` on unload. For `SetProject`, resolve the current trusted workspace projection/instance records in the host, then call `SetWorkspaceMachines(IEnumerable<ChrixMachineIdentity>)`. Pass an empty set when no verified binding exists; do not derive identity from the workspace path, display name or event. The list starts scoped; “Show all machines” explicitly broadens the view, not authorization. Reset the scope when a project becomes mock/unready; tests should inject a fake connector instead of connecting to user data.

Implement `IChrixWorkspacePolicy` from `Hosting.cs`: `ReadLocksAsync` supplies non-sensitive projected lock states; `AuthorizeAsync` computes the full effective diff against the active host target and returns a synchronous commit guard from existing governance. `ChrixUiMutation` supplies the exact method, immutable camelCase arguments and pinned source tuple. Include implicit resource defaults, inherited capabilities/grants, and any child admission in that decision. Do not translate approval mode into an authorization. The view checks its current context after awaiting the host and calls the guard immediately before dispatching the same request to the SDK. There is no direct UI fallback around a refusal. Without the policy the workspace view is read-only. Standalone is a distinct trusted operator path, still subject to the daemon's own grants/admission.

## P6 seam

Implement `IChrixWaylandPresenter.AttachAsync(ChrixMachineIdentity, CancellationToken)` and return `IChrixWaylandAttachment` (`Control View`, `void SetActive(bool)`, `IDisposable`). Integrate via the workspace options or `Chrix.Desktop.ChrixDesktopHost.Run(args, presenter)` from the trusted Desktop entry point. `AttachAsync` runs on the UI thread, must honor cancellation and validate the exact instance **and running incarnation** against the current broker display lease. Return unparented content; P6 arranges its top-level application widgets as tabs/windows inside this seam. `SetActive(false)` must clear focus/input immediately; `true` permits only the compositor's separately authorized, actually focused surface. On page/instance change, hide, stop, renderer loss or dispose, P5 unparents and releases the attachment. Handle reauthorization/new runs in P6; do not retain or replay old frames/input. The seam carries no pipe, native handle, guest memory or new public RPC. Host-side revocation is P6's responsibility even before P5's next status read.

## Sound seam (standalone Desktop only)

IChrixAudioPresenter / IChrixAudioAttachment / ChrixAudioStatus in Hosting.cs are a UI-only seam with no Machine API, transport, capability name or service behind them. Only ChrixUiHostOptions.Standalone(..., audio) accepts one; Chrix.Desktop supplies DesktopAudioPresenter, while ChrixUiHostOptions.Workspace always passes
ull so the FuFuCode host cannot reach the broker's private audio control ops or bypass Fumo capabilities and locks. On the Linux apps page AudioPlayback is the user-initiated playback switch and AudioMicrophone is a second explicit opt-in that starts unchecked, is enabled only while playback is checked, and is cleared whenever playback is turned off. Applying asks the broker to configure and then attaches a lease for the exact selected instance; the lease records its run id and is reclaimed on page switch, selection change, hide/disconnect, machine stop and broker revocation. An attached lease whose host endpoint is missing shows a visible Host audio device unavailable notice instead of pretending to play.

## Isolated verification (Windows x64)

In a merged checkout set `$stage = $root`; for the staged bundle set `$stage` to `.work/product-v1/stage/P5`. The two projects use the real SDK via `ChrixRoot` and the Headless test uses the unmodified `tests/machine-v1/fake_server.py` on a randomly named private pipe. The tests do not run Desktop's tray/launcher or read a real Chrix/FuFuCode session.

```powershell
$root = (Get-Location).Path
$stage = Join-Path $root '.work/product-v1/stage/P5'
$out = Join-Path $stage 'tests/ui/.p5-build'
& "$root/.dotnet/dotnet.exe" build "$stage/ui/Chrix.Desktop/Chrix.Desktop.csproj" -c Release --artifacts-path $out "-p:ChrixRoot=$root"
& "$root/.dotnet/dotnet.exe" build "$stage/tests/ui/Chrix.Ui.Tests.csproj" -c Release --artifacts-path $out "-p:ChrixRoot=$root"
& "$root/.dotnet/dotnet.exe" "$out/bin/Chrix.Ui.Tests/release/Chrix.Ui.Tests.dll" $root $out
```

The isolated test covers both host modes against one fake, workspace identity/replacement, denied and permitted commits, concurrent reads without reverting unrelated settings, create → PTY → checkpoint → fork → branch switch, the remaining navigation/data views, synthetic P6 lease cleanup, and missing capabilities. Fake counters, shell jobs, display status and Docker views are contract fixtures, not evidence of a real guest or renderer. Real tray behavior, the actual FuFuCode wrapper and real guest/P6 paths are G7 integration checks.
