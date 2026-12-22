// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Wayland;

// Targeted regression for the three g7-drop increments that live in the protocol layer:
// text-input v3 IME wiring, precision-touchpad axis wiring and the epoch-bound drop permit.
static class FeatureTests
{
    static void Check(bool ok, string reason) { if (!ok) throw new InvalidOperationException(reason); }

    internal static async Task Run()
    {
        await TextInputCases();
        await TouchpadCases();
        await DropPermitCases();
        Console.WriteLine("PASS G7 features: text-input v3 enter/commit/done, touchpad finger axis + axis_stop, epoch-bound drop permit");
    }

    internal sealed class Fixture : IDisposable
    {
        internal WaylandEndpoint Endpoint = null!;
        internal Guid Auth;
        internal WaylandResourcePort Resource = null!;
        internal WaylandDisplay Display = null!;
        internal WaylandWindow Window = null!;
        internal ProtocolTests.Guest Guest = null!;
        public void Dispose() => Endpoint.Dispose();
    }

    internal static async Task<Fixture> Setup(bool textInput)
    {
        var fx = new Fixture();
        string instance = new('1', 32), run = new('2', 32);
        fx.Auth = Guid.NewGuid();
        fx.Endpoint = new WaylandEndpoint(instance, run, fx.Auth);
        fx.Resource = new WaylandResourcePort(fx.Endpoint, fx.Auth);
        fx.Display = fx.Endpoint.Attach(allowTextClipboard: false, allowTextInput: textInput);
        fx.Guest = new ProtocolTests.Guest(fx.Resource, stream: 2);
        fx.Guest.Open(1 | (textInput ? 4u : 0u), expectedFeatures: textInput ? 5u : 1u);
        fx.Guest.Request(RequestKind.OpenClient, 1);
        fx.Guest.Native(1, 1, 1, w => w.U32(2)); // get_registry
        fx.Guest.Bind(1, "wl_compositor", 4, 3);
        fx.Guest.Bind(3, "wl_shm", 1, 4);
        fx.Guest.Bind(6, "xdg_wm_base", 3, 5);
        fx.Guest.Bind(5, "wl_seat", 7, 6);
        fx.Guest.Native(6, 1, 1, w => w.U32(8)); // keyboard
        fx.Guest.Native(6, 0, 1, w => w.U32(9)); // pointer
        fx.Guest.Native(3, 0, 1, w => w.U32(10)); // surface
        fx.Guest.Native(5, 2, 1, w => { w.U32(11); w.U32(10); });
        fx.Guest.Native(11, 1, 1, w => w.U32(12)); // toplevel
        fx.Guest.Native(12, 2, 1, w => w.String("fixture window"));
        fx.Guest.Native(10, 6, 1);
        var config = await fx.Guest.Until(e => e.Native(1, 11, 0));
        fx.Guest.Native(11, 4, 1, w => w.U32(config.U32(16))); // ack_configure
        fx.Guest.Native(4, 0, 1, w => { w.U32(20); w.U32(4096); }, FdKind.ShmPool, 1);
        fx.Guest.Native(20, 0, 1, w => { w.U32(21); w.U32(4); w.U32(2); w.U32(2); w.U32(12); w.U32(1); });
        fx.Guest.Native(10, 1, 1, w => { w.U32(21); w.U32(0); w.U32(0); });
        fx.Guest.Native(10, 6, 1);
        var pixels = await fx.Guest.Until(e => e.Client == 1 && e.Kind == EventKind.ReadPixels);
        fx.Guest.Request(RequestKind.PixelData, 1, w =>
        {
            w.U32(pixels.U32(0)); w.U16(0); w.U16(0); w.U32(24); w.Bytes(new byte[24]);
        });
        await fx.Guest.Until(e => e.Native(1, 21, 0));
        fx.Window = fx.Display.Windows.Single();
        return fx;
    }

    static async Task TextInputCases()
    {
        using var fx = await Setup(textInput: true);
        fx.Guest.Bind(8, "zwp_text_input_manager_v3", 1, 15);
        fx.Guest.Native(15, 1, 1, w => { w.U32(16); w.U32(6); }); // get_text_input(16, seat 6)
        Check(fx.Window.Focus(true), "explicit focus");
        var enter = await fx.Guest.Until(e => e.Native(1, 16, 0));
        Check(enter.U32(16) == 10, "text input enter names the focused surface");
        Check(!fx.Window.TextInputEnabled, "enter alone does not enable text input");
        fx.Guest.Native(16, 1, 1); // enable
        fx.Guest.Native(16, 7, 1); // commit
        var done = await fx.Guest.Until(e => e.Native(1, 16, 5));
        Check(done.U32(16) != 0, "commit answers done with the seat enter serial");
        await Wait(() => fx.Window.TextInputEnabled);
        Check(fx.Window.HasTextInput && fx.Window.CommitText("你好"), "explicit host IME commit is queued");
        var preedit = await fx.Guest.Until(e => e.Native(1, 16, 2));
        Check(preedit.U32(16) == 0, "commit clears any preedit first");
        var commit = await fx.Guest.Until(e => e.Native(1, 16, 3));
        Check(commit.U32(16) == 7 && commit.Payload.AsSpan(20, 6).SequenceEqual("你好"u8),
            "commit_string carries the exact UTF-8 IME text");
        Check((await fx.Guest.Until(e => e.Native(1, 16, 5))).U32(16) != 0, "commit is serialized by done");
        Check(fx.Window.PreeditText("ni"), "host preedit is queued");
        var composing = await fx.Guest.Until(e => e.Native(1, 16, 2));
        Check(composing.U32(16) == 3 && composing.Payload.AsSpan(20, 2).SequenceEqual("ni"u8) &&
            composing.U32(24) == 2 && composing.U32(28) == 2, "preedit_string(text, cursor_begin, cursor_end)");
        await fx.Guest.Until(e => e.Native(1, 16, 5));
        Check(fx.Window.PreeditText(null), "preedit cancellation is queued");
        Check((await fx.Guest.Until(e => e.Native(1, 16, 2))).U32(16) == 0, "explicit preedit_string(null) clears composition");
        await fx.Guest.Until(e => e.Native(1, 16, 5));
        fx.Guest.Native(16, 2, 1); // disable
        fx.Guest.Native(16, 7, 1); // commit
        await fx.Guest.Until(e => e.Native(1, 16, 5));
        await Wait(() => !fx.Window.TextInputEnabled);
        Check(!fx.Window.CommitText("x"), "disabled guest text input refuses host commits");
        Check(fx.Window.Focus(false), "focus drop");
        var leave = await fx.Guest.Until(e => e.Native(1, 16, 1));
        Check(leave.U32(16) == 10, "leave names the surface that lost focus");

        // Without the negotiated feature the global is not advertised and binding it is a client error.
        using var plain = await Setup(textInput: false);
        Check(!plain.Window.HasTextInput && !plain.Window.CommitText("x"), "unnegotiated display never claims IME");
        plain.Guest.Bind(8, "zwp_text_input_manager_v3", 1, 15);
        var closed = await plain.Guest.Until(e => e.Kind == EventKind.ClientClosed);
        Check(closed.U16(0) == (ushort)Status.BadState, "unadvertised text input manager cannot be bound");
    }

    static async Task TouchpadCases()
    {
        using var fx = await Setup(textInput: false);
        Check(fx.Window.Focus(true), "explicit focus");
        Check(fx.Window.Pointer(1, 1), "pointer position queued");
        await fx.Guest.Until(e => e.Native(1, 9, 0));
        Check(fx.Window.Scroll(0, -1), "wheel scroll queued");
        Check((await fx.Guest.Until(e => e.Native(1, 9, 6))).U32(16) == 0, "wheel axis_source");
        var axis = await fx.Guest.Until(e => e.Native(1, 9, 4));
        Check(axis.U32(20) == 0 && unchecked((int)axis.U32(24)) == -3840, "wheel axis fixed value");
        var discrete = await fx.Guest.Until(e => e.Native(1, 9, 8));
        Check(discrete.U32(16) == 0 && unchecked((int)discrete.U32(20)) == -1, "wheel discrete follows its axis event");
        Check(fx.Window.ScrollFinger(0, -0.25), "finger scroll queued");
        Check((await fx.Guest.Until(e => e.Native(1, 9, 6))).U32(16) == 1, "touchpad axis_source is finger");
        var finger = await fx.Guest.Until(e => e.Native(1, 9, 4));
        Check(finger.U32(20) == 0 && unchecked((int)finger.U32(24)) == -960, "fractional finger axis stays high resolution");
        Check(fx.Window.ScrollStop(), "axis stop queued");
        Check((await fx.Guest.Until(e => e.Native(1, 9, 7))).U32(20) == 0, "axis_stop names the finger axis");
        Check(!fx.Guest.Seen.Any(e => e.Native(1, 9, 8)), "finger scroll never emits axis_discrete");
    }

    static async Task DropPermitCases()
    {
        using var fx = await Setup(textInput: false);
        Check(!fx.Window.TryDropPermit(out _), "unfocused window yields no drop permit");
        Check(fx.Window.Focus(true), "explicit focus");
        await fx.Guest.Until(e => e.Native(1, 8, 1));
        Check(fx.Window.TryDropPermit(out var permit), "focused window yields a drop permit");
        Check(permit.InstanceId == fx.Endpoint.InstanceId && permit.RunId == fx.Endpoint.RunId &&
            permit.Epoch == fx.Guest.Epoch && permit.IsValid, "drop permit binds instance, run and relay epoch");
        fx.Endpoint.SetParked(true);
        Check(!fx.Window.TryDropPermit(out _), "parked display cannot authorize a drop");
        fx.Endpoint.SetParked(false);
        await fx.Guest.Until(e => e.Native(1, 8, 2));
        Check(!fx.Window.TryDropPermit(out _), "resume clears focus and any drop permit");
        Check(fx.Window.Focus(true), "focus again");
        await fx.Guest.Until(e => e.Native(1, 8, 1));
        Check(fx.Window.TryDropPermit(out var again) && again.Epoch == permit.Epoch, "same lease epoch authorizes again");
        fx.Endpoint.Revoke();
        Check(!fx.Window.TryDropPermit(out _), "revoked lease cannot authorize a drop");
        using var next = fx.Endpoint.Attach();
        var fresh = new ProtocolTests.Guest(new WaylandResourcePort(fx.Endpoint, fx.Auth), stream: 4);
        fresh.Open(1, expectedFeatures: 1);
        Check(fresh.Epoch > fx.Guest.Epoch && next.Windows.Count == 0, "replacement lease uses a fresh epoch with no windows");
        Check(!fx.Window.TryDropPermit(out _), "old window never regains a drop permit");
    }

    static async Task Wait(Func<bool> condition)
    {
        long deadline = Environment.TickCount64 + 2000;
        while (!condition())
        {
            Check(Environment.TickCount64 < deadline, "asynchronous host state did not converge");
            await Task.Delay(5);
        }
    }
}
