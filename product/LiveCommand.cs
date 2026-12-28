// SPDX-License-Identifier: GPL-2.0-or-later
// `chrix live exec|cancel`: run a structured guest program through the existing control RPC
// (GuestProgram.Pack -> Workspace.Call -> GuestProgram.Split) with a current-user-only cancel
// pipe bound to the environment instance id and the caller's --id. The exec side listens on the
// pipe while the call is in flight; `cancel` connects to the same pipe, which cancels the
// CancellationToken passed to Workspace.Call. The broker then drops the active control item and
// the guest agent's next op-7 query answers "gone", so the agent kills the whole process group.
// No host program is ever executed and argv is never joined into a shell string.
using System.Globalization;
using System.IO.Pipes;
using System.Text.Json;

namespace Chrix.Product;

internal static class LiveCommand
{
    const int InputLimit = 49152, MaxIdLength = 64;

    internal static int Run(string[] a)
    {
        if (a.Length < 2) throw new ArgumentException("usage: chrix live exec ENV --id ID [--cwd PATH] [--stdin] [--timeout SECONDS] -- /PROGRAM [ARG ...] | chrix live cancel ENV --id ID");
        string env = a[1];
        return a[0] switch
        {
            "exec" => Exec(a, env),
            "cancel" => Cancel(a, env),
            _ => throw new ArgumentException("unknown live action: use exec or cancel"),
        };
    }

    static string IdToken(string? id)
    {
        if (string.IsNullOrEmpty(id) || id.Length > MaxIdLength || !char.IsAsciiLetterOrDigit(id[0]))
            throw new ArgumentException("live --id must be 1..64 characters starting with a letter or digit");
        foreach (char c in id)
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.'))
                throw new ArgumentException("live --id may contain only letters, digits, '-', '_' and '.'");
        return id;
    }

    // Current-user-only pipe name bound to the environment instance id and the caller's live id.
    static string PipeName(string envInstanceId, string id) => "chrix-live-" + envInstanceId + "-" + id;

    static int Exec(string[] a, string env)
    {
        string? id = null, cwd = "/";
        int seconds = 120;
        bool stdin = false;
        int i = 2;
        while (i < a.Length && a[i] != "--")
        {
            switch (a[i++])
            {
                case "--id" when i < a.Length: id = a[i++]; break;
                case "--cwd" when i < a.Length: cwd = a[i++]; break;
                case "--timeout" when i < a.Length:
                    if (!int.TryParse(a[i++], NumberStyles.None, CultureInfo.InvariantCulture, out seconds))
                        throw new ArgumentException("live --timeout must be an integer number of seconds");
                    break;
                case "--stdin": stdin = true; break;
                default: throw new ArgumentException("unknown or incomplete live exec option; use -- before the program");
            }
        }
        if (i >= a.Length - 1) throw new ArgumentException("live exec requires -- /absolute/guest/program");
        if (id == null) throw new ArgumentException("live exec requires --id ID");
        if (seconds is < 1 or > 120) throw new ArgumentException("live exec timeout 1..120 seconds");
        string token = IdToken(id);
        string program = a[++i];
        string[] args = a[(i + 1)..];
        byte[] input = [];
        if (stdin)
        {
            using var source = Console.OpenStandardInput();
            var buf = new byte[InputLimit + 1];
            int n = source.ReadAtLeast(buf, buf.Length, throwOnEndOfStream: false);
            if (n > InputLimit) throw new ArgumentException("guest stdin limit is 48 KiB");
            input = buf[..n];
        }
        var inst = Workspace.Get(env);
        var op = GuestProgram.Pack(program, args, cwd, input, seconds);
        string pipe = PipeName(inst.Id, token);
        NamedPipeServerStream server;
        try
        {
            server = EnginePipe.Create(pipe, 1, message: false, first: true);
        }
        catch (IOException)
        {
            throw new IOException($"live exec id '{token}' is already running in environment '{inst.Name}'");
        }
        using (server)
        using (var cancelCts = new CancellationTokenSource())
        {
            var listener = Task.Run(async () =>
            {
                try
                {
                    await server.WaitForConnectionAsync(cancelCts.Token).ConfigureAwait(false);
                    try { cancelCts.Cancel(); } catch (ObjectDisposedException) { }
                }
                catch (Exception e) when (e is OperationCanceledException or IOException or ObjectDisposedException or UnauthorizedAccessException) { }
            });
            try
            {
                Outcome r;
                try
                {
                    r = Workspace.Call(inst.Name, op, cancelCts.Token, inst.Id);
                }
                catch (OperationCanceledException)
                {
                    Console.Error.WriteLine("chrix live: cancelled");
                    return 130;
                }
                var parts = GuestProgram.Split(r);
                Console.OpenStandardOutput().Write(parts.Out);
                Console.OpenStandardError().Write(parts.Err);
                return r.Exit;
            }
            finally
            {
                try { cancelCts.Cancel(); } catch (ObjectDisposedException) { }
                try { server.Dispose(); } catch (IOException) { }
                try { listener.Wait(1000); } catch (AggregateException) { }
            }
        }
    }

    static int Cancel(string[] a, string env)
    {
        string? id = null;
        for (int i = 2; i < a.Length; i++)
        {
            if (a[i] == "--id" && i + 1 < a.Length) id = a[++i];
            else throw new ArgumentException("live cancel accepts only --id ID");
        }
        if (id == null) throw new ArgumentException("live cancel requires --id ID");
        string token = IdToken(id);
        var inst = Workspace.Get(env);
        string pipe = PipeName(inst.Id, token);
        try
        {
            using var client = new NamedPipeClientStream(".", pipe, PipeDirection.Out, Chrix.Sdk.LocalPipePeer.Options, System.Security.Principal.TokenImpersonationLevel.Identification);
            client.Connect(2000);
            Chrix.Sdk.LocalPipePeer.Verify(client);
            try { client.WriteByte(1); client.Flush(); } catch (IOException) { }
        }
        catch (TimeoutException)
        {
            Console.Error.WriteLine($"chrix live: no live exec '{token}' in environment '{inst.Name}'");
            return 2;
        }
        catch (IOException)
        {
            Console.Error.WriteLine($"chrix live: live exec '{token}' did not accept a cancel");
            return 2;
        }
        Console.WriteLine(JsonSerializer.Serialize(new { cancelled = true, environment = inst.Name, id = token }));
        return 0;
    }
}
