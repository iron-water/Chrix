// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
namespace Chrix.Product;

internal static class GuestTerminal
{
    internal const int MaxPtySlots = 8; // Matches PTY_SLOTS in native/g3/guest/terminal.h
    internal const int LegacyMaxWrite = 4096;
    internal const int MaxWrite = 16384;
    internal const int MaxRead = 131060; // 128 KiB - 12-byte status header
    const int MaxInputRingBytes = 256 * 1024;
    const int StdoutWriteChunk = 32768;

    const int StdInputHandle = -10;
    const int StdOutputHandle = -11;
    const uint CpUtf8 = 65001;

    const uint EnableProcessedInput = 0x0001;
    const uint EnableLineInput = 0x0002;
    const uint EnableEchoInput = 0x0004;
    const uint EnableWindowInput = 0x0008;
    const uint EnableMouseInput = 0x0010;
    const uint EnableInsertMode = 0x0020;
    const uint EnableQuickEditMode = 0x0040;
    const uint EnableExtendedFlags = 0x0080;
    const uint EnableVirtualTerminalInput = 0x0200;

    const uint EnableProcessedOutput = 0x0001;
    const uint EnableVirtualTerminalProcessing = 0x0004;
    const uint DisableNewlineAutoReturn = 0x0008;

    [StructLayout(LayoutKind.Sequential)]
    struct Coord { internal short X, Y; }

    [StructLayout(LayoutKind.Sequential)]
    struct SmallRect { internal short Left, Top, Right, Bottom; }

    [StructLayout(LayoutKind.Sequential)]
    struct ConsoleScreenBufferInfo
    {
        internal Coord Size, CursorPosition;
        internal ushort Attributes;
        internal SmallRect Window;
        internal Coord MaximumWindowSize;
    }

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern nint GetStdHandle(int nStdHandle);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetConsoleMode(nint hConsoleHandle, out uint lpMode);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool SetConsoleMode(nint hConsoleHandle, uint dwMode);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern uint GetConsoleCP();

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool SetConsoleCP(uint wCodePageID);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern uint GetConsoleOutputCP();

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool SetConsoleOutputCP(uint wCodePageID);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetConsoleScreenBufferInfo(nint hConsoleOutput, out ConsoleScreenBufferInfo lpConsoleScreenBufferInfo);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ReadConsoleW(nint hConsoleInput, [Out] char[] lpBuffer, uint nNumberOfCharsToRead, out uint lpNumberOfCharsRead, nint pInputControl);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool CancelIoEx(nint hFile, nint lpOverlapped);

    internal static bool Is(string op)=>op is "pty-open" or "pty-io" or "pty-size" or "pty-close";
    internal static byte Opcode(string op)=>op switch{"pty-open"=>14,"pty-io"=>15,"pty-size"=>16,"pty-close"=>17,_=>throw new InvalidDataException()};
    internal static byte[] Geometry(int w,int h){if(w is <1 or >1024 || h is <1 or >1024)throw new ArgumentException("terminal dimensions 1..1024");byte[] b=new byte[4];BinaryPrimitives.WriteUInt16LittleEndian(b,(ushort)w);BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(2),(ushort)h);return b;}
    internal static void Validate(Operation op,byte[] b){
        if(op.Op=="pty-open"?op.Path!="/bin/bash":op.Path.Length!=32||op.Path.Any(c=>!(c>='0'&&c<='9'||c>='a'&&c<='f')))throw new InvalidDataException("bad terminal handle");
        bool ok=op.Op switch{"pty-open" or "pty-size"=>b.Length==4&&BinaryPrimitives.ReadUInt16LittleEndian(b) is >=1 and <=1024&&BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(2)) is >=1 and <=1024,"pty-io"=>b.Length<=MaxWrite,"pty-close"=>b.Length==0,_=>false};if(!ok)throw new InvalidDataException("invalid terminal request");
    }
    internal static byte[] Rpc(string name,string id,string op,string path,byte[] data,CancellationToken cancel=default,Control.PersistentClient? client=null){Outcome r;if(client!=null){_=Workspace.Get(name,id);r=client.Request(new(op,path,Convert.ToBase64String(data),10),cancel);}else r=Workspace.Call(name,new(op,path,Convert.ToBase64String(data),10),cancel,id);if(r.Exit!=0)throw new IOException($"{op}: guest error {r.Exit}");return Convert.FromBase64String(r.Base64);}
    static byte[] SessionRpc(Control.PersistentClient client,string op,string path,string base64,CancellationToken cancel=default){Outcome r=client.Request(new(op,path,base64,10),cancel);if(r.Exit!=0)throw new IOException($"{op}: guest error {r.Exit}");return Convert.FromBase64String(r.Base64);}
    internal static string Token(byte[] b){if(b.Length!=24)throw new IOException("matching PTY guest agent required");return Convert.ToHexString(b.AsSpan(0,16)).ToLowerInvariant();}
    internal static (string Handle,int MaxWriteBytes) ParseOpen(byte[] b){string handle=Token(b);uint advertised=BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(16,4));int maxW=advertised==0?LegacyMaxWrite:Math.Clamp((int)Math.Min(advertised,(uint)MaxWrite),256,MaxWrite);return (handle,maxW);}
    internal sealed record Batch(int Accepted,int? Exit,byte[] Output);
    internal static Batch Parse(byte[] b,int sent){if(b.Length<12||b.Length>12+MaxRead)throw new IOException("invalid PTY response");int n=BinaryPrimitives.ReadInt32LittleEndian(b),e=BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(4)),c=BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(8));if(n<0||n>sent||e is <0 or >1||(e==0?c!=-1:c is <0 or >255))throw new IOException("invalid PTY status");return new(n,e==1?c:null,b[12..]);}
    internal static object Tool()=>new{name="guest_terminal",description="Open, exchange bytes with, resize or close an owned local Linux PTY. Poll at least once per minute.",inputSchema=new{type="object",properties=new{environment=new{type="string"},action=new{type="string",@enum=new[]{"open","io","resize","close"}},handle=new{type="string"},columns=new{type="integer",minimum=1,maximum=1024},rows=new{type="integer",minimum=1,maximum=1024},inputBase64=new{type="string",maxLength=5464}},required=new[]{"environment","action"},additionalProperties=false}};
    internal static object Dispatch(string name,string id,JsonElement a,CancellationToken cancel,Control.PersistentClient? client=null){
        string action=a.GetProperty("action").GetString()??"";byte[] Size()=>Geometry(a.GetProperty("columns").GetInt32(),a.GetProperty("rows").GetInt32());
        if(action=="open")return new{handle=Token(Rpc(name,id,"pty-open","/bin/bash",Size(),cancel,client))};
        string h=a.GetProperty("handle").GetString()??"";
        if(action=="io"){byte[] data=a.TryGetProperty("inputBase64",out var input)?Convert.FromBase64String(input.GetString()??""):[];if(data.Length>LegacyMaxWrite)throw new ArgumentException("PTY input limit exceeded");var r=Parse(Rpc(name,id,"pty-io",h,data,cancel,client),data.Length);return new{accepted=r.Accepted,exit=r.Exit,outputBase64=Convert.ToBase64String(r.Output)};}
        if(action=="resize"){Rpc(name,id,"pty-size",h,Size(),cancel,client);return new{resized=true};}
        if(action=="close"){Rpc(name,id,"pty-close",h,[],cancel,client);return new{closed=true};}throw new ArgumentException("unknown terminal action");
    }

    internal static byte? ParseDetachKey(string spec)
    {
        if (string.Equals(spec, "none", StringComparison.OrdinalIgnoreCase) || string.Equals(spec, "off", StringComparison.OrdinalIgnoreCase))
            return null;
        if (string.Equals(spec, "ctrl-]", StringComparison.OrdinalIgnoreCase) || string.Equals(spec, "^]", StringComparison.Ordinal))
            return 0x1d;
        if (spec.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && byte.TryParse(spec[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out byte hex) && hex is >= 1 and <= 0x1f)
            return hex;
        throw new ArgumentException("detach-key must be none, ctrl-], or 0x01..0x1f");
    }

    static (int Cols, int Rows) QueryConsoleSize(nint hOut)
    {
        if (GetConsoleScreenBufferInfo(hOut, out var info))
        {
            int c = info.Window.Right - info.Window.Left + 1;
            int r = info.Window.Bottom - info.Window.Top + 1;
            if (c > 0 && r > 0) return (Math.Clamp(c, 1, 1024), Math.Clamp(r, 1, 1024));
        }
        return (Math.Clamp(Console.WindowWidth, 1, 1024), Math.Clamp(Console.WindowHeight, 1, 1024));
    }

    static int TrailingIncompleteUtf8Bytes(ReadOnlySpan<byte> s)
    {
        int n = s.Length;
        if (n == 0) return 0;
        int maxBack = Math.Min(3, n);
        for (int back = 1; back <= maxBack; back++)
        {
            byte b = s[n - back];
            if ((b & 0xC0) == 0x80) continue;
            int expected = b < 0x80 ? 1
                : (b is >= 0xC2 and <= 0xDF) ? 2
                : (b is >= 0xE0 and <= 0xEF) ? 3
                : (b is >= 0xF0 and <= 0xF4) ? 4
                : 0;
            return (expected > 1 && back < expected) ? back : 0;
        }
        return 0;
    }

    static void WriteStdoutChunked(Stream stdout, byte[] data, int offset, int length, byte[] utf8Tail, ref int utf8TailLen)
    {
        if (length == 0) return;
        byte[] src = data;
        int start = offset, total = length;
        if (utf8TailLen > 0)
        {
            byte[] merged = new byte[utf8TailLen + length];
            Buffer.BlockCopy(utf8Tail, 0, merged, 0, utf8TailLen);
            Buffer.BlockCopy(data, offset, merged, utf8TailLen, length);
            utf8TailLen = 0;
            src = merged;
            start = 0;
            total = merged.Length;
        }
        int hold = TrailingIncompleteUtf8Bytes(src.AsSpan(start, total));
        int writable = total - hold;
        if (hold > 0)
        {
            Buffer.BlockCopy(src, start + writable, utf8Tail, 0, hold);
            utf8TailLen = hold;
        }
        int pos = start, left = writable;
        while (left > 0)
        {
            int take = Math.Min(left, StdoutWriteChunk);
            if (take < left)
            {
                int cutHold = TrailingIncompleteUtf8Bytes(src.AsSpan(pos, take));
                if (cutHold > 0 && take > cutHold) take -= cutHold;
            }
            stdout.Write(src, pos, take);
            pos += take;
            left -= take;
        }
        stdout.Flush();
    }

    static void FlushUtf8Tail(Stream stdout, byte[] utf8Tail, ref int utf8TailLen)
    {
        if (utf8TailLen <= 0) return;
        stdout.Write(utf8Tail, 0, utf8TailLen);
        stdout.Flush();
        utf8TailLen = 0;
    }

    internal static int ConsoleSession(string name, byte? detachByte = null)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("interactive shell requires Windows console");
        if (Console.IsInputRedirected || Console.IsOutputRedirected)
            throw new IOException("shell needs a terminal; for automation use run or the SDK terminal");

        nint hIn = GetStdHandle(StdInputHandle);
        nint hOut = GetStdHandle(StdOutputHandle);
        if (hIn == 0 || hIn == -1 || hOut == 0 || hOut == -1
            || !GetConsoleMode(hIn, out uint origInMode)
            || !GetConsoleMode(hOut, out uint origOutMode))
            throw new IOException("shell needs an interactive Windows console");

        var inst = Workspace.Get(name);
        string id = inst.Id;
        var (w, h) = QueryConsoleSize(hOut);

        using var client = new Control.PersistentClient(Workspace.Pipe(inst));
        var (handle, maxWrite) = ParseOpen(Rpc(name, id, "pty-open", "/bin/bash", Geometry(w, h), client: client));

        uint origCpIn = GetConsoleCP();
        uint origCpOut = GetConsoleOutputCP();
        bool cpInChanged = origCpIn != CpUtf8 && SetConsoleCP(CpUtf8);
        bool cpOutChanged = origCpOut != CpUtf8 && SetConsoleOutputCP(CpUtf8);

        uint rawIn = (origInMode & ~(EnableProcessedInput | EnableLineInput | EnableEchoInput | EnableWindowInput | EnableMouseInput | EnableInsertMode | EnableQuickEditMode))
            | EnableExtendedFlags | EnableVirtualTerminalInput;
        bool inModeChanged = SetConsoleMode(hIn, rawIn);
        if (!inModeChanged)
        {
            uint fallbackIn = (origInMode & ~(EnableProcessedInput | EnableLineInput | EnableEchoInput | EnableWindowInput | EnableMouseInput))
                | EnableVirtualTerminalInput;
            inModeChanged = SetConsoleMode(hIn, fallbackIn);
        }
        if (!inModeChanged)
        {
            if (cpInChanged) SetConsoleCP(origCpIn);
            if (cpOutChanged) SetConsoleOutputCP(origCpOut);
            try { SessionRpc(client, "pty-close", handle, ""); } catch (IOException) { }
            throw new IOException("failed to enable ENABLE_VIRTUAL_TERMINAL_INPUT on Windows console");
        }

        uint rawOut = origOutMode | EnableProcessedOutput | EnableVirtualTerminalProcessing | DisableNewlineAutoReturn;
        bool outModeChanged = SetConsoleMode(hOut, rawOut);
        if (!outModeChanged)
            outModeChanged = SetConsoleMode(hOut, origOutMode | EnableProcessedOutput | EnableVirtualTerminalProcessing);

        byte[] inRing = new byte[MaxInputRingBytes];
        int inHead = 0, inCount = 0;
        var inLock = new object();
        using var inSpace = new ManualResetEventSlim(true);
        bool stopReader = false;
        bool detachRequested = false;

        ConsoleCancelEventHandler breakHandler = (_, e) =>
        {
            if (e.SpecialKey == ConsoleSpecialKey.ControlBreak)
            {
                e.Cancel = true;
                Volatile.Write(ref detachRequested, true);
                Volatile.Write(ref stopReader, true);
                inSpace.Set();
                CancelIoEx(hIn, 0);
            }
        };
        Console.CancelKeyPress += breakHandler;

        // ReadConsoleW preserves UTF-16 surrogate pairs (4-byte UTF-8 emojis/CJK) that ReadFile on ConPTY splits into U+FFFD,
        // while ENABLE_VIRTUAL_TERMINAL_INPUT delivers raw VT escape sequences (SGR mouse, CSI u, bracketed paste, F1-F12, Ctrl keys).
        var reader = new Thread(() =>
        {
            char[] cbuf = new char[2048];
            byte[] bbuf = new byte[8192];
            Encoder utf8Enc = Encoding.UTF8.GetEncoder();
            while (!Volatile.Read(ref stopReader))
            {
                if (!ReadConsoleW(hIn, cbuf, (uint)cbuf.Length, out uint charsRead, 0))
                    break;
                if (charsRead == 0)
                {
                    if (Volatile.Read(ref stopReader)) break;
                    Thread.Sleep(1);
                    continue;
                }
                int n = utf8Enc.GetBytes(cbuf, 0, (int)charsRead, bbuf, 0, flush: false);
                if (n == 0) continue;
                if (detachByte is byte d && n == 1 && bbuf[0] == d)
                {
                    Volatile.Write(ref detachRequested, true);
                    break;
                }
                int off = 0;
                while (off < n && !Volatile.Read(ref stopReader))
                {
                    lock (inLock)
                    {
                        int free = inRing.Length - inCount;
                        if (free > 0)
                        {
                            int take = Math.Min(free, n - off);
                            int tail = (inHead + inCount) % inRing.Length;
                            int first = Math.Min(take, inRing.Length - tail);
                            Buffer.BlockCopy(bbuf, off, inRing, tail, first);
                            if (take > first) Buffer.BlockCopy(bbuf, off + first, inRing, 0, take - first);
                            inCount += take;
                            off += take;
                            if (inCount >= inRing.Length) inSpace.Reset();
                            continue;
                        }
                    }
                    inSpace.Wait(20);
                }
            }
        }) { Name = "chrix-pty-in", IsBackground = true };
        reader.Start();

        var stdout = Console.OpenStandardOutput();
        byte[] sendBuf = new byte[maxWrite];
        byte[] utf8Tail = new byte[4];
        int utf8TailLen = 0;
        try
        {
            while (true)
            {
                if (Volatile.Read(ref detachRequested)) return 0;

                var (cols, rows) = QueryConsoleSize(hOut);
                if (cols != w || rows != h)
                {
                    SessionRpc(client, "pty-size", handle, Convert.ToBase64String(Geometry(cols, rows)));
                    w = cols;
                    h = rows;
                }

                int sendLen = 0;
                lock (inLock)
                {
                    if (inCount > 0)
                    {
                        sendLen = Math.Min(inCount, maxWrite);
                        int first = Math.Min(sendLen, inRing.Length - inHead);
                        Buffer.BlockCopy(inRing, inHead, sendBuf, 0, first);
                        if (sendLen > first) Buffer.BlockCopy(inRing, 0, sendBuf, first, sendLen - first);
                    }
                }

                string payloadB64 = sendLen == 0 ? "" : Convert.ToBase64String(sendBuf, 0, sendLen);
                var r = Parse(SessionRpc(client, "pty-io", handle, payloadB64), sendLen);

                if (r.Accepted > 0)
                {
                    lock (inLock)
                    {
                        int drop = Math.Min(r.Accepted, inCount);
                        inHead = (inHead + drop) % inRing.Length;
                        inCount -= drop;
                        if (inCount < inRing.Length) inSpace.Set();
                    }
                }

                if (r.Output.Length > 0)
                    WriteStdoutChunked(stdout, r.Output, 0, r.Output.Length, utf8Tail, ref utf8TailLen);
                else if (utf8TailLen > 0)
                    FlushUtf8Tail(stdout, utf8Tail, ref utf8TailLen);

                if (r.Exit is int code)
                {
                    FlushUtf8Tail(stdout, utf8Tail, ref utf8TailLen);
                    return code;
                }
            }
        }
        finally
        {
            Console.CancelKeyPress -= breakHandler;
            Volatile.Write(ref stopReader, true);
            inSpace.Set();
            CancelIoEx(hIn, 0);
            try { reader.Join(500); } catch { }
            FlushUtf8Tail(stdout, utf8Tail, ref utf8TailLen);
            if (outModeChanged) SetConsoleMode(hOut, origOutMode);
            if (inModeChanged)
            {
                uint restoreIn = (origInMode & (EnableQuickEditMode | EnableInsertMode)) != 0
                    ? (origInMode | EnableExtendedFlags)
                    : origInMode;
                SetConsoleMode(hIn, restoreIn);
            }
            if (cpOutChanged) SetConsoleOutputCP(origCpOut);
            if (cpInChanged) SetConsoleCP(origCpIn);
            try { SessionRpc(client, "pty-close", handle, ""); } catch (IOException) { /* A retired instance already owns the cleanup. */ }
        }
    }
}
