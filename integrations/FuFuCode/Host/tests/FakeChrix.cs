using System.Text;
using System.Text.Json;

namespace Chrix.FuFuCode.Host.Tests;

/// <summary>
/// 测试用的假 chrix CLI：测试程序集被自己当作 chrix 启动，argv[0] == "live" 时走这里。
/// 只实现 Host 集成用到的 <c>live exec</c> / <c>live cancel</c>；调用记录写到 FAKE_CHRIX_STATE_DIR。
/// </summary>
internal static class FakeChrix
{
    private static readonly UTF8Encoding Utf8NoBom = new(false);

    internal static int Run(string[] args)
    {
        try
        {
            if (args.Length < 3)
            {
                Console.Error.WriteLine("chrix: usage: chrix live exec|cancel ...");
                return 2;
            }
            return args[1] switch
            {
                "exec" => Exec(args),
                "cancel" => Cancel(args),
                _ => Unknown(args[1]),
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("chrix: " + ex.Message);
            return 2;
        }
    }

    private static int Unknown(string action)
    {
        Console.Error.WriteLine("chrix: unknown live action: " + action);
        return 2;
    }

    private static string StateDir => Environment.GetEnvironmentVariable("FAKE_CHRIX_STATE_DIR")
        ?? throw new InvalidOperationException("FAKE_CHRIX_STATE_DIR not set");

    private static int Exec(string[] args)
    {
        int i = 2;
        if (i >= args.Length) throw new ArgumentException("exec requires ENV");
        string env = args[i++];
        string? cwd = null, id = null;
        while (i < args.Length && args[i] != "--")
        {
            switch (args[i++])
            {
                case "--cwd" when i < args.Length: cwd = args[i++]; break;
                case "--id" when i < args.Length: id = args[i++]; break;
                default: throw new ArgumentException("unknown or incomplete exec option");
            }
        }
        if (i >= args.Length || args[i] != "--") throw new ArgumentException("exec requires --");
        i++;
        if (i >= args.Length) throw new ArgumentException("exec requires PROGRAM");
        string program = args[i++];
        string[] programArgs = args[i..];
        if (cwd is null || id is null) throw new ArgumentException("exec requires --cwd and --id");

        AppendLine("exec.log", JsonSerializer.Serialize(new
        {
            pid = Environment.ProcessId,
            env,
            cwd,
            id,
            program,
            args = programArgs,
            argv = args,
        }));

        string mode = Environment.GetEnvironmentVariable("FAKE_CHRIX_EXEC_MODE") ?? "echo";
        return mode switch
        {
            "echo" => Echo(env, cwd, id, program, programArgs),
            "wait-cancel" => WaitCancel(id),
            _ => throw new ArgumentException("unknown FAKE_CHRIX_EXEC_MODE: " + mode),
        };
    }

    private static int Echo(string env, string cwd, string id, string program, string[] programArgs)
    {
        Console.Out.WriteLine(JsonSerializer.Serialize(new { env, cwd, id, program, args = programArgs }));
        Console.Out.Flush();
        Console.Error.WriteLine($"stderr:{env}:{id}");
        Console.Error.Flush();
        return int.TryParse(Environment.GetEnvironmentVariable("FAKE_CHRIX_EXIT"), out int code) ? code : 0;
    }

    private static int WaitCancel(string id)
    {
        Console.Out.WriteLine("READY");
        Console.Out.Flush();
        string marker = Path.Combine(StateDir, "cancel-" + id + ".marker");
        long deadline = Environment.TickCount64 + 30000;
        while (Environment.TickCount64 < deadline)
        {
            if (File.Exists(marker))
            {
                Console.Error.WriteLine("CANCELLED");
                Console.Error.Flush();
                return 137;
            }
            Thread.Sleep(10);
        }
        Console.Error.WriteLine("TIMEOUT");
        Console.Error.Flush();
        return 124;
    }

    private static int Cancel(string[] args)
    {
        int i = 2;
        if (i >= args.Length) throw new ArgumentException("cancel requires ENV");
        string env = args[i++];
        string? id = null;
        while (i < args.Length)
        {
            if (args[i++] == "--id" && i < args.Length) id = args[i++];
            else throw new ArgumentException("unknown or incomplete cancel option");
        }
        if (id is null) throw new ArgumentException("cancel requires --id");

        AppendLine("cancel.log", JsonSerializer.Serialize(new { pid = Environment.ProcessId, env, id, argv = args }));
        File.WriteAllText(Path.Combine(StateDir, "cancel-" + id + ".marker"), env + ":" + id);
        Console.Out.WriteLine("cancelled " + id);
        Console.Out.Flush();
        return 0;
    }

    private static void AppendLine(string file, string line)
    {
        string path = Path.Combine(StateDir, file);
        Directory.CreateDirectory(StateDir);
        for (int attempt = 0; attempt < 100; attempt++)
        {
            try
            {
                using var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                using var writer = new StreamWriter(stream, Utf8NoBom);
                writer.WriteLine(line);
                writer.Flush();
                return;
            }
            catch (IOException) { Thread.Sleep(5); }
        }
        throw new IOException("fake chrix: cannot append " + file);
    }
}
