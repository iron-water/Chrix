// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Chrix.Product;

// A closed, synthetic workload. Never interpret arbitrary guest commands on the host.
internal static class OrderCheck
{
    internal static JsonObject Examples() => new()
    {
        ["S0"] = "SELECT subtotal - discount FROM orders ORDER BY id",
        ["S1"] = "SELECT subtotal - COALESCE(discount, 0) FROM orders ORDER BY id",
        ["S2"] = "SELECT CAST(subtotal - discount AS INTEGER) FROM orders ORDER BY id"
    };

    internal static int Worker()
    {
        try
        {
            using var input = Console.OpenStandardInput();
            byte[] bytes = new byte[32769];
            int count = input.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
            if (count == bytes.Length) return 2;
            var request = JsonSerializer.Deserialize<JsonElement>(bytes.AsSpan(0, count));
            var query = request.GetProperty("source").GetString()!;
            var data = request.GetProperty("data").GetString()!;
            long?[] observed = Query(query, data);
            Console.WriteLine(JsonSerializer.Serialize(new { observed, data, loaded = TaskEndpoint.Hash(query) }));
            return 0;
        }
        catch (Exception) { return 2; }
    }

    internal static async Task<JsonObject> Run(string runtime, string source, string data, string environment, CancellationToken ct)
    {
        if (runtime == "chrix-linux") return await TaskGuest.Orders(source, data, environment, ct);
        if (runtime != "host-fixture") throw new TaskFault("unsupportedRuntime");
        var start = Client.SelfStartInfo();
        start.ArgumentList.Add("task");
        start.ArgumentList.Add("order-worker");
        start.RedirectStandardInput = start.RedirectStandardOutput = start.RedirectStandardError = true;
        start.StandardInputEncoding = new UTF8Encoding(false);
        start.Environment.Clear();
        start.Environment["SystemRoot"] = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        using var child = Process.Start(start) ?? throw new IOException("start");
        using var clock = CancellationTokenSource.CreateLinkedTokenSource(ct);
        clock.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            await child.StandardInput.WriteAsync(JsonSerializer.Serialize(new { source, data }).AsMemory(), clock.Token);
            child.StandardInput.Close();
            var line = await child.StandardOutput.ReadLineAsync(clock.Token);
            await child.WaitForExitAsync(clock.Token);
            if (child.ExitCode != 0 || line == null) throw new TaskFault("queryFailed");
            var result = JsonNode.Parse(line)!.AsObject();
            result["processId"] = child.Id;
            return result;
        }
        finally
        {
            if (!child.HasExited) { child.Kill(entireProcessTree: true); child.WaitForExit(3000); }
        }
    }

    const string Sqlite = "winsqlite3.dll";
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    delegate int Authorizer(nint context, int action, nint first, nint second, nint database, nint caller);
    [DllImport(Sqlite)] static extern int sqlite3_open([MarshalAs(UnmanagedType.LPUTF8Str)] string file, out nint db);
    [DllImport(Sqlite)] static extern int sqlite3_close(nint db);
    [DllImport(Sqlite)] static extern int sqlite3_exec(nint db, [MarshalAs(UnmanagedType.LPUTF8Str)] string sql, nint callback, nint data, nint error);
    [DllImport(Sqlite)] static extern int sqlite3_set_authorizer(nint db, Authorizer authorize, nint context);
    [DllImport(Sqlite)] static extern int sqlite3_prepare_v2(nint db, nint sql, int length, out nint statement, out nint tail);
    [DllImport(Sqlite)] static extern int sqlite3_limit(nint db, int id, int limit);
    [DllImport(Sqlite)] static extern int sqlite3_column_count(nint statement);
    [DllImport(Sqlite)] static extern long sqlite3_column_int64(nint statement, int col);
    [DllImport(Sqlite)] static extern int sqlite3_column_type(nint statement, int col);
    [DllImport(Sqlite)] static extern int sqlite3_step(nint statement);
    [DllImport(Sqlite)] static extern int sqlite3_finalize(nint statement);

    static int Authorize(nint _, int action, nint table, nint function, nint db, nint caller)
    {
        try
        {
            return action switch
            {
                21 => 0, // SELECT
                20 when Marshal.PtrToStringUTF8(table) == "orders" && Marshal.PtrToStringUTF8(db) == "main" => 0,
                31 when Marshal.PtrToStringUTF8(function) is "coalesce" or "ifnull" => 0,
                _ => 1
            };
        }
        catch { return 1; }
    }

    static long?[] Query(string sql, string data)
    {
        if (data is not ("D0" or "D1") || sql.Contains('\0') || sql.Length is < 1 or > 4096) throw new InvalidDataException();
        int code = sqlite3_open(":memory:", out var db);
        nint text = 0, statement = 0;
        Authorizer authorize = Authorize;
        try
        {
            const string seed = "CREATE TABLE orders(id INTEGER PRIMARY KEY,subtotal INTEGER,discount INTEGER);" +
                "INSERT INTO orders VALUES (1,100,NULL),(2,100,25);";
            if (code != 0 || sqlite3_exec(db, seed + (data == "D1" ? "UPDATE orders SET discount=0 WHERE discount IS NULL;" : "") +
                "PRAGMA temp_store=MEMORY;PRAGMA query_only=ON;", 0, 0, 0) != 0 || sqlite3_set_authorizer(db, authorize, 0) != 0)
                throw new InvalidDataException();
            sqlite3_limit(db, 0, 16384); // length
            sqlite3_limit(db, 3, 32);    // expression depth
            sqlite3_limit(db, 4, 1);     // compound selects
            sqlite3_limit(db, 7, 0);     // attached databases
            text = Marshal.StringToCoTaskMemUTF8(sql);
            if (sqlite3_prepare_v2(db, text, -1, out statement, out var tail) != 0 || statement == 0 ||
                !string.IsNullOrWhiteSpace(Marshal.PtrToStringUTF8(tail)) || sqlite3_column_count(statement) != 1)
                throw new InvalidDataException();
            var values = new List<long?>();
            while ((code = sqlite3_step(statement)) == 100)
            {
                if (values.Count >= 2) throw new InvalidDataException();
                values.Add(sqlite3_column_type(statement, 0) switch
                {
                    5 => null,
                    1 => sqlite3_column_int64(statement, 0),
                    _ => throw new InvalidDataException()
                });
            }
            if (code != 101 || values.Count != 2) throw new InvalidDataException();
            return values.ToArray();
        }
        finally
        {
            if (statement != 0) sqlite3_finalize(statement);
            if (db != 0) sqlite3_close(db);
            Marshal.FreeCoTaskMem(text);
            GC.KeepAlive(authorize);
        }
    }
}
