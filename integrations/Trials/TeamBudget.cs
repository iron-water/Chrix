// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Chrix.Trials;

public sealed record BudgetEntry(int Seq, string Label, string At);

public sealed record TeamBudgetSnapshot(int Limit, int Used, int Remaining, IReadOnlyList<BudgetEntry> Entries)
{
    public JsonObject ToJson()
    {
        var entries = new JsonArray();
        foreach (BudgetEntry entry in Entries)
            entries.Add(new JsonObject { ["seq"] = entry.Seq, ["label"] = entry.Label, ["at"] = entry.At });
        return new JsonObject { ["limit"] = Limit, ["used"] = Used, ["remaining"] = Remaining, ["entries"] = entries };
    }
}

public sealed class TeamBudgetExhaustedException(int limit, int used, string label)
    : Exception($"authorization budget exhausted: {used}/{limit} used, '{label}' refused")
{
    public int Limit { get; } = limit;
    public int Used { get; } = used;
    public string Label { get; } = label;
}

/// <summary>
/// Task-scoped authorization budget. Every real check execution (baseline, trials, D verification)
/// must consume one slot from this single file; creating extra candidate branches never changes it.
/// </summary>
public sealed class TeamBudget
{
    public const string Schema = "chrix.trials.budget/1";
    readonly string path;
    readonly string lockPath;
    readonly object gate = new();

    TeamBudget(string path)
    {
        this.path = Path.GetFullPath(path);
        lockPath = this.path + ".lock";
    }

    public static TeamBudget Create(string path, int limit)
    {
        if (limit < 1) throw new TeamCliException("invalid-arguments", "--budget must be >= 1");
        var budget = new TeamBudget(path);
        Directory.CreateDirectory(Path.GetDirectoryName(budget.path)!);
        lock (budget.gate)
        {
            using FileStream guard = budget.AcquireLock();
            if (File.Exists(budget.path))
                throw new TeamCliException("budget-exists", "budget already exists: " + budget.path);
            budget.Write(limit, 0, []);
        }
        return budget;
    }

    public static TeamBudget Open(string path)
    {
        var budget = new TeamBudget(path);
        if (!File.Exists(budget.path))
            throw new TeamCliException("budget-missing", "budget file is missing: " + budget.path);
        return budget;
    }

    public BudgetEntry Consume(string label)
    {
        if (string.IsNullOrWhiteSpace(label)) throw new ArgumentException("budget label is required", nameof(label));
        lock (gate)
        {
            using FileStream guard = AcquireLock();
            (int limit, int used, JsonArray entries) = Read();
            if (used >= limit) throw new TeamBudgetExhaustedException(limit, used, label);
            int seq = used + 1;
            string at = DateTimeOffset.UtcNow.ToString("O");
            entries.Add(new JsonObject { ["seq"] = seq, ["label"] = label, ["at"] = at });
            Write(limit, seq, entries);
            return new BudgetEntry(seq, label, at);
        }
    }

    public TeamBudgetSnapshot Snapshot()
    {
        lock (gate)
        {
            using FileStream guard = AcquireLock();
            (int limit, int used, JsonArray entries) = Read();
            var list = new List<BudgetEntry>(entries.Count);
            foreach (JsonNode? node in entries)
            {
                if (node is not JsonObject item) throw new TeamCliException("budget-invalid", "budget entry must be an object");
                list.Add(new BudgetEntry(item["seq"]!.GetValue<int>(), item["label"]!.GetValue<string>(), item["at"]!.GetValue<string>()));
            }
            return new TeamBudgetSnapshot(limit, used, Math.Max(0, limit - used), list);
        }
    }

    (int Limit, int Used, JsonArray Entries) Read()
    {
        JsonObject root;
        try { root = JsonNode.Parse(File.ReadAllText(path)) as JsonObject ?? throw new JsonException("not an object"); }
        catch (JsonException e) { throw new TeamCliException("budget-invalid", "budget file is not valid JSON: " + e.Message); }
        if (root["schema"]?.GetValue<string>() != Schema)
            throw new TeamCliException("budget-invalid", "budget schema must be '" + Schema + "'");
        int limit = root["limit"]?.GetValue<int>() ?? throw new TeamCliException("budget-invalid", "budget limit is missing");
        int used = root["used"]?.GetValue<int>() ?? throw new TeamCliException("budget-invalid", "budget used count is missing");
        JsonArray entries = root["entries"] as JsonArray ?? throw new TeamCliException("budget-invalid", "budget entries are missing");
        if (limit < 0 || used < 0 || used > limit || entries.Count != used)
            throw new TeamCliException("budget-invalid", "budget counters are inconsistent");
        return (limit, used, entries);
    }

    void Write(int limit, int used, JsonArray entries)
    {
        var root = new JsonObject
        {
            ["schema"] = Schema,
            ["limit"] = limit,
            ["used"] = used,
            ["entries"] = entries.DeepClone(),
        };
        string temp = path + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        File.WriteAllText(temp, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
        File.Move(temp, path, overwrite: true);
    }

    FileStream AcquireLock()
    {
        long deadline = Environment.TickCount64 + 15_000;
        while (true)
        {
            try { return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException) when (Environment.TickCount64 < deadline) { Thread.Sleep(10); }
        }
    }
}
