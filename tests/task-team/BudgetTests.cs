// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Trials.Tests;

internal static class BudgetTests
{
    public static void Register()
    {
        Program.Add("budget-shared-across-branches-and-task-scoped", SharedAcrossBranches);
        Program.Add("budget-concurrent-consume-is-atomic", ConcurrentConsume);
        Program.Add("budget-validation-and-persistence", Validation);
    }

    static Task SharedAcrossBranches()
    {
        using var tmp = new TempDir("chrix-trials-budget");
        string path = Path.Combine(tmp.Path, "budget.json");
        TeamBudget budget = TeamBudget.Create(path, 2);
        Assert.Equal(2, budget.Snapshot().Remaining, "fresh remaining");
        BudgetEntry first = budget.Consume("baseline");
        Assert.Equal(1, first.Seq, "first seq");
        Assert.Equal("baseline", first.Label, "first label");
        BudgetEntry second = budget.Consume("trial:A");
        Assert.Equal(2, second.Seq, "second seq");

        // Creating more candidate branches (e.g. A-alt) never touches the budget.
        TeamBudgetSnapshot before = budget.Snapshot();
        Assert.Equal(2, before.Used, "used after two runs");
        Assert.Equal(0, before.Remaining, "remaining after two runs");

        var exhausted = Assert.Throws<TeamBudgetExhaustedException>(() => budget.Consume("trial:B"), "third execution refused");
        Assert.Equal(2, exhausted.Limit, "exhausted limit");
        Assert.Equal(2, exhausted.Used, "exhausted used");
        Assert.Equal("trial:B", exhausted.Label, "exhausted label");

        TeamBudgetSnapshot after = budget.Snapshot();
        Assert.Equal(0, after.Remaining, "refusal does not change remaining");
        Assert.Equal(2, after.Entries.Count, "refusal does not add an entry");

        // Reopening the persisted file sees the same state (cross-process view).
        TeamBudget reopened = TeamBudget.Open(path);
        TeamBudgetSnapshot snapshot = reopened.Snapshot();
        Assert.Equal(2, snapshot.Limit, "persisted limit");
        Assert.Equal(2, snapshot.Used, "persisted used");
        Assert.SequenceEqual(["baseline", "trial:A"], snapshot.Entries.Select(e => e.Label), "persisted labels");
        Assert.SequenceEqual([1, 2], snapshot.Entries.Select(e => e.Seq), "persisted sequence");

        // Another task has its own budget file and is unaffected by this task's exhaustion.
        string otherPath = Path.Combine(tmp.Path, "other-task-budget.json");
        TeamBudget other = TeamBudget.Create(otherPath, 1);
        Assert.Equal(1, other.Consume("baseline").Seq, "other task budget works");
        var otherExhausted = Assert.Throws<TeamBudgetExhaustedException>(() => other.Consume("second"), "other task own limit");
        Assert.Equal(1, otherExhausted.Limit, "other task limit is independent");
        Assert.Equal(2, budget.Snapshot().Used, "first task unchanged by other task");
        return Task.CompletedTask;
    }

    static async Task ConcurrentConsume()
    {
        using var tmp = new TempDir("chrix-trials-budget-concurrent");
        string path = Path.Combine(tmp.Path, "budget.json");
        TeamBudget created = TeamBudget.Create(path, 4);
        TeamBudget opened = TeamBudget.Open(path);
        int successes = 0, refusals = 0;
        var tasks = new List<Task>();
        for (int i = 0; i < 16; i++)
        {
            TeamBudget budget = i % 2 == 0 ? created : opened;
            int index = i;
            tasks.Add(Task.Run(() =>
            {
                try
                {
                    budget.Consume("parallel-" + index);
                    Interlocked.Increment(ref successes);
                }
                catch (TeamBudgetExhaustedException)
                {
                    Interlocked.Increment(ref refusals);
                }
            }));
        }
        await Task.WhenAll(tasks);
        Assert.Equal(4, successes, "exactly the limit may succeed");
        Assert.Equal(12, refusals, "all other attempts are refused");
        TeamBudgetSnapshot snapshot = created.Snapshot();
        Assert.Equal(4, snapshot.Used, "used equals limit");
        Assert.Equal(0, snapshot.Remaining, "remaining is zero");
        Assert.Equal(4, snapshot.Entries.Count, "entry count");
        Assert.SequenceEqual([1, 2, 3, 4], snapshot.Entries.Select(e => e.Seq), "sequence is contiguous");
        Assert.Equal(4, snapshot.Entries.Select(e => e.Label).Distinct(StringComparer.Ordinal).Count(), "no budget slot was handed out twice");
    }

    static Task Validation()
    {
        using var tmp = new TempDir("chrix-trials-budget-validation");
        string path = Path.Combine(tmp.Path, "budget.json");
        Assert.Throws<TeamCliException>(() => TeamBudget.Create(path, 0), "limit must be positive");
        TeamBudget.Create(path, 1);
        var again = Assert.Throws<TeamCliException>(() => TeamBudget.Create(path, 3), "existing budget cannot be overwritten");
        Assert.Equal("budget-exists", again.Code, "existing budget code");
        var missing = Assert.Throws<TeamCliException>(() => TeamBudget.Open(Path.Combine(tmp.Path, "missing.json")), "missing budget");
        Assert.Equal("budget-missing", missing.Code, "missing budget code");
        string garbage = Path.Combine(tmp.Path, "garbage.json");
        File.WriteAllText(garbage, "{not json");
        var invalid = Assert.Throws<TeamCliException>(() => TeamBudget.Open(garbage).Snapshot(), "invalid budget JSON");
        Assert.Equal("budget-invalid", invalid.Code, "invalid budget code");
        return Task.CompletedTask;
    }
}
