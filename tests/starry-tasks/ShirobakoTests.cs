// SPDX-License-Identifier: GPL-2.0-or-later
namespace StarryTasks.Tests;

internal static class ShirobakoTests
{
    public static void Register(List<TestCase> tests)
    {
        tests.Add(new TestCase("shirobako-defaults-and-envelope-errors", DefaultsAndEnvelopeErrors));
        tests.Add(new TestCase("shirobako-live-run-resume-state-directory", LiveRunResumeStateDirectory));
    }

    private static Task DefaultsAndEnvelopeErrors(TestContext ctx)
    {
        string explicitPath = ctx.SubPath("explicit-state");
        Assert.Equal(Path.GetFullPath(explicitPath), ShirobakoState.ResolveStateDirectory(explicitPath),
            "explicit state path wins");
        Assert.Equal(Path.GetFullPath(explicitPath), ShirobakoState.ResolveStateDirectory(explicitPath, useEnvironment: false),
            "explicit state path wins without environment lookup");

        string? previous = Environment.GetEnvironmentVariable("SRBK_STATE");
        try
        {
            string envPath = ctx.SubPath("env-state");
            Environment.SetEnvironmentVariable("SRBK_STATE", envPath);
            Assert.Equal(Path.GetFullPath(envPath), ShirobakoState.ResolveStateDirectory(null),
                "SRBK_STATE overrides the default when no --state is supplied");
            Assert.Equal(Path.GetFullPath(explicitPath), ShirobakoState.ResolveStateDirectory(explicitPath),
                "explicit --state still wins over SRBK_STATE");
            Environment.SetEnvironmentVariable("SRBK_STATE", null);
            string fallback = ShirobakoState.ResolveStateDirectory(null);
            Assert.True(fallback.EndsWith(Path.Combine("Shirobako", "state"), StringComparison.OrdinalIgnoreCase),
                "platform default ends with Shirobako/state");
        }
        finally { Environment.SetEnvironmentVariable("SRBK_STATE", previous); }

        string parent = ctx.SubPath("state-parent");
        string fresh1 = ShirobakoState.CreateFreshStateDirectory(parent);
        string fresh2 = ShirobakoState.CreateFreshStateDirectory(parent);
        Assert.NotEqual(fresh1, fresh2, "fresh state directory names are unique");
        Assert.True(!Directory.Exists(fresh1), "fresh state path does not exist before the first run");
        Assert.Equal(Path.GetFullPath(fresh1), ShirobakoState.RequireFresh(fresh1), "unused path passes the freshness guard");
        Directory.CreateDirectory(fresh1);
        File.WriteAllText(Path.Combine(fresh1, "record.json"), "{}");
        TaskBindingException stale = Assert.Throws<TaskBindingException>(
            () => ShirobakoState.RequireFresh(fresh1), "used state directory is rejected for a new verification");
        Assert.Equal(TaskReasons.StateDirectoryNotFresh, stale.Code, "stale state reason");

        Assert.True(ShirobakoState.IsExecutionId("ex_20270101_abcdef"), "valid execution id accepted");
        Assert.True(!ShirobakoState.IsExecutionId("../escape"), "path traversal execution id rejected");
        Assert.Throws<TaskBindingException>(
            () => ShirobakoState.ExecutionDirectory(ctx.Root, "../escape"), "execution directory rejects traversal");

        ShirobakoRunResult malformed = ShirobakoEnvelope.Parse("not json", "stderr text", 1, ctx.SubPath("state-x"), "run");
        Assert.True(!malformed.Parsed && malformed.AutoResumeDisabled, "malformed output disables automatic resume");
        Assert.Equal("not json", malformed.RawStdout, "raw stdout is retained");
        Assert.Equal("stderr text", malformed.RawStderr, "raw stderr is retained");
        Assert.Equal(1, malformed.ExitCode, "exit code is retained");
        ShirobakoRunResult empty = ShirobakoEnvelope.Parse("", "", 0, "s", "run");
        Assert.True(!empty.Parsed && empty.AutoResumeDisabled, "empty output is invalid");
        ShirobakoRunResult missingId = ShirobakoEnvelope.Parse("{\"ok\":true,\"status\":\"succeeded\"}", "", 0, "s", "run");
        Assert.True(!missingId.Parsed && missingId.AutoResumeDisabled, "execution envelope without executionId is invalid");
        ShirobakoRunResult valid = ShirobakoEnvelope.Parse(
            "{\"ok\":true,\"status\":\"succeeded\",\"executionId\":\"ex_1\",\"attempts\":2,\"reusedCalls\":1," +
            "\"decisionRequired\":false,\"value\":[\"a\"],\"checkpoint\":{\"name\":\"read\",\"status\":\"completed\"," +
            "\"completedItems\":2,\"total\":2,\"replayBlocked\":false,\"actions\":[]}}",
            "", 0, "s", "run");
        Assert.True(valid.Parsed && valid.ExecutionId == "ex_1" && valid.Attempts == 2 && valid.ReusedCalls == 1 &&
            valid.Checkpoint is { CompletedItems: 2, Total: 2 }, "valid envelope fields parsed");
        return Task.CompletedTask;
    }

    private static async Task LiveRunResumeStateDirectory(TestContext ctx)
    {
        string? srbk = ctx.SrbkDll;
        if (string.IsNullOrWhiteSpace(srbk) || !File.Exists(srbk))
            ctx.Skip("Shirobako CLI not provided (use --srbk or SHIROBAKO_SRBK_DLL)");
        var client = new ShirobakoClient(srbk!);
        string work = ctx.Subdirectory("work");
        File.WriteAllText(Path.Combine(work, "a.txt"), "alpha");
        string states = ctx.SubPath("states");
        string state1 = ShirobakoState.CreateFreshStateDirectory(states);
        string script = "@('a.txt','b.txt') | Invoke-Checkpoint -Name read -Action { Get-Content -Path $_ -Raw }";

        ShirobakoRunResult run = await client.RunAsync(script, work, state1, TimeSpan.FromSeconds(120));
        Assert.True(run.Parsed, "first run emits a parseable envelope: " + run.ParseError +
            " | raw=" + run.RawStdout + " | stderr=" + run.RawStderr);
        Assert.Equal(3, run.ExitCode, "missing b.txt suspends with exit code 3");
        Assert.Equal("suspended", run.Status, "first run status");
        Assert.Equal(1, run.Attempts, "first run is attempt 1");
        Assert.True(run.ExecutionId is not null && ShirobakoState.IsExecutionId(run.ExecutionId), "execution id is present");
        Assert.True(run.Checkpoint is { Status: "suspended", CompletedItems: 1, Total: 2, FailedIndex: 1 },
            "checkpoint records one completed item and the failed item index");
        string executionId = run.ExecutionId!;

        ShirobakoStoredExecution stored1 = ShirobakoState.Read(state1, executionId);
        Assert.Equal("suspended", stored1.Status, "stored status after the first run");
        Assert.Equal(1, stored1.Attempts, "stored attempts after the first run");
        Assert.True(stored1.AttemptRecords.Count == 1, "one stored attempt after the first run");
        Assert.True(stored1.AttemptRecords[0].DataFiles.Contains("failed-item.json"), "attempt 1 stores failed-item.json");
        Assert.True(!stored1.AttemptRecords[0].HasResult, "suspended attempt has no result.json");
        Assert.True(File.Exists(Path.Combine(stored1.ExecutionDirectory, "commands.jsonl")), "command journal exists");

        File.WriteAllText(Path.Combine(work, "b.txt"), "bravo");
        ShirobakoRunResult resumed = await client.ResumeAsync(executionId, work, state1, timeout: TimeSpan.FromSeconds(120));
        Assert.True(resumed.Parsed, "resume emits a parseable envelope: " + resumed.ParseError + " | raw=" + resumed.RawStdout);
        Assert.Equal(0, resumed.ExitCode, "resume succeeds");
        Assert.Equal("succeeded", resumed.Status, "resume status");
        Assert.Equal(2, resumed.Attempts, "resume creates attempt 2");
        Assert.True(resumed.ReusedCalls is >= 1, "resume reuses at least the previously completed call");
        Assert.Equal("suspended", resumed.PreviousStatus, "resume records the previous status");
        Assert.Contains("alpha", resumed.ValueJson, "resumed value still carries the old a.txt value");
        Assert.Contains("bravo", resumed.ValueJson, "resumed value carries the newly read b.txt");

        ShirobakoStoredExecution stored2 = ShirobakoState.Read(state1, executionId);
        Assert.Equal(2, stored2.Attempts, "stored attempts after resume");
        Assert.Equal("succeeded", stored2.Status, "stored status after resume");
        Assert.Equal(2, stored2.AttemptRecords.Count, "two stored attempts after resume");
        Assert.Equal("suspended", stored2.AttemptRecords[0].Status, "archived attempt 1 remains suspended");
        Assert.True(stored2.AttemptRecords[1].HasResult, "attempt 2 stores result.json");
        Assert.True(stored2.AttemptRecords[1].ReusedCalls >= 1, "attempt 2 records reused calls");

        TaskBindingException reusedState = Assert.Throws<TaskBindingException>(
            () => ShirobakoState.RequireFresh(state1), "a used state directory is not fresh");
        Assert.Equal(TaskReasons.StateDirectoryNotFresh, reusedState.Code, "used state code");

        File.WriteAllText(Path.Combine(work, "a.txt"), "changed");
        string state2 = ShirobakoState.CreateFreshStateDirectory(states);
        ShirobakoRunResult fresh = await client.RunAsync(script, work, state2, TimeSpan.FromSeconds(120));
        Assert.True(fresh.Parsed, "fresh run emits a parseable envelope");
        Assert.Equal(0, fresh.ExitCode, "fresh run succeeds");
        Assert.Equal("succeeded", fresh.Status, "fresh run status");
        Assert.Equal(1, fresh.Attempts, "fresh run is attempt 1");
        Assert.True(fresh.ReusedCalls == 0, "fresh run reuses no calls");
        Assert.NotEqual(executionId, fresh.ExecutionId, "fresh run gets a new execution id");
        Assert.Contains("changed", fresh.ValueJson, "fresh run reads the new a.txt value");
        Assert.Contains("bravo", fresh.ValueJson, "fresh run reads b.txt");

        string unrelatedState = ShirobakoState.CreateFreshStateDirectory(states);
        ShirobakoRunResult wrongState = await client.ResumeAsync(executionId, work, unrelatedState, timeout: TimeSpan.FromSeconds(60));
        Assert.True(wrongState.ExitCode != 0, "resuming with a different state directory fails");
        Assert.True(!Directory.Exists(ShirobakoState.ExecutionDirectory(unrelatedState, executionId)),
            "wrong state directory does not gain the old execution");
    }
}
