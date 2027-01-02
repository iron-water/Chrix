// SPDX-License-Identifier: GPL-2.0-or-later
using System.Reflection;
using Chrix.Tasks.Inputs;

namespace Chrix.Tasks.Inputs.Tests;

internal static class AcceptanceTests
{
    static (string Name, Func<Task> Body) CaseAsync(string name, Func<Task> body) => (name, body);

    public static IEnumerable<(string Name, Func<Task> Body)> Cases()
    {
        yield return CaseAsync("acceptance.trial-patch-from-trusted-baseline", TrialPatchFromTrustedBaseline);
        yield return CaseAsync("acceptance.recipe-rebuild-and-no-leak", RecipeRebuildAndNoLeak);
        yield return CaseAsync("acceptance.module-has-no-network-types", ModuleHasNoNetworkTypes);
    }

    static Stream StreamOf(string text) => new MemoryStream(Fixtures.Utf8(text), writable: false);

    static async Task<string> ReadTextAsync(Stream stream)
    {
        await using (stream)
        {
            using var reader = new StreamReader(stream, System.Text.Encoding.UTF8);
            return await reader.ReadToEndAsync();
        }
    }

    static async Task TrialPatchFromTrustedBaseline()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var baseline = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string>
        {
            ["src/app.cs"] = "v1 bug",
            ["src/lib.cs"] = "stable",
            ["docs/readme.md"] = "doc",
        });
        string observedDigest = baseline.Digest;

        var trial = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string>
        {
            ["src/app.cs"] = "v1 fix",
            ["src/lib.cs"] = "stable",
            ["docs/readme.md"] = "doc",
            ["tests/regression.cs"] = "new test",
        });

        var options = new PatchOptions { Selection = InputSelection.Only(["src/app.cs", "tests"]) };
        var patch = await inputs.ExtractPatchAsync(baseline, trial, options, expectedBaseDigest: observedDigest);
        Check.Equal(2, patch.Changes.Count, "only the authorized changes are extracted");
        Check.Equal("src/app.cs", patch.Changes[0].Path, "first change");
        Check.Equal("tests/regression.cs", patch.Changes[1].Path, "second change");
        Check.NotContains("src/lib.cs", patch.ToJson(), "unchanged file absent from the artifact");
        Check.NotContains("docs/readme.md", patch.ToJson(), "unchanged doc absent from the artifact");

        // A second client only knows the baseline digest and the serialized artifact.
        var reopened = inputs.TryOpenSnapshot(observedDigest);
        Check.True(reopened is not null, "baseline reopens by digest");
        var delivered = PatchArtifact.Parse(patch.ToJson());
        var applied = await inputs.ApplyPatchAsync(reopened!, delivered, expectedBaseDigest: observedDigest);
        Check.Equal("v1 fix", await ReadTextAsync(applied.OpenRead("src/app.cs")), "patch applied to a clean baseline");
        Check.Equal("stable", await ReadTextAsync(applied.OpenRead("src/lib.cs")), "untouched file stays at baseline");
        Check.Equal("new test", await ReadTextAsync(applied.OpenRead("tests/regression.cs")), "new test file present");
        Check.True(await applied.VerifyAsync(), "applied tree verifies");
        Check.True(inputs.TryOpenPatch(patch.Id) is { } stored && stored.ToJson() == patch.ToJson(), "artifact reloads from the store");

        // A client holding an outdated observation cannot write against the baseline.
        string stale = Fixtures.Sha("outdated-observation");
        await Check.ThrowsCodeAsync<PatchConflictException>(
            async () => await inputs.ExtractPatchAsync(baseline, trial, options, expectedBaseDigest: stale),
            InputErrorCodes.PatchStaleBaseline, "stale observation cannot extract");
        await Check.ThrowsCodeAsync<PatchConflictException>(
            async () => await inputs.ApplyPatchAsync(reopened!, delivered, expectedBaseDigest: stale),
            InputErrorCodes.PatchStaleBaseline, "stale observation cannot apply");
    }

    static async Task RecipeRebuildAndNoLeak()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        const string secret = "qorav-4821-hunter2-secret";
        var observation = new EnvironmentObservation
        {
            BaseIdentity = "ubuntu-24.04-x64",
            CheckRef = "orders-check",
            Packages = [new ObservedPackage("apt", "postgresql", "16.2")],
            Files =
            [
                new ObservedFileChange("/etc/orders/app.conf", FileChangeKind.Modified, OpenContent: () => StreamOf("port = 8080\n")),
                new ObservedFileChange("/etc/orders/credentials.conf", FileChangeKind.Added, OpenContent: () => StreamOf($"password = {secret}\n")),
                new ObservedFileChange("/home/dev/.bash_history", FileChangeKind.Modified),
                new ObservedFileChange("/workspace/package-lock.json", FileChangeKind.Added, OpenContent: () => StreamOf("{\"lockfileVersion\":3}")),
            ],
            Services =
            [
                new ObservedService("api", "dotnet /app/Orders.dll", DependsOn: ["db"],
                    Environment: ["DB_PASSWORD=" + secret, "ASPNETCORE_URLS=http://127.0.0.1:8080"], Ports: [8080]),
                new ObservedService("db", "postgres", Ports: [5432]),
            ],
        };

        var result = inputs.CaptureRecipe(observation);
        var recipe = result.Recipe;
        string json = recipe.ToJson();
        Check.NotContains(secret, json, "secret value never enters the template");
        Check.NotContains("credentials.conf", json, "secret config path not in the template");
        Check.NotContains(".bash_history", json, "history not in the template");
        Check.Equal(1, recipe.Lockfiles.Count, "selected lockfile is sent");
        Check.Equal("{\"lockfileVersion\":3}", recipe.Lockfiles[0].Text, "lockfile content preserved in the recipe");
        Check.Equal("{\"lockfileVersion\":3}", EnvironmentRecipe.Parse(json).Lockfiles[0].Text, "lockfile survives the JSON roundtrip");
        Check.Contains("DB_PASSWORD", json, "secret environment name recorded without value");

        await inputs.SaveRecipeAsync(recipe);
        Check.True(inputs.TryOpenRecipe(recipe.Id) is { } stored && stored.ToJson() == json, "recipe reloads");

        var host = new SimulatedRebuildHost
        {
            Check = h => new RebuildCheckResult(
                h.Packages.Contains("apt:postgresql=16.2") &&
                h.Files.TryGetValue("/etc/orders/app.conf", out string? text) && text == "port = 8080\n" &&
                h.Started.Contains("db") && h.Started.Contains("api"),
                "orders-check"),
        };
        var verification = await inputs.VerifyRecipeAsync(recipe, host);
        Check.True(verification.Verified, "clean rebuild passes the same check");
        Check.Equal(1, host.PrepareCount, "one blank host prepared");
        Check.SequenceEqual(Fixtures.Utf8("db\napi"), Fixtures.Utf8(string.Join('\n', host.Started)), "services started in dependency order");
        Check.Equal("ubuntu-24.04-x64", host.BaseIdentity, "recipe rebuilds on the declared base");
        Check.True(host.Files.ContainsKey("/etc/orders/app.conf"), "configuration applied from the recipe");
    }

    static Task ModuleHasNoNetworkTypes()
    {
        var assembly = typeof(TaskInputs).Assembly;
        const BindingFlags flags = BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic;
        var offenders = new List<string>();
        foreach (var type in assembly.GetTypes())
        {
            foreach (var field in type.GetFields(flags))
                if (IsNetworkType(field.FieldType)) offenders.Add(type.Name + "." + field.Name);
            foreach (var property in type.GetProperties(flags))
                if (IsNetworkType(property.PropertyType)) offenders.Add(type.Name + "." + property.Name);
            foreach (var method in type.GetMethods(flags))
            {
                if (IsNetworkType(method.ReturnType)) offenders.Add(type.Name + "." + method.Name + " return");
                foreach (var parameter in method.GetParameters())
                    if (IsNetworkType(parameter.ParameterType)) offenders.Add(type.Name + "." + method.Name + "(" + parameter.Name + ")");
            }
        }
        Check.True(offenders.Count == 0, "task-inputs module must not reference HTTP or socket types: " + string.Join(", ", offenders));
        return Task.CompletedTask;
    }

    static bool IsNetworkType(Type type)
    {
        if (type.IsArray || type.IsByRef || type.IsPointer)
            return type.GetElementType() is { } element && IsNetworkType(element);
        if (type.IsGenericType)
        {
            foreach (var argument in type.GetGenericArguments())
                if (IsNetworkType(argument)) return true;
        }
        return type.Namespace is "System.Net.Http" or "System.Net.Sockets";
    }
}
