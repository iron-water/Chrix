// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Tasks.Inputs;

namespace Chrix.Tasks.Inputs.Tests;

internal static class RecipeTests
{
    static (string Name, Func<Task> Body) Case(string name, Action body) =>
        (name, () => { body(); return Task.CompletedTask; });

    static (string Name, Func<Task> Body) CaseAsync(string name, Func<Task> body) => (name, body);

    public static IEnumerable<(string Name, Func<Task> Body)> Cases()
    {
        yield return CaseAsync("recipe.capture-classifies-and-excludes", CaptureClassifiesAndExcludes);
        yield return CaseAsync("recipe.secret-config-content-excluded", SecretConfigContentExcluded);
        yield return CaseAsync("recipe.service-secret-command-dropped", ServiceSecretCommandDropped);
        yield return CaseAsync("recipe.requires-check-and-base", RequiresCheckAndBase);
        yield return CaseAsync("recipe.roundtrip-and-tamper-rejected", RoundtripAndTamperRejected);
        yield return CaseAsync("recipe.clean-rebuild-verified", CleanRebuildVerified);
    }

    static Stream StreamOf(string text) => new MemoryStream(Fixtures.Utf8(text), writable: false);

    static EnvironmentObservation OrdersObservation()
    {
        return new EnvironmentObservation
        {
            BaseIdentity = "ubuntu-24.04-x64",
            SourceDigest = Fixtures.Sha("source-tree"),
            CheckRef = "prices-v1",
            Packages = [new ObservedPackage("apt", "postgresql", "16.2"), new ObservedPackage("apt", "redis", "7.2")],
            Files =
            [
                new ObservedFileChange("/etc/orders/app.conf", FileChangeKind.Modified,
                    OpenContent: () => StreamOf("port = 8080\nurl = http://127.0.0.1:8080\n")),
                new ObservedFileChange("/etc/orders/old.conf", FileChangeKind.Deleted),
                new ObservedFileChange("/workspace/app/package-lock.json", FileChangeKind.Added,
                    OpenContent: () => StreamOf("{\"lockfileVersion\":3}")),
                new ObservedFileChange("/workspace/src/app.cs", FileChangeKind.Modified, OpenContent: () => throw new InvalidOperationException("source must not be read")),
                new ObservedFileChange("/tmp/build.log", FileChangeKind.Modified, OpenContent: () => throw new InvalidOperationException("temporary data must not be read")),
                new ObservedFileChange("/home/dev/.bash_history", FileChangeKind.Modified, OpenContent: () => throw new InvalidOperationException("history must not be read")),
                new ObservedFileChange("/home/dev/.ssh/id_rsa", FileChangeKind.Added, OpenContent: () => throw new InvalidOperationException("credentials must not be read")),
                new ObservedFileChange("/var/lib/orders/orders.sqlite", FileChangeKind.Modified, OpenContent: () => throw new InvalidOperationException("business data must not be read")),
                new ObservedFileChange("/home/dev/orders-private/data.bin", FileChangeKind.Modified, OpenContent: () => throw new InvalidOperationException("private data must not be read")),
                new ObservedFileChange("/opt/orders/blob.bin", FileChangeKind.Modified),
            ],
            Services =
            [
                new ObservedService("db", "postgres -D /var/lib/postgresql/data", Ports: [5432], ReadinessCommand: "pg_isready"),
                new ObservedService("api", "dotnet /app/Orders.dll --urls http://127.0.0.1:8080", DependsOn: ["db"],
                    Environment: ["ASPNETCORE_URLS=http://127.0.0.1:8080", "DB_PASSWORD=zimu-qorav-4821", "ORDERS_TOKEN=tok_live_9f3a7c2e1b"],
                    Ports: [8080], ReadinessCommand: "curl -fsS http://127.0.0.1:8080/health"),
            ],
            PrivatePaths = ["/home/dev/orders-private"],
        };
    }

    static async Task CaptureClassifiesAndExcludes()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var observation = OrdersObservation();
        int sourceReads = 0;
        var files = observation.Files.Select(f => f.Path == "/workspace/src/app.cs"
            ? f with { OpenContent = () => { sourceReads++; return StreamOf("class App {}"); } }
            : f).ToList();
        observation = new EnvironmentObservation
        {
            BaseIdentity = observation.BaseIdentity,
            SourceDigest = observation.SourceDigest,
            CheckRef = observation.CheckRef,
            Packages = observation.Packages,
            Files = files,
            Services = observation.Services,
            PrivatePaths = observation.PrivatePaths,
        };

        var result = inputs.CaptureRecipe(observation);
        var recipe = result.Recipe;

        Check.Equal(2, recipe.Packages.Count, "two packages captured");
        Check.Equal("postgresql", recipe.Packages[0].Name, "packages sorted by name");
        Check.Equal(2, recipe.Configuration.Count, "app.conf write and old.conf delete captured");
        Check.Equal(RecipeFileAction.Write, recipe.Configuration[0].Action, "write action");
        Check.Equal("/etc/orders/app.conf", recipe.Configuration[0].Path, "config path");
        Check.Equal("port = 8080\nurl = http://127.0.0.1:8080\n", recipe.Configuration[0].Text, "config text embedded");
        Check.Equal(RecipeFileAction.Delete, recipe.Configuration[1].Action, "delete action");
        Check.True(recipe.Configuration[1].Text is null, "delete carries no text");
        Check.Equal(1, recipe.Lockfiles.Count, "lockfile captured separately");
        Check.Equal("{\"lockfileVersion\":3}", recipe.Lockfiles[0].Text, "lockfile text embedded");
        Check.Equal(2, recipe.Services.Count, "two services");
        var api = recipe.Services.Single(s => s.Name == "api");
        Check.Equal("ASPNETCORE_URLS=http://127.0.0.1:8080", api.Environment!.Single(), "secret environment values dropped");
        Check.SequenceEqual(Fixtures.Utf8("DB_PASSWORD\nORDERS_TOKEN"), Fixtures.Utf8(string.Join('\n', api.RequiredSecrets!)),
            "required secret names recorded without values");

        Check.Equal(1, recipe.Excluded.Credentials, "credential file counted");
        Check.Equal(1, recipe.Excluded.History, "history counted");
        Check.Equal(2, recipe.Excluded.BusinessData, "detected and declared business data counted");
        Check.Equal(1, recipe.Excluded.TemporaryData, "temporary file counted");
        Check.Equal(1, recipe.Excluded.Unclassified, "unknown file counted");
        Check.Equal(0, recipe.Excluded.Unrepresentable, "no unrepresentable entry");
        Check.True(recipe.Unrebuildable.Any(i => i.Target == "/opt/orders/blob.bin" && i.Reason == "unclassified"),
            "unknown change is reported as local-only");
        Check.Equal(0, sourceReads, "source content is never read during recipe capture");

        var classified = result.Entries.ToDictionary(e => e.Path);
        Check.Equal(EnvironmentClass.SystemConfiguration, classified["/etc/orders/app.conf"].Class, "config class");
        Check.True(classified["/etc/orders/app.conf"].Included, "config included");
        Check.Equal(EnvironmentClass.Source, classified["/workspace/src/app.cs"].Class, "source class");
        Check.False(classified["/workspace/src/app.cs"].Included, "source not embedded");
        Check.Equal(EnvironmentClass.TemporaryData, classified["/tmp/build.log"].Class, "temporary class");
        Check.Equal(EnvironmentClass.History, classified["/home/dev/.bash_history"].Class, "history class");
        Check.Equal(EnvironmentClass.Credentials, classified["/home/dev/.ssh/id_rsa"].Class, "credential class");
        Check.Equal(EnvironmentClass.BusinessData, classified["/var/lib/orders/orders.sqlite"].Class, "business class");
        Check.Equal(EnvironmentClass.BusinessData, classified["/home/dev/orders-private/data.bin"].Class, "declared private class");
        Check.Equal(EnvironmentClass.Unknown, classified["/opt/orders/blob.bin"].Class, "unknown class");
        Check.False(classified["/opt/orders/blob.bin"].Included, "unknown change not embedded");

        string json = recipe.ToJson();
        foreach (string forbidden in new[] { "zimu-qorav-4821", "tok_live_9f3a7c2e1b", "class App {}", "id_rsa", ".bash_history", "orders-private", "orders.sqlite", "build.log", "src/app.cs" })
            Check.NotContains(forbidden, json, "recipe JSON must not carry excluded data");
        Check.Contains("DB_PASSWORD", json, "required secret name is allowed without its value");
        Check.True(InputPath.IsDigest(recipe.Id), "recipe id is a digest");

        await inputs.SaveRecipeAsync(recipe);
        Check.True(inputs.TryOpenRecipe(recipe.Id) is { } stored && stored.Id == recipe.Id, "recipe persists and reopens");
    }

    static async Task SecretConfigContentExcluded()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        string token = "ghp_" + new string('x', 36);
        string password = "super-secret-value-123";
        var observation = new EnvironmentObservation
        {
            BaseIdentity = "ubuntu-24.04-x64",
            CheckRef = "orders-check",
            Files =
            [
                new ObservedFileChange("/etc/orders/secrets.conf", FileChangeKind.Added, OpenContent: () => StreamOf($"api_token = {token}\n")),
                new ObservedFileChange("/etc/orders/cred.conf", FileChangeKind.Added, OpenContent: () => StreamOf($"password = {password}\n")),
                new ObservedFileChange("/etc/orders/app.conf", FileChangeKind.Added, OpenContent: () => StreamOf("port = 8080\n")),
            ],
        };

        var result = inputs.CaptureRecipe(observation);
        var recipe = result.Recipe;
        Check.Equal(1, recipe.Configuration.Count, "only the clean config is embedded");
        Check.Equal("/etc/orders/app.conf", recipe.Configuration[0].Path, "clean config kept");
        Check.Equal(2, recipe.Excluded.Credentials, "both secret configs counted as credentials");
        Check.Equal(1, result.Entries.Count(e => e.Path == "/etc/orders/secrets.conf" && !e.Included && (e.Reason ?? "").StartsWith("secret-content:", StringComparison.Ordinal)),
            "classification explains the exclusion by rule");
        string json = recipe.ToJson();
        Check.NotContains(token, json, "token must not enter the template");
        Check.NotContains(password, json, "password must not enter the template");
        Check.NotContains("secrets.conf", json, "excluded config path not embedded");
    }

    static async Task ServiceSecretCommandDropped()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        string url = "postgres://admin:hunter2-db-pass@127.0.0.1:5432/orders";
        var observation = new EnvironmentObservation
        {
            BaseIdentity = "ubuntu-24.04-x64",
            CheckRef = "orders-check",
            Services =
            [
                new ObservedService("db", "psql " + url),
                new ObservedService("api", "dotnet /app/Orders.dll", DependsOn: ["db"]),
            ],
        };

        var result = inputs.CaptureRecipe(observation);
        var recipe = result.Recipe;
        Check.Equal("api", recipe.Services.Single().Name, "service with a secret command is dropped");
        Check.True(recipe.Services.Single().DependsOn is null, "dangling dependency is removed");
        Check.True(recipe.Unrebuildable.Any(i => i.Target == "service:db" && i.Reason.StartsWith("secret-in-command:", StringComparison.Ordinal)),
            "secret command reported as issue");
        Check.True(recipe.Unrebuildable.Any(i => i.Target == "service:api" && i.Reason == "dependency-omitted:db"),
            "omitted dependency reported as issue");
        Check.NotContains("hunter2-db-pass", recipe.ToJson(), "secret URL never enters the recipe");
    }

    static Task RequiresCheckAndBase()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var noCheck = new EnvironmentObservation { BaseIdentity = "ubuntu-24.04-x64" };
        Check.ThrowsCode<RecipeException>(() => inputs.CaptureRecipe(noCheck), InputErrorCodes.RecipeMissingCheck,
            "recipe needs the check it must pass again");
        var noBase = new EnvironmentObservation { BaseIdentity = "", CheckRef = "orders-check" };
        Check.ThrowsCode<RecipeException>(() => inputs.CaptureRecipe(noBase), InputErrorCodes.RecipeMissingBase,
            "recipe needs a base identity");
        return Task.CompletedTask;
    }

    static Task RoundtripAndTamperRejected()
    {
        var captured = new EnvironmentRecipeCapture().Capture(OrdersObservation());
        var recipe = captured.Recipe;
        string json = recipe.ToJson();
        var parsed = EnvironmentRecipe.Parse(json);
        Check.Equal(recipe.Id, parsed.Id, "recipe roundtrips its id");
        Check.Equal(json, parsed.ToJson(), "recipe JSON is canonical");
        Check.Equal(recipe.Id, EnvironmentRecipe.Parse(recipe.ToJson(indented: true)).Id, "indented JSON roundtrips");

        string tampered = json.Replace("ubuntu-24.04-x64", "ubuntu-99.99-x64", StringComparison.Ordinal);
        Check.ThrowsCode<RecipeException>(() => EnvironmentRecipe.Parse(tampered), InputErrorCodes.RecipeDigestMismatch,
            "modified recipe content no longer matches its id");

        string text = "x = 1\n";
        var forbidden = Check.Throws<RecipeException>(
            () => EnvironmentRecipe.Create("ubuntu-24.04-x64", null, "check", null, [],
                [new RecipeFile("/home/dev/.ssh/id_rsa", RecipeFileAction.Write, Fixtures.Sha(text), Fixtures.Utf8(text).Length, false, text)], [], []),
            "credential paths are forbidden in recipes");
        Check.Equal(InputErrorCodes.RecipeForbiddenPath, forbidden.Code, "forbidden path code");

        string secretText = "api_key = ghp_" + new string('y', 36) + "\n";
        var secret = Check.Throws<RecipeException>(
            () => EnvironmentRecipe.Create("ubuntu-24.04-x64", null, "check", null, [],
                [new RecipeFile("/etc/app.conf", RecipeFileAction.Write, Fixtures.Sha(secretText), Fixtures.Utf8(secretText).Length, false, secretText)], [], []),
            "embedded text is scanned on construction");
        Check.Equal(InputErrorCodes.RecipeSecretIncluded, secret.Code, "secret content code");

        var secretEnv = Check.Throws<RecipeException>(
            () => EnvironmentRecipe.Create("ubuntu-24.04-x64", null, "check", null, [], [], [],
                [new RecipeService("api", "run", Environment: ["DB_PASSWORD=plain-value"])]),
            "secret environment values are rejected on construction");
        Check.Equal(InputErrorCodes.RecipeSecretIncluded, secretEnv.Code, "secret environment code");

        Check.ThrowsCode<RecipeException>(
            () => EnvironmentRecipe.Create("ubuntu-24.04-x64", null, null, null, [], [], [], []),
            InputErrorCodes.RecipeMissingCheck, "missing check rejected on construction");
        Check.ThrowsCode<RecipeException>(
            () => EnvironmentRecipe.Create("ubuntu-24.04-x64", null, "check", null, [], [], [],
                [new RecipeService("api", "run", DependsOn: ["missing"])]),
            InputErrorCodes.RecipeServiceDependency, "unknown dependency rejected");
        Check.ThrowsCode<RecipeException>(
            () => EnvironmentRecipe.Create("ubuntu-24.04-x64", null, "check", null, [], [], [],
                [new RecipeService("a", "run", DependsOn: ["b"]), new RecipeService("b", "run", DependsOn: ["a"])]),
            InputErrorCodes.RecipeServiceDependency, "dependency cycle rejected");
        return Task.CompletedTask;
    }

    static RebuildCheckResult OrdersCheck(SimulatedRebuildHost host)
    {
        bool package = host.Packages.Contains("apt:postgresql=16.2");
        bool config = host.Files.TryGetValue("/etc/orders/app.conf", out string? text) && text == "port = 8080\n";
        bool services = host.Started.Contains("db") && host.Started.Contains("api");
        bool ok = package && config && services;
        return new RebuildCheckResult(ok, ok ? "environment reproduced" : "environment does not match");
    }

    static EnvironmentObservation BuildObservation()
    {
        return new EnvironmentObservation
        {
            BaseIdentity = "ubuntu-24.04-x64",
            CheckRef = "orders-check",
            Packages = [new ObservedPackage("apt", "postgresql", "16.2")],
            Files =
            [
                new ObservedFileChange("/etc/orders/app.conf", FileChangeKind.Modified, OpenContent: () => StreamOf("port = 8080\n")),
            ],
            Services =
            [
                new ObservedService("api", "dotnet /app/Orders.dll", DependsOn: ["db"], Ports: [8080]),
                new ObservedService("db", "postgres", Ports: [5432]),
            ],
        };
    }

    static async Task CleanRebuildVerified()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var captured = inputs.CaptureRecipe(BuildObservation());
        var recipe = captured.Recipe;
        var host = new SimulatedRebuildHost { Check = OrdersCheck };

        var verification = await inputs.VerifyRecipeAsync(recipe, host);
        Check.True(verification.Verified, "clean rebuild passes the same check: " + string.Join("; ", verification.Failures.Select(f => f.Target + "=" + f.Reason)));
        Check.Equal(recipe.Id, verification.RecipeId, "verification names the recipe");
        Check.SequenceEqual(Fixtures.Utf8("prepare:ok\npackages:1:ok\nfiles:1:ok\nservices:2:ok\ncheck:passed"),
            Fixtures.Utf8(string.Join('\n', verification.Steps)), "verification steps");
        Check.SequenceEqual(Fixtures.Utf8("db\napi"), Fixtures.Utf8(string.Join('\n', host.Started)), "services start after their dependencies");
        Check.Equal("environment reproduced", verification.CheckDetail, "check detail reported");
        Check.Equal("ubuntu-24.04-x64", host.BaseIdentity, "blank host prepared from the recipe base");

        var second = await inputs.VerifyRecipeAsync(recipe, host);
        Check.True(second.Verified, "verification can repeat");
        Check.Equal(2, host.PrepareCount, "every verification starts from a blank host");

        var noConfig = EnvironmentRecipe.Create(recipe.BaseIdentity, recipe.SourceDigest, recipe.CheckRef, recipe.CheckCommand,
            recipe.Packages, [], recipe.Lockfiles, recipe.Services, recipe.Excluded, recipe.Unrebuildable);
        var missingConfig = await inputs.VerifyRecipeAsync(noConfig, host);
        Check.False(missingConfig.Verified, "rebuild without the config does not pass");
        Check.True(missingConfig.Failures.Any(f => f.Target == "check"), "check failure recorded");
        Check.Equal("environment does not match", missingConfig.CheckDetail, "check detail explains failure");
        Check.True(missingConfig.Steps.Contains("check:failed"), "failed step recorded");

        var noPackage = EnvironmentRecipe.Create(recipe.BaseIdentity, recipe.SourceDigest, recipe.CheckRef, recipe.CheckCommand,
            [], recipe.Configuration, recipe.Lockfiles, recipe.Services, recipe.Excluded, recipe.Unrebuildable);
        var missingPackage = await inputs.VerifyRecipeAsync(noPackage, host);
        Check.False(missingPackage.Verified, "rebuild without the package does not pass");

        host.FailStartService = true;
        var startFailure = await inputs.VerifyRecipeAsync(recipe, host);
        Check.False(startFailure.Verified, "service startup failure is reported");
        Check.Equal("services", startFailure.Failures[0].Target, "failure names the stage");
        Check.True(startFailure.Steps.Contains("services:error"), "error step recorded");
    }
}
