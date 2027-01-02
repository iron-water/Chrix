// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using System.Text;

namespace Chrix.Tasks.Inputs;

public sealed record RebuildCheckResult(bool Passed, string? Detail = null);

/// <summary>
/// The host side of a clean rebuild: a blank environment matching the recipe's base
/// identity, package installation, configuration, service startup and the trusted check.
/// The concrete WHP/guest host from P1 implements this; tests use a strict in-process host.
/// </summary>
public interface IRebuildHost
{
    ValueTask PrepareAsync(EnvironmentRecipe recipe, CancellationToken cancellationToken = default);
    ValueTask InstallPackagesAsync(IReadOnlyList<RecipePackage> packages, CancellationToken cancellationToken = default);
    ValueTask ApplyFileAsync(RecipeFile file, CancellationToken cancellationToken = default);
    ValueTask StartServiceAsync(RecipeService service, CancellationToken cancellationToken = default);
    ValueTask<RebuildCheckResult> RunCheckAsync(EnvironmentRecipe recipe, CancellationToken cancellationToken = default);
}

public sealed class RecipeVerification
{
    public RecipeVerification(bool verified, string recipeId, IReadOnlyList<string> steps, IReadOnlyList<RecipeIssue> failures,
        string? checkDetail)
    {
        Verified = verified;
        RecipeId = recipeId;
        Steps = steps;
        Failures = failures;
        CheckDetail = checkDetail;
    }

    public bool Verified { get; }
    public string RecipeId { get; }
    public IReadOnlyList<string> Steps { get; }
    public IReadOnlyList<RecipeIssue> Failures { get; }
    public string? CheckDetail { get; }
}

/// <summary>
/// Rebuilds a recipe into a blank environment through <see cref="IRebuildHost"/> and
/// requires the recipe's own trusted check to pass again. Recipes are validated first:
/// a recipe carrying forbidden paths or secret-shaped content is never sent to a host.
/// </summary>
public sealed class RecipeVerifier
{
    readonly IRebuildHost host;

    public RecipeVerifier(IRebuildHost host)
    {
        this.host = host ?? throw new ArgumentNullException(nameof(host));
    }

    public static IReadOnlyList<RecipeIssue> Validate(EnvironmentRecipe recipe)
    {
        ArgumentNullException.ThrowIfNull(recipe);
        var problems = new List<RecipeIssue>();
        if (string.IsNullOrWhiteSpace(recipe.BaseIdentity)) problems.Add(new RecipeIssue("recipe", "base-missing"));
        if (recipe.SourceDigest is not null && !InputPath.IsDigest(recipe.SourceDigest)) problems.Add(new RecipeIssue("recipe", "source-digest-invalid"));
        if (string.IsNullOrWhiteSpace(recipe.CheckRef) && string.IsNullOrWhiteSpace(recipe.CheckCommand)) problems.Add(new RecipeIssue("check", "missing"));

        foreach (var package in recipe.Packages)
        {
            if (string.IsNullOrWhiteSpace(package.Manager) || string.IsNullOrWhiteSpace(package.Name) || string.IsNullOrWhiteSpace(package.Version))
                problems.Add(new RecipeIssue("package:" + package.Name, "incomplete"));
        }

        var paths = new HashSet<string>(StringComparer.Ordinal);
        foreach (var file in recipe.Configuration.Concat(recipe.Lockfiles))
        {
            string path;
            try
            {
                path = EnvironmentPath.Normalize(file.Path);
            }
            catch (InputPathException e)
            {
                problems.Add(new RecipeIssue(file.Path, "invalid-path:" + e.Code));
                continue;
            }
            if (!paths.Add(path)) problems.Add(new RecipeIssue(path, "duplicate-path"));
            if (SensitiveData.ClassifyPath(path) is { } location)
                problems.Add(new RecipeIssue(path, "forbidden-path:" + location.Rule));
            if (file.Action == RecipeFileAction.Delete)
            {
                if (file.Text is not null || file.Sha256 is not null || file.Length != 0)
                    problems.Add(new RecipeIssue(path, "delete-carries-content"));
                continue;
            }
            if (file.Text is null)
            {
                problems.Add(new RecipeIssue(path, "missing-content"));
                continue;
            }
            if (SensitiveData.ScanText(path, file.Text) is { } secret)
                problems.Add(new RecipeIssue(path, "secret-content:" + secret.Rule));
            byte[] bytes = Encoding.UTF8.GetBytes(file.Text);
            string sha = Convert.ToHexStringLower(SHA256.HashData(bytes));
            if (!string.Equals(file.Sha256, sha, StringComparison.Ordinal) || file.Length != bytes.Length)
                problems.Add(new RecipeIssue(path, "digest-mismatch"));
        }

        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var service in recipe.Services)
        {
            if (string.IsNullOrWhiteSpace(service.Name) || string.IsNullOrWhiteSpace(service.StartCommand))
                problems.Add(new RecipeIssue("service:" + service.Name, "incomplete"));
            if (!names.Add(service.Name)) problems.Add(new RecipeIssue("service:" + service.Name, "duplicate-service"));
            if (SensitiveData.ScanText("service:" + service.Name, service.StartCommand) is { } finding)
                problems.Add(new RecipeIssue("service:" + service.Name, "secret-content:" + finding.Rule));
            if (service.Environment is not null)
            {
                foreach (string entry in service.Environment)
                {
                    int equals = entry.IndexOf('=');
                    if (equals <= 0)
                    {
                        problems.Add(new RecipeIssue("service:" + service.Name, "invalid-environment"));
                        continue;
                    }
                    string key = entry[..equals];
                    string value = entry[(equals + 1)..];
                    if (SensitiveData.IsSecretVariableName(key) || SensitiveData.ScanText("service:" + service.Name, value) is not null)
                        problems.Add(new RecipeIssue("service:" + service.Name, "secret-environment:" + key));
                }
            }
            if (service.DependsOn is not null)
            {
                foreach (string dependency in service.DependsOn)
                    if (!string.Equals(dependency, service.Name, StringComparison.OrdinalIgnoreCase) &&
                        !recipe.Services.Any(other => string.Equals(other.Name, dependency, StringComparison.OrdinalIgnoreCase)))
                        problems.Add(new RecipeIssue("service:" + service.Name, "unknown-dependency:" + dependency));
            }
        }
        if (HasCycle(recipe.Services)) problems.Add(new RecipeIssue("services", "dependency-cycle"));
        return problems;
    }

    static bool HasCycle(IReadOnlyList<RecipeService> services)
    {
        var byName = new Dictionary<string, RecipeService>(StringComparer.OrdinalIgnoreCase);
        foreach (var service in services) byName[service.Name] = service;
        var state = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var service in services)
            if (Visit(service, byName, state)) return true;
        return false;
    }

    static bool Visit(RecipeService service, Dictionary<string, RecipeService> byName, Dictionary<string, int> state)
    {
        if (state.TryGetValue(service.Name, out int current)) return current == 1;
        state[service.Name] = 1;
        if (service.DependsOn is not null)
        {
            foreach (string dependency in service.DependsOn)
            {
                if (byName.TryGetValue(dependency, out var next) && Visit(next, byName, state)) return true;
            }
        }
        state[service.Name] = 2;
        return false;
    }

    public async ValueTask<RecipeVerification> VerifyAsync(EnvironmentRecipe recipe, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(recipe);
        var steps = new List<string>();
        var failures = new List<RecipeIssue>();
        foreach (var problem in Validate(recipe)) failures.Add(problem);
        if (failures.Count > 0) return new RecipeVerification(false, recipe.Id, steps, failures, null);

        string? checkDetail = null;
        string stage = "prepare";
        try
        {
            await host.PrepareAsync(recipe, cancellationToken).ConfigureAwait(false);
            steps.Add("prepare:ok");
            stage = "packages";
            await host.InstallPackagesAsync(recipe.Packages, cancellationToken).ConfigureAwait(false);
            steps.Add($"packages:{recipe.Packages.Count}:ok");
            stage = "files";
            foreach (var file in recipe.Configuration)
                await host.ApplyFileAsync(file, cancellationToken).ConfigureAwait(false);
            steps.Add($"files:{recipe.Configuration.Count}:ok");
            stage = "services";
            var ordered = OrderServices(recipe.Services);
            foreach (var service in ordered)
                await host.StartServiceAsync(service, cancellationToken).ConfigureAwait(false);
            steps.Add($"services:{ordered.Count}:ok");
            stage = "check";
            RebuildCheckResult? check = await host.RunCheckAsync(recipe, cancellationToken).ConfigureAwait(false);
            if (check is null)
            {
                failures.Add(new RecipeIssue("check", "no-result"));
                steps.Add("check:no-result");
            }
            else
            {
                checkDetail = check.Detail;
                if (!check.Passed)
                {
                    failures.Add(new RecipeIssue("check", check.Detail ?? "failed"));
                    steps.Add("check:failed");
                }
                else
                {
                    steps.Add("check:passed");
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception e)
        {
            failures.Add(new RecipeIssue(stage, e.GetType().Name + ": " + e.Message));
            steps.Add(stage + ":error");
        }
        return new RecipeVerification(failures.Count == 0, recipe.Id, steps, failures, checkDetail);
    }

    static List<RecipeService> OrderServices(IReadOnlyList<RecipeService> services)
    {
        var ordered = new List<RecipeService>(services.Count);
        var started = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (ordered.Count < services.Count)
        {
            RecipeService? next = null;
            foreach (var service in services)
            {
                if (started.Contains(service.Name)) continue;
                bool ready = true;
                if (service.DependsOn is not null)
                {
                    foreach (string dependency in service.DependsOn)
                        if (!started.Contains(dependency))
                        {
                            ready = false;
                            break;
                        }
                }
                if (!ready) continue;
                if (next is null || string.CompareOrdinal(service.Name, next.Name) < 0) next = service;
            }
            if (next is null) break;
            started.Add(next.Name);
            ordered.Add(next);
        }
        return ordered;
    }
}
