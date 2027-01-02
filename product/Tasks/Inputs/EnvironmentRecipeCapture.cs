// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;

namespace Chrix.Tasks.Inputs;

public sealed class RecipeCaptureOptions
{
    public int MaxEmbeddedTextBytes { get; init; } = 128 * 1024;
    /// <summary>Optional content reader for paths whose <see cref="ObservedFileChange.OpenContent"/> is absent.</summary>
    public Func<string, Stream>? OpenContent { get; init; }
    public bool IncludeLockfiles { get; init; } = true;
    /// <summary>Overrides the built-in lockfile name set when supplied.</summary>
    public IReadOnlyList<string>? LockfileNames { get; init; }
}

/// <summary>Local classification trace for one observed change. Never contains values.</summary>
public sealed record ClassifiedChange(string Path, FileChangeKind Kind, EnvironmentClass Class, bool Included, string? Reason);

public sealed class RecipeCaptureResult
{
    public RecipeCaptureResult(EnvironmentRecipe recipe, IReadOnlyList<ClassifiedChange> entries)
    {
        Recipe = recipe;
        Entries = entries;
    }

    public EnvironmentRecipe Recipe { get; }
    public IReadOnlyList<ClassifiedChange> Entries { get; }
}

/// <summary>
/// Turns an observed environment into a rebuildable recipe. Observed changes are sorted
/// into source, packages (installed packages and lockfiles), system configuration, service
/// start conditions, temporary data, history, credentials and business data. Only packages,
/// configuration, lockfiles and filtered service declarations enter the recipe; everything
/// else is counted and left behind, and embedded content is scanned before inclusion.
/// </summary>
public sealed class EnvironmentRecipeCapture
{
    static readonly HashSet<string> DefaultLockfileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb",
        "packages.lock.json", "cargo.lock", "go.sum", "poetry.lock", "pipfile.lock", "uv.lock",
        "composer.lock", "gemfile.lock", "mix.lock", "pubspec.lock", "flake.lock", "paket.lock",
        "gradle.lockfile", "requirements.lock",
    };

    static readonly HashSet<string> ConfigurationExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".conf", ".cfg", ".ini", ".service", ".socket", ".timer", ".rules",
    };

    static readonly HashSet<string> SourceExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".csproj", ".sln", ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".go", ".rs",
        ".c", ".h", ".cc", ".cpp", ".hpp", ".hh", ".java", ".kt", ".kts", ".rb", ".php", ".swift",
        ".scala", ".lua", ".sh", ".bash", ".ps1", ".md", ".html", ".htm", ".css", ".scss", ".less",
        ".vue", ".svelte", ".sql", ".mk", ".cmake", ".gradle",
    };

    static readonly HashSet<string> SourceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "dockerfile", "makefile", "cmakelists.txt", ".gitignore", ".gitattributes",
    };

    public RecipeCaptureResult Capture(EnvironmentObservation observation, RecipeCaptureOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(observation);
        options ??= new RecipeCaptureOptions();
        if (string.IsNullOrWhiteSpace(observation.BaseIdentity))
            throw new RecipeException(InputErrorCodes.RecipeMissingBase, null, "environment observation needs a base identity");

        List<string> temporaryPaths = NormalizePrefixes(observation.TemporaryPaths);
        List<string> privatePaths = NormalizePrefixes(observation.PrivatePaths);

        var configuration = new List<RecipeFile>();
        var lockfiles = new List<RecipeFile>();
        var issues = new List<RecipeIssue>();
        var classified = new List<ClassifiedChange>();
        int credentials = 0, history = 0, business = 0, temporary = 0, unclassified = 0, unrepresentable = 0;

        foreach (var change in observation.Files)
        {
            string path = EnvironmentPath.Normalize(change.Path);
            EnvironmentClass kind = Classify(path, change.DeclaredClass, temporaryPaths, privatePaths, options);
            bool included = false;
            string? reason;

            switch (kind)
            {
                case EnvironmentClass.Source:
                    reason = "source-not-embedded";
                    break;
                case EnvironmentClass.TemporaryData:
                    temporary++;
                    reason = "temporary-data";
                    break;
                case EnvironmentClass.Credentials:
                    credentials++;
                    reason = "credentials";
                    break;
                case EnvironmentClass.History:
                    history++;
                    reason = "history";
                    break;
                case EnvironmentClass.BusinessData:
                    business++;
                    reason = "business-data";
                    break;
                case EnvironmentClass.Packages:
                case EnvironmentClass.SystemConfiguration:
                {
                    bool isLockfile = kind == EnvironmentClass.Packages;
                    if (isLockfile && !options.IncludeLockfiles)
                    {
                        reason = "lockfiles-disabled";
                        break;
                    }
                    if (change.Kind == FileChangeKind.Deleted)
                    {
                        var deleted = new RecipeFile(path, RecipeFileAction.Delete, null, 0, false);
                        if (isLockfile) lockfiles.Add(deleted);
                        else configuration.Add(deleted);
                        included = true;
                        reason = null;
                        break;
                    }
                    CapturedFile captured = CaptureFile(path, change, options);
                    if (captured.Ok)
                    {
                        if (isLockfile) lockfiles.Add(captured.File!);
                        else configuration.Add(captured.File!);
                        included = true;
                        reason = null;
                    }
                    else if (captured.Failure!.StartsWith("secret-content", StringComparison.Ordinal))
                    {
                        credentials++;
                        reason = captured.Failure;
                    }
                    else
                    {
                        unrepresentable++;
                        reason = captured.Failure;
                        issues.Add(new RecipeIssue(path, captured.Failure));
                    }
                    break;
                }
                default:
                    unclassified++;
                    reason = "unclassified";
                    issues.Add(new RecipeIssue(path, "unclassified"));
                    break;
            }

            classified.Add(new ClassifiedChange(path, change.Kind, kind, included, reason));
        }

        var packages = new List<RecipePackage>();
        foreach (var package in observation.Packages)
        {
            if (string.IsNullOrWhiteSpace(package.Manager) || string.IsNullOrWhiteSpace(package.Name) || string.IsNullOrWhiteSpace(package.Version))
                throw new RecipeException(InputErrorCodes.RecipeInvalid, package.Name ?? "", "observed packages need manager, name and version");
            packages.Add(new RecipePackage(package.Manager, package.Name, package.Version, package.Digest));
        }

        var services = new List<RecipeService>();
        foreach (var observed in observation.Services)
        {
            if (string.IsNullOrWhiteSpace(observed.Name) || string.IsNullOrWhiteSpace(observed.StartCommand))
                throw new RecipeException(InputErrorCodes.RecipeInvalid, observed.Name ?? "service", "observed services need a name and start command");
            string serviceTarget = "service:" + observed.Name;
            if (SensitiveData.ScanText(serviceTarget, observed.StartCommand) is { } commandFinding)
            {
                issues.Add(new RecipeIssue(serviceTarget, "secret-in-command:" + commandFinding.Rule));
                continue;
            }
            string? readiness = observed.ReadinessCommand;
            if (readiness is not null && SensitiveData.ScanText(serviceTarget, readiness) is { } readinessFinding)
            {
                issues.Add(new RecipeIssue(serviceTarget, "secret-in-readiness:" + readinessFinding.Rule));
                readiness = null;
            }
            string? workDirectory = observed.WorkDirectory;
            if (workDirectory is not null && SensitiveData.ScanText(serviceTarget, workDirectory) is { } workFinding)
            {
                issues.Add(new RecipeIssue(serviceTarget, "secret-in-work-directory:" + workFinding.Rule));
                workDirectory = null;
            }

            var environment = new List<string>();
            var requiredSecrets = new List<string>();
            var seenVariables = new HashSet<string>(StringComparer.Ordinal);
            if (observed.Environment is not null)
            {
                foreach (string? entry in observed.Environment)
                {
                    if (string.IsNullOrEmpty(entry)) continue;
                    int equals = entry.IndexOf('=');
                    if (equals <= 0) throw new RecipeException(InputErrorCodes.RecipeInvalid, serviceTarget, "service environment entries must be KEY=value");
                    string key = entry[..equals];
                    string value = entry[(equals + 1)..];
                    if (SensitiveData.IsSecretVariableName(key) || SensitiveData.ScanText(serviceTarget, value) is not null)
                    {
                        if (seenVariables.Add(key)) requiredSecrets.Add(key);
                        continue;
                    }
                    if (seenVariables.Add(key)) environment.Add(entry);
                }
            }

            services.Add(new RecipeService(observed.Name, observed.StartCommand, workDirectory, observed.DependsOn,
                environment.Count == 0 ? null : environment, observed.Ports, readiness,
                requiredSecrets.Count == 0 ? null : requiredSecrets));
        }

        // A service dropped for a secret in its command must not leave dangling dependencies.
        var knownServices = new HashSet<string>(services.Select(s => s.Name), StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < services.Count; i++)
        {
            var service = services[i];
            if (service.DependsOn is null) continue;
            var kept = service.DependsOn.Where(knownServices.Contains).ToList();
            if (kept.Count == service.DependsOn.Count) continue;
            foreach (string missing in service.DependsOn.Where(d => !knownServices.Contains(d)))
                issues.Add(new RecipeIssue("service:" + service.Name, "dependency-omitted:" + missing));
            services[i] = service with { DependsOn = kept.Count == 0 ? null : kept };
        }

        var recipe = EnvironmentRecipe.Create(
            observation.BaseIdentity,
            observation.SourceDigest,
            observation.CheckRef,
            observation.CheckCommand,
            packages,
            configuration,
            lockfiles,
            services,
            new RecipeExclusions(credentials, history, business, temporary, unclassified, unrepresentable),
            issues);
        return new RecipeCaptureResult(recipe, classified);
    }

    static CapturedFile CaptureFile(string path, ObservedFileChange change, RecipeCaptureOptions options)
    {
        byte[] bytes;
        try
        {
            if (change.OpenContent is not null)
            {
                using var stream = change.OpenContent();
                bytes = ReadLimited(stream, options.MaxEmbeddedTextBytes);
            }
            else if (options.OpenContent is not null)
            {
                using var stream = options.OpenContent(path);
                bytes = ReadLimited(stream, options.MaxEmbeddedTextBytes);
            }
            else
            {
                return new CapturedFile(false, null, "content-unavailable");
            }
        }
        catch (IOException)
        {
            return new CapturedFile(false, null, "content-unavailable");
        }
        catch (UnauthorizedAccessException)
        {
            return new CapturedFile(false, null, "content-unavailable");
        }

        if (bytes.Length > options.MaxEmbeddedTextBytes)
            return new CapturedFile(false, null, "too-large");
        if (change.Sha256 is not null)
        {
            string actual = Convert.ToHexStringLower(SHA256.HashData(bytes));
            if (!string.Equals(actual, change.Sha256, StringComparison.Ordinal))
                throw new InputIntegrityException(InputErrorCodes.IntegrityDigestMismatch, path, "observed content does not match its declared digest");
        }
        if (!UnifiedDiff.TryDecodeText(bytes, options.MaxEmbeddedTextBytes, out string text))
            return new CapturedFile(false, null, "not-text");
        if (SensitiveData.ScanText(path, text) is { } finding)
            return new CapturedFile(false, null, "secret-content:" + finding.Rule);
        string sha = Convert.ToHexStringLower(SHA256.HashData(bytes));
        return new CapturedFile(true, new RecipeFile(path, RecipeFileAction.Write, sha, bytes.Length, change.Executable, text), null);
    }

    static byte[] ReadLimited(Stream stream, int maxBytes)
    {
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[81920];
        while (buffer.Length <= maxBytes)
        {
            int want = (int)Math.Min(chunk.Length, maxBytes + 1L - buffer.Length);
            if (want <= 0) break;
            int read = stream.Read(chunk, 0, want);
            if (read == 0) break;
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }

    static EnvironmentClass Classify(string path, EnvironmentClass? declared, List<string> temporaryPaths, List<string> privatePaths,
        RecipeCaptureOptions options)
    {
        if (declared is { } forced) return forced;
        foreach (string prefix in temporaryPaths)
            if (EnvironmentPath.IsUnder(path, prefix)) return EnvironmentClass.TemporaryData;
        foreach (string prefix in privatePaths)
            if (EnvironmentPath.IsUnder(path, prefix)) return EnvironmentClass.BusinessData;
        if (SensitiveData.ClassifyPath(path) is { } finding)
        {
            return finding.Kind switch
            {
                SensitivityKind.TemporaryData => EnvironmentClass.TemporaryData,
                SensitivityKind.History => EnvironmentClass.History,
                SensitivityKind.BusinessData => EnvironmentClass.BusinessData,
                _ => EnvironmentClass.Credentials,
            };
        }

        string stripped = EnvironmentPath.StripRoot(path);
        string[] segments = stripped.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0) return EnvironmentClass.Unknown;
        string name = segments[^1];
        if (IsLockfile(name, options)) return EnvironmentClass.Packages;
        if (IsConfiguration(path, stripped, name)) return EnvironmentClass.SystemConfiguration;
        if (IsSource(name)) return EnvironmentClass.Source;
        return EnvironmentClass.Unknown;
    }

    static bool IsLockfile(string name, RecipeCaptureOptions options) =>
        options.LockfileNames is { } names
            ? names.Any(n => string.Equals(n, name, StringComparison.OrdinalIgnoreCase))
            : DefaultLockfileNames.Contains(name);

    static bool IsConfiguration(string path, string stripped, string name)
    {
        string strippedLower = stripped.ToLowerInvariant();
        if (path.StartsWith('/'))
        {
            if (strippedLower.StartsWith("etc/", StringComparison.Ordinal) ||
                strippedLower.StartsWith("usr/local/etc/", StringComparison.Ordinal) ||
                strippedLower.StartsWith("usr/lib/systemd/", StringComparison.Ordinal) ||
                strippedLower.Contains("/.config/", StringComparison.Ordinal))
                return true;
        }
        else if (path.StartsWith("~/", StringComparison.Ordinal))
        {
            if (strippedLower.StartsWith(".config/", StringComparison.Ordinal) ||
                strippedLower.StartsWith(".local/share/systemd/", StringComparison.Ordinal))
                return true;
        }
        else if (strippedLower.StartsWith("etc/", StringComparison.Ordinal) ||
                 strippedLower.StartsWith("config/", StringComparison.Ordinal) ||
                 strippedLower.StartsWith("conf/", StringComparison.Ordinal))
        {
            return true;
        }
        return ConfigurationExtensions.Contains(Path.GetExtension(name));
    }

    static bool IsSource(string name) =>
        SourceExtensions.Contains(Path.GetExtension(name)) || SourceNames.Contains(name);

    static List<string> NormalizePrefixes(IReadOnlyList<string>? paths)
    {
        var list = new List<string>();
        if (paths is null) return list;
        foreach (string path in paths) list.Add(EnvironmentPath.Normalize(path));
        return list;
    }

    readonly record struct CapturedFile(bool Ok, RecipeFile? File, string? Failure);
}
