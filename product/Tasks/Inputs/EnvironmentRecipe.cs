// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Chrix.Tasks.Inputs;

/// <summary>How an observed environment change is categorized before a recipe is extracted.</summary>
public enum EnvironmentClass
{
    Source = 0,
    Packages = 1,
    SystemConfiguration = 2,
    ServiceStart = 3,
    TemporaryData = 4,
    History = 5,
    Credentials = 6,
    BusinessData = 7,
    Unknown = 8,
}

public enum FileChangeKind
{
    Added = 0,
    Modified = 1,
    Deleted = 2,
}

/// <summary>
/// One file change recorded while a task ran. Content is optional and read only when a
/// file qualifies for the recipe; sensitive categories are never read into the template.
/// </summary>
public sealed record ObservedFileChange(
    string Path,
    FileChangeKind Kind,
    long Length = 0,
    string? Sha256 = null,
    bool Executable = false,
    Func<Stream>? OpenContent = null,
    EnvironmentClass? DeclaredClass = null);

public sealed record ObservedPackage(string Manager, string Name, string Version, string? Digest = null);

public sealed record ObservedService(
    string Name,
    string StartCommand,
    string? WorkDirectory = null,
    IReadOnlyList<string>? DependsOn = null,
    IReadOnlyList<string>? Environment = null,
    IReadOnlyList<int>? Ports = null,
    string? ReadinessCommand = null);

/// <summary>Everything observed while one environment was prepared; the input to recipe capture.</summary>
public sealed class EnvironmentObservation
{
    /// <summary>Base environment identity, for example "ubuntu-24.04-x64".</summary>
    public string BaseIdentity { get; init; } = "";
    /// <summary>Digest of the source input snapshot the environment started from, when known.</summary>
    public string? SourceDigest { get; init; }
    /// <summary>Trusted check definition the rebuilt environment must pass again.</summary>
    public string? CheckRef { get; init; }
    public string? CheckCommand { get; init; }
    public IReadOnlyList<ObservedFileChange> Files { get; init; } = [];
    public IReadOnlyList<ObservedPackage> Packages { get; init; } = [];
    public IReadOnlyList<ObservedService> Services { get; init; } = [];
    /// <summary>Caller-declared temporary paths (never embedded).</summary>
    public IReadOnlyList<string>? TemporaryPaths { get; init; }
    /// <summary>Caller-declared private or business data paths (never embedded).</summary>
    public IReadOnlyList<string>? PrivatePaths { get; init; }
}

public enum RecipeFileAction
{
    Write = 0,
    Delete = 1,
}

public sealed record RecipePackage(string Manager, string Name, string Version, string? Digest = null);

/// <summary>A configuration or lockfile entry that is fully representable in the recipe.</summary>
public sealed record RecipeFile(
    string Path,
    RecipeFileAction Action,
    string? Sha256,
    long Length,
    bool Executable,
    string? Text = null);

/// <summary>A service start condition. Secret environment values are replaced by names in <see cref="RequiredSecrets"/>.</summary>
public sealed record RecipeService(
    string Name,
    string StartCommand,
    string? WorkDirectory = null,
    IReadOnlyList<string>? DependsOn = null,
    IReadOnlyList<string>? Environment = null,
    IReadOnlyList<int>? Ports = null,
    string? ReadinessCommand = null,
    IReadOnlyList<string>? RequiredSecrets = null);

/// <summary>Something that could not be represented in the recipe and stays local to the original environment.</summary>
public sealed record RecipeIssue(string Target, string Reason);

/// <summary>Counts of observed items kept out of the template, by category. No paths or values.</summary>
public sealed record RecipeExclusions(
    int Credentials = 0,
    int History = 0,
    int BusinessData = 0,
    int TemporaryData = 0,
    int Unclassified = 0,
    int Unrepresentable = 0);

/// <summary>
/// A versioned, rebuildable environment recipe. Construction validates that embedded text,
/// paths and service declarations cannot carry credentials, shell history, business data or
/// temporary files; the JSON encoding is canonical and self-addressed by <see cref="Id"/>.
/// </summary>
public sealed class EnvironmentRecipe
{
    public const string Schema = "chrix.environment-recipe/1";

    readonly RecipePackage[] packages;
    readonly RecipeFile[] configuration;
    readonly RecipeFile[] lockfiles;
    readonly RecipeService[] services;
    readonly RecipeIssue[] unrebuildable;

    EnvironmentRecipe(string id, string baseIdentity, string? sourceDigest, string? checkRef, string? checkCommand,
        RecipePackage[] packages, RecipeFile[] configuration, RecipeFile[] lockfiles, RecipeService[] services,
        RecipeExclusions excluded, RecipeIssue[] unrebuildable)
    {
        Id = id;
        BaseIdentity = baseIdentity;
        SourceDigest = sourceDigest;
        CheckRef = checkRef;
        CheckCommand = checkCommand;
        this.packages = packages;
        this.configuration = configuration;
        this.lockfiles = lockfiles;
        this.services = services;
        Excluded = excluded;
        this.unrebuildable = unrebuildable;
    }

    public string Id { get; }
    public string BaseIdentity { get; }
    public string? SourceDigest { get; }
    public string? CheckRef { get; }
    public string? CheckCommand { get; }
    public IReadOnlyList<RecipePackage> Packages => packages;
    public IReadOnlyList<RecipeFile> Configuration => configuration;
    public IReadOnlyList<RecipeFile> Lockfiles => lockfiles;
    public IReadOnlyList<RecipeService> Services => services;
    public RecipeExclusions Excluded { get; }
    public IReadOnlyList<RecipeIssue> Unrebuildable => unrebuildable;

    public static EnvironmentRecipe Create(
        string baseIdentity,
        string? sourceDigest,
        string? checkRef,
        string? checkCommand,
        IEnumerable<RecipePackage> packages,
        IEnumerable<RecipeFile> configuration,
        IEnumerable<RecipeFile> lockfiles,
        IEnumerable<RecipeService> services,
        RecipeExclusions? excluded = null,
        IEnumerable<RecipeIssue>? unrebuildable = null)
    {
        if (string.IsNullOrWhiteSpace(baseIdentity))
            throw new RecipeException(InputErrorCodes.RecipeMissingBase, null, "environment recipe needs a base identity");
        if (sourceDigest is not null && !InputPath.IsDigest(sourceDigest))
            throw new RecipeException(InputErrorCodes.RecipeInvalid, "sourceDigest", "recipe source digest must be a lowercase SHA-256 hex digest");
        string? normalizedRef = string.IsNullOrWhiteSpace(checkRef) ? null : checkRef.Trim();
        string? normalizedCommand = string.IsNullOrWhiteSpace(checkCommand) ? null : checkCommand;
        if (normalizedRef is null && normalizedCommand is null)
            throw new RecipeException(InputErrorCodes.RecipeMissingCheck, null, "environment recipe needs the check it must pass again");

        var packageList = ValidatePackages(packages);
        var seenPaths = new HashSet<string>(StringComparer.Ordinal);
        var seenFolded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var configurationList = ValidateFiles(configuration, seenPaths, seenFolded);
        var lockfileList = ValidateFiles(lockfiles, seenPaths, seenFolded);
        var serviceList = ValidateServices(services);

        var issues = new List<RecipeIssue>();
        if (unrebuildable is not null)
        {
            foreach (RecipeIssue? issue in unrebuildable)
            {
                if (issue is null) throw new RecipeException(InputErrorCodes.RecipeInvalid, null, "recipe contains a null unrebuildable item");
                if (string.IsNullOrWhiteSpace(issue.Target) || string.IsNullOrWhiteSpace(issue.Reason))
                    throw new RecipeException(InputErrorCodes.RecipeInvalid, issue.Target ?? "", "unrebuildable items need a target and a reason");
                if (SensitiveData.ScanText(issue.Target, issue.Target) is { } finding)
                    throw new RecipeException(InputErrorCodes.RecipeSecretIncluded, issue.Target, $"unrebuildable target matches {finding.Rule}");
                issues.Add(issue);
            }
        }
        issues.Sort(static (a, b) =>
        {
            int order = string.CompareOrdinal(a.Target, b.Target);
            return order != 0 ? order : string.CompareOrdinal(a.Reason, b.Reason);
        });

        RecipeExclusions exclusions = excluded ?? new RecipeExclusions();
        if (exclusions.Credentials < 0 || exclusions.History < 0 || exclusions.BusinessData < 0 ||
            exclusions.TemporaryData < 0 || exclusions.Unclassified < 0 || exclusions.Unrepresentable < 0)
            throw new RecipeException(InputErrorCodes.RecipeInvalid, null, "recipe exclusion counts must not be negative");

        return Build(IdFor(baseIdentity, sourceDigest, normalizedRef, normalizedCommand, packageList, configurationList,
            lockfileList, serviceList, exclusions, issues), baseIdentity, sourceDigest, normalizedRef, normalizedCommand,
            packageList, configurationList, lockfileList, serviceList, exclusions, issues.ToArray());
    }

    static EnvironmentRecipe Build(string id, string baseIdentity, string? sourceDigest, string? checkRef, string? checkCommand,
        RecipePackage[] packages, RecipeFile[] configuration, RecipeFile[] lockfiles, RecipeService[] services,
        RecipeExclusions excluded, RecipeIssue[] unrebuildable) =>
        new(id, baseIdentity, sourceDigest, checkRef, checkCommand, packages, configuration, lockfiles, services, excluded, unrebuildable);

    static RecipePackage[] ValidatePackages(IEnumerable<RecipePackage> packages)
    {
        var list = new List<RecipePackage>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (RecipePackage? package in packages)
        {
            if (package is null) throw new RecipeException(InputErrorCodes.RecipeInvalid, null, "recipe contains a null package");
            if (string.IsNullOrWhiteSpace(package.Manager) || string.IsNullOrWhiteSpace(package.Name) || string.IsNullOrWhiteSpace(package.Version))
                throw new RecipeException(InputErrorCodes.RecipeInvalid, package.Name ?? "", "recipe packages need manager, name and version");
            if (!seen.Add(package.Manager + "\n" + package.Name))
                throw new RecipeException(InputErrorCodes.RecipeInvalid, package.Name, $"package '{package.Name}' is declared more than once");
            list.Add(new RecipePackage(package.Manager.Trim(), package.Name.Trim(), package.Version.Trim(), package.Digest));
        }
        list.Sort(static (a, b) =>
        {
            int order = string.CompareOrdinal(a.Manager, b.Manager);
            if (order != 0) return order;
            order = string.CompareOrdinal(a.Name, b.Name);
            return order != 0 ? order : string.CompareOrdinal(a.Version, b.Version);
        });
        return [.. list];
    }

    static RecipeFile[] ValidateFiles(IEnumerable<RecipeFile> files, HashSet<string> seenPaths, HashSet<string> seenFolded)
    {
        var list = new List<RecipeFile>();
        foreach (RecipeFile? file in files)
        {
            if (file is null) throw new RecipeException(InputErrorCodes.RecipeInvalid, null, "recipe contains a null file entry");
            string path = EnvironmentPath.Normalize(file.Path);
            if (SensitiveData.ClassifyPath(path) is { } finding)
                throw new RecipeException(InputErrorCodes.RecipeForbiddenPath, path, $"'{path}' is forbidden in a recipe ({finding.Rule})");
            if (!seenPaths.Add(path) || !seenFolded.Add(path))
                throw new RecipeException(InputErrorCodes.RecipeInvalid, path, $"'{path}' is declared more than once in the recipe");
            if (file.Action == RecipeFileAction.Delete)
            {
                if (file.Text is not null || file.Sha256 is not null || file.Length != 0 || file.Executable)
                    throw new RecipeException(InputErrorCodes.RecipeInvalid, path, $"deleted entry '{path}' must not carry content");
                list.Add(new RecipeFile(path, RecipeFileAction.Delete, null, 0, false));
                continue;
            }
            if (file.Action != RecipeFileAction.Write)
                throw new RecipeException(InputErrorCodes.RecipeInvalid, path, $"entry '{path}' has an unknown action");
            if (file.Text is null)
                throw new RecipeException(InputErrorCodes.RecipeInvalid, path, $"entry '{path}' has no embedded text");
            if (SensitiveData.ScanText(path, file.Text) is { } secret)
                throw new RecipeException(InputErrorCodes.RecipeSecretIncluded, path, $"embedded text for '{path}' matches {secret.Rule}");
            byte[] bytes = Encoding.UTF8.GetBytes(file.Text);
            string sha = Convert.ToHexStringLower(SHA256.HashData(bytes));
            if (!string.Equals(file.Sha256, sha, StringComparison.Ordinal) || file.Length != bytes.Length)
                throw new RecipeException(InputErrorCodes.RecipeInvalid, path, $"digest or length for '{path}' does not match its embedded text");
            list.Add(new RecipeFile(path, RecipeFileAction.Write, sha, bytes.Length, file.Executable, file.Text));
        }
        list.Sort(static (a, b) => string.CompareOrdinal(a.Path, b.Path));
        return [.. list];
    }

    static RecipeService[] ValidateServices(IEnumerable<RecipeService> services)
    {
        var list = new List<RecipeService>();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (RecipeService? service in services)
        {
            if (service is null) throw new RecipeException(InputErrorCodes.RecipeInvalid, null, "recipe contains a null service");
            if (string.IsNullOrWhiteSpace(service.Name))
                throw new RecipeException(InputErrorCodes.RecipeInvalid, null, "recipe services need a name");
            if (string.IsNullOrWhiteSpace(service.StartCommand))
                throw new RecipeException(InputErrorCodes.RecipeInvalid, service.Name, $"service '{service.Name}' needs a start command");
            if (!names.Add(service.Name))
                throw new RecipeException(InputErrorCodes.RecipeInvalid, service.Name, $"service '{service.Name}' is declared more than once");
            string name = service.Name.Trim();
            string command = service.StartCommand;
            if (SensitiveData.ScanText("service:" + name, command) is { } commandFinding)
                throw new RecipeException(InputErrorCodes.RecipeSecretIncluded, "service:" + name, $"start command for '{name}' matches {commandFinding.Rule}");
            if (service.WorkDirectory is not null && SensitiveData.ScanText("service:" + name, service.WorkDirectory) is { } workFinding)
                throw new RecipeException(InputErrorCodes.RecipeSecretIncluded, "service:" + name, $"work directory for '{name}' matches {workFinding.Rule}");
            if (service.ReadinessCommand is not null && SensitiveData.ScanText("service:" + name, service.ReadinessCommand) is { } readyFinding)
                throw new RecipeException(InputErrorCodes.RecipeSecretIncluded, "service:" + name, $"readiness command for '{name}' matches {readyFinding.Rule}");

            var environment = new List<string>();
            var seenVariables = new HashSet<string>(StringComparer.Ordinal);
            if (service.Environment is not null)
            {
                foreach (string? entry in service.Environment)
                {
                    if (string.IsNullOrEmpty(entry)) throw new RecipeException(InputErrorCodes.RecipeInvalid, "service:" + name, "empty environment entry");
                    int equals = entry.IndexOf('=');
                    if (equals <= 0) throw new RecipeException(InputErrorCodes.RecipeInvalid, "service:" + name, $"environment entry for '{name}' must be KEY=value");
                    string key = entry[..equals];
                    string value = entry[(equals + 1)..];
                    if (SensitiveData.IsSecretVariableName(key) || SensitiveData.ScanText("service:" + name, value) is not null)
                        throw new RecipeException(InputErrorCodes.RecipeSecretIncluded, "service:" + name, $"environment value for '{key}' must be passed as a required secret name, not a value");
                    if (!seenVariables.Add(key))
                        throw new RecipeException(InputErrorCodes.RecipeInvalid, "service:" + name, $"environment variable '{key}' is declared more than once");
                    environment.Add(entry);
                }
            }
            environment.Sort(StringComparer.Ordinal);

            var requiredSecrets = new List<string>();
            if (service.RequiredSecrets is not null)
            {
                var seenSecrets = new HashSet<string>(StringComparer.Ordinal);
                foreach (string? secret in service.RequiredSecrets)
                {
                    if (string.IsNullOrWhiteSpace(secret))
                        throw new RecipeException(InputErrorCodes.RecipeInvalid, "service:" + name, "required secret names must not be empty");
                    if (seenSecrets.Add(secret)) requiredSecrets.Add(secret);
                }
            }
            requiredSecrets.Sort(StringComparer.Ordinal);

            var dependsOn = new List<string>();
            if (service.DependsOn is not null)
            {
                var seenDependencies = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string? dependency in service.DependsOn)
                {
                    if (string.IsNullOrWhiteSpace(dependency))
                        throw new RecipeException(InputErrorCodes.RecipeServiceDependency, "service:" + name, $"service '{name}' has an empty dependency");
                    if (string.Equals(dependency, name, StringComparison.OrdinalIgnoreCase))
                        throw new RecipeException(InputErrorCodes.RecipeServiceDependency, "service:" + name, $"service '{name}' depends on itself");
                    if (seenDependencies.Add(dependency)) dependsOn.Add(dependency);
                }
            }
            dependsOn.Sort(StringComparer.Ordinal);

            var ports = new List<int>();
            if (service.Ports is not null)
            {
                foreach (int port in service.Ports)
                {
                    if (port is < 1 or > 65535)
                        throw new RecipeException(InputErrorCodes.RecipeInvalid, "service:" + name, $"service '{name}' declares an invalid port");
                    if (!ports.Contains(port)) ports.Add(port);
                }
                ports.Sort();
            }

            list.Add(new RecipeService(name, command, service.WorkDirectory,
                dependsOn.Count == 0 ? null : dependsOn,
                environment.Count == 0 ? null : environment,
                ports.Count == 0 ? null : ports,
                service.ReadinessCommand,
                requiredSecrets.Count == 0 ? null : requiredSecrets));
        }

        list.Sort(static (a, b) => string.CompareOrdinal(a.Name, b.Name));
        ValidateDependencies(list);
        return [.. list];
    }

    static void ValidateDependencies(List<RecipeService> services)
    {
        var byName = new Dictionary<string, RecipeService>(StringComparer.OrdinalIgnoreCase);
        foreach (var service in services) byName.Add(service.Name, service);
        foreach (var service in services)
        {
            if (service.DependsOn is null) continue;
            foreach (string dependency in service.DependsOn)
                if (!byName.ContainsKey(dependency))
                    throw new RecipeException(InputErrorCodes.RecipeServiceDependency, "service:" + service.Name,
                        $"service '{service.Name}' depends on unknown service '{dependency}'");
        }
        var state = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var service in services) Visit(service, byName, state);
    }

    static void Visit(RecipeService service, Dictionary<string, RecipeService> byName, Dictionary<string, int> state)
    {
        if (state.TryGetValue(service.Name, out int current))
        {
            if (current == 1)
                throw new RecipeException(InputErrorCodes.RecipeServiceDependency, "service:" + service.Name,
                    $"service dependency cycle includes '{service.Name}'");
            return;
        }
        state[service.Name] = 1;
        if (service.DependsOn is not null)
            foreach (string dependency in service.DependsOn)
                Visit(byName[dependency], byName, state);
        state[service.Name] = 2;
    }

    public string ToJson(bool indented = false)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = indented }))
        {
            writer.WriteStartObject();
            WriteBody(writer, BaseIdentity, SourceDigest, CheckRef, CheckCommand, packages, configuration, lockfiles,
                services, Excluded, unrebuildable);
            writer.WriteString("id", Id);
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    public static EnvironmentRecipe Parse(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) throw new RecipeException(InputErrorCodes.RecipeInvalid, null, "recipe JSON is empty");
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 24 });
        }
        catch (JsonException e)
        {
            throw new RecipeException(InputErrorCodes.RecipeInvalid, null, "recipe JSON is malformed", e);
        }
        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw new RecipeException(InputErrorCodes.RecipeInvalid, null, "recipe root must be an object");
            if (RequiredString(root, "schema") != Schema)
                throw new RecipeException(InputErrorCodes.RecipeInvalid, null, $"recipe schema must be '{Schema}'");
            string baseIdentity = RequiredString(root, "baseIdentity");
            string? sourceDigest = NullableString(root, "sourceDigest");
            string? checkRef = NullableString(root, "checkRef");
            string? checkCommand = NullableString(root, "checkCommand");

            var packages = new List<RecipePackage>();
            foreach (var item in OptionalArray(root, "packages"))
            {
                packages.Add(new RecipePackage(RequiredString(item, "manager"), RequiredString(item, "name"),
                    RequiredString(item, "version"), NullableString(item, "digest")));
            }
            var configuration = ParseFiles(root, "configuration");
            var lockfiles = ParseFiles(root, "lockfiles");
            var services = new List<RecipeService>();
            foreach (var item in OptionalArray(root, "services"))
            {
                string name = RequiredString(item, "name");
                string start = RequiredString(item, "startCommand");
                string? workDirectory = NullableString(item, "workDirectory");
                string? readiness = NullableString(item, "readinessCommand");
                var dependsOn = StringArray(item, "dependsOn");
                var environment = StringArray(item, "environment");
                var requiredSecrets = StringArray(item, "requiredSecrets");
                var ports = new List<int>();
                if (item.TryGetProperty("ports", out var portElement) && portElement.ValueKind != JsonValueKind.Null)
                {
                    if (portElement.ValueKind != JsonValueKind.Array) throw new RecipeException(InputErrorCodes.RecipeInvalid, name, $"service '{name}' ports must be an array");
                    foreach (var port in portElement.EnumerateArray())
                    {
                        if (port.ValueKind != JsonValueKind.Number || !port.TryGetInt32(out int value))
                            throw new RecipeException(InputErrorCodes.RecipeInvalid, name, $"service '{name}' ports must be integers");
                        ports.Add(value);
                    }
                }
                services.Add(new RecipeService(name, start, workDirectory,
                    dependsOn.Count == 0 ? null : dependsOn, environment.Count == 0 ? null : environment,
                    ports.Count == 0 ? null : ports, readiness, requiredSecrets.Count == 0 ? null : requiredSecrets));
            }

            RecipeExclusions exclusions = new();
            if (root.TryGetProperty("excluded", out var excludedElement) && excludedElement.ValueKind != JsonValueKind.Null)
            {
                if (excludedElement.ValueKind != JsonValueKind.Object) throw new RecipeException(InputErrorCodes.RecipeInvalid, null, "recipe excluded must be an object");
                exclusions = new RecipeExclusions(
                    OptionalInt(excludedElement, "credentials"),
                    OptionalInt(excludedElement, "history"),
                    OptionalInt(excludedElement, "businessData"),
                    OptionalInt(excludedElement, "temporaryData"),
                    OptionalInt(excludedElement, "unclassified"),
                    OptionalInt(excludedElement, "unrepresentable"));
            }
            var issues = new List<RecipeIssue>();
            foreach (var item in OptionalArray(root, "unrebuildable"))
                issues.Add(new RecipeIssue(RequiredString(item, "target"), RequiredString(item, "reason")));

            var recipe = Create(baseIdentity, sourceDigest, checkRef, checkCommand, packages, configuration, lockfiles, services, exclusions, issues);
            if (root.TryGetProperty("id", out var idElement))
            {
                string? declared = idElement.ValueKind == JsonValueKind.String ? idElement.GetString() : null;
                if (!string.Equals(declared, recipe.Id, StringComparison.Ordinal))
                    throw new RecipeException(InputErrorCodes.RecipeDigestMismatch, null, "recipe id does not match its contents");
            }
            return recipe;
        }
    }

    static List<RecipeFile> ParseFiles(JsonElement root, string name)
    {
        var files = new List<RecipeFile>();
        foreach (var item in OptionalArray(root, name))
        {
            string path = RequiredString(item, "path");
            string actionText = RequiredString(item, "action");
            RecipeFileAction action = actionText switch
            {
                "write" => RecipeFileAction.Write,
                "delete" => RecipeFileAction.Delete,
                _ => throw new RecipeException(InputErrorCodes.RecipeInvalid, path, $"entry '{path}' has unknown action '{actionText}'"),
            };
            string? sha = NullableString(item, "sha256");
            long length = OptionalLong(item, "length");
            bool executable = item.TryGetProperty("executable", out var flag) && flag.ValueKind == JsonValueKind.True;
            string? text = NullableString(item, "text");
            files.Add(new RecipeFile(path, action, sha, length, executable, text));
        }
        return files;
    }

    static string IdFor(string baseIdentity, string? sourceDigest, string? checkRef, string? checkCommand,
        RecipePackage[] packages, RecipeFile[] configuration, RecipeFile[] lockfiles, RecipeService[] services,
        RecipeExclusions excluded, List<RecipeIssue> issues)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();
            WriteBody(writer, baseIdentity, sourceDigest, checkRef, checkCommand, packages, configuration, lockfiles,
                services, excluded, issues);
            writer.WriteEndObject();
        }
        return Convert.ToHexStringLower(SHA256.HashData(buffer.WrittenSpan));
    }

    static void WriteBody(Utf8JsonWriter writer, string baseIdentity, string? sourceDigest, string? checkRef, string? checkCommand,
        RecipePackage[] packages, RecipeFile[] configuration, RecipeFile[] lockfiles, RecipeService[] services,
        RecipeExclusions excluded, IEnumerable<RecipeIssue> issues)
    {
        writer.WriteString("schema", Schema);
        writer.WriteString("baseIdentity", baseIdentity);
        WriteNullableString(writer, "sourceDigest", sourceDigest);
        WriteNullableString(writer, "checkRef", checkRef);
        WriteNullableString(writer, "checkCommand", checkCommand);

        writer.WriteStartArray("packages");
        foreach (var package in packages)
        {
            writer.WriteStartObject();
            writer.WriteString("manager", package.Manager);
            writer.WriteString("name", package.Name);
            writer.WriteString("version", package.Version);
            WriteNullableString(writer, "digest", package.Digest);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();

        WriteFiles(writer, "configuration", configuration);
        WriteFiles(writer, "lockfiles", lockfiles);

        writer.WriteStartArray("services");
        foreach (var service in services)
        {
            writer.WriteStartObject();
            writer.WriteString("name", service.Name);
            writer.WriteString("startCommand", service.StartCommand);
            WriteNullableString(writer, "workDirectory", service.WorkDirectory);
            WriteStringArray(writer, "dependsOn", service.DependsOn);
            WriteStringArray(writer, "environment", service.Environment);
            writer.WriteStartArray("ports");
            if (service.Ports is not null)
                foreach (int port in service.Ports) writer.WriteNumberValue(port);
            writer.WriteEndArray();
            WriteNullableString(writer, "readinessCommand", service.ReadinessCommand);
            WriteStringArray(writer, "requiredSecrets", service.RequiredSecrets);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();

        writer.WriteStartObject("excluded");
        writer.WriteNumber("credentials", excluded.Credentials);
        writer.WriteNumber("history", excluded.History);
        writer.WriteNumber("businessData", excluded.BusinessData);
        writer.WriteNumber("temporaryData", excluded.TemporaryData);
        writer.WriteNumber("unclassified", excluded.Unclassified);
        writer.WriteNumber("unrepresentable", excluded.Unrepresentable);
        writer.WriteEndObject();

        writer.WriteStartArray("unrebuildable");
        foreach (var issue in issues)
        {
            writer.WriteStartObject();
            writer.WriteString("target", issue.Target);
            writer.WriteString("reason", issue.Reason);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
    }

    static void WriteFiles(Utf8JsonWriter writer, string name, RecipeFile[] files)
    {
        writer.WriteStartArray(name);
        foreach (var file in files)
        {
            writer.WriteStartObject();
            writer.WriteString("path", file.Path);
            writer.WriteString("action", file.Action == RecipeFileAction.Write ? "write" : "delete");
            WriteNullableString(writer, "sha256", file.Sha256);
            writer.WriteNumber("length", file.Length);
            writer.WriteBoolean("executable", file.Executable);
            WriteNullableString(writer, "text", file.Text);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
    }

    static void WriteNullableString(Utf8JsonWriter writer, string name, string? value)
    {
        if (value is null) writer.WriteNull(name);
        else writer.WriteString(name, value);
    }

    static void WriteStringArray(Utf8JsonWriter writer, string name, IReadOnlyList<string>? values)
    {
        writer.WriteStartArray(name);
        if (values is not null)
            foreach (string value in values) writer.WriteStringValue(value);
        writer.WriteEndArray();
    }

    static IEnumerable<JsonElement> OptionalArray(JsonElement parent, string name)
    {
        if (!parent.TryGetProperty(name, out var element) || element.ValueKind == JsonValueKind.Null) return [];
        if (element.ValueKind != JsonValueKind.Array)
            throw new RecipeException(InputErrorCodes.RecipeInvalid, name, $"recipe '{name}' must be an array");
        return element.EnumerateArray();
    }

    static List<string> StringArray(JsonElement parent, string name)
    {
        var list = new List<string>();
        foreach (var item in OptionalArray(parent, name))
        {
            if (item.ValueKind != JsonValueKind.String)
                throw new RecipeException(InputErrorCodes.RecipeInvalid, name, $"recipe '{name}' must contain strings");
            list.Add(item.GetString()!);
        }
        return list;
    }

    static string RequiredString(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
            throw new RecipeException(InputErrorCodes.RecipeInvalid, name, $"recipe needs a string '{name}'");
        return value.GetString()!;
    }

    static string? NullableString(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null) return null;
        if (value.ValueKind != JsonValueKind.String)
            throw new RecipeException(InputErrorCodes.RecipeInvalid, name, $"recipe '{name}' must be a string or null");
        return value.GetString();
    }

    static int OptionalInt(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null) return 0;
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out int result))
            throw new RecipeException(InputErrorCodes.RecipeInvalid, name, $"recipe '{name}' must be an integer");
        return result;
    }

    static long OptionalLong(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null) return 0;
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt64(out long result))
            throw new RecipeException(InputErrorCodes.RecipeInvalid, name, $"recipe '{name}' must be an integer");
        return result;
    }
}
