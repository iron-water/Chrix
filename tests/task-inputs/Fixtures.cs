// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using System.Text;
using Chrix.Tasks.Inputs;

namespace Chrix.Tasks.Inputs.Tests;

internal static class Fixtures
{
    public static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);
    public static string Sha(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
    public static string Sha(string text) => Sha(Utf8(text));

    public static InputEntry File(string path, string text, bool executable = false)
    {
        byte[] bytes = Utf8(text);
        return new InputEntry(path, InputEntryKind.File, bytes.Length, Sha(bytes), executable);
    }

    public static InputEntry FileBytes(string path, byte[] bytes, bool executable = false) =>
        new(path, InputEntryKind.File, bytes.Length, Sha(bytes), executable);

    public static InputEntry Dir(string path) => new(path, InputEntryKind.Directory);

    public static InputManifest ManifestFromTexts(IEnumerable<KeyValuePair<string, string>> files,
        IEnumerable<string>? directories = null)
    {
        var entries = new List<InputEntry>();
        if (directories is not null)
            foreach (string directory in directories) entries.Add(Dir(directory));
        foreach (var pair in files) entries.Add(File(pair.Key, pair.Value));
        return InputManifest.Create(entries);
    }

    public static InputManifest ManifestFromBytes(IEnumerable<KeyValuePair<string, byte[]>> files,
        IEnumerable<string>? directories = null)
    {
        var entries = new List<InputEntry>();
        if (directories is not null)
            foreach (string directory in directories) entries.Add(Dir(directory));
        foreach (var pair in files) entries.Add(FileBytes(pair.Key, pair.Value));
        return InputManifest.Create(entries);
    }

    /// <summary>In-memory content source that records which entries were opened.</summary>
    public sealed class MemorySource : IInputContentSource
    {
        readonly Dictionary<string, byte[]> content;
        readonly object gate = new();

        public MemorySource(IEnumerable<KeyValuePair<string, string>> files)
        {
            content = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach (var pair in files) content[InputPath.Normalize(pair.Key)] = Utf8(pair.Value);
        }

        public MemorySource(IEnumerable<KeyValuePair<string, byte[]>> files)
        {
            content = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach (var pair in files) content[InputPath.Normalize(pair.Key)] = pair.Value;
        }

        public List<string> Opened { get; } = [];

        public ValueTask<Stream> OpenReadAsync(InputEntry entry, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string path = InputPath.Normalize(entry.Path);
            lock (gate) Opened.Add(path);
            if (!content.TryGetValue(path, out byte[]? bytes))
                throw new FileNotFoundException("no fixture content for " + path);
            return ValueTask.FromResult<Stream>(new MemoryStream(bytes, writable: false));
        }
    }

    public static async Task<InputSnapshot> ImportTextsAsync(TaskInputs inputs, IDictionary<string, string> files,
        InputSelection? selection = null, IEnumerable<string>? directories = null)
    {
        InputManifest manifest = ManifestFromTexts(files, directories);
        var source = new MemorySource(files);
        return await inputs.ImportAsync(manifest, source, selection).ConfigureAwait(false);
    }

    public static async Task<InputSnapshot> ImportBytesAsync(TaskInputs inputs, IDictionary<string, byte[]> files,
        InputSelection? selection = null, IEnumerable<string>? directories = null)
    {
        InputManifest manifest = ManifestFromBytes(files, directories);
        var source = new MemorySource(files);
        return await inputs.ImportAsync(manifest, source, selection).ConfigureAwait(false);
    }
}

/// <summary>
/// A strict in-process stand-in for a blank guest. It starts empty, only knows what the
/// recipe tells it, rejects unknown package managers and out-of-order service starts, and
/// runs the same check the original environment had to pass.
/// </summary>
internal sealed class SimulatedRebuildHost : IRebuildHost
{
    public Dictionary<string, string> Files { get; } = new(StringComparer.Ordinal);
    public HashSet<string> Packages { get; } = new(StringComparer.Ordinal);
    public List<string> Started { get; } = [];
    public string? BaseIdentity { get; private set; }
    public int PrepareCount { get; private set; }
    public bool FailStartService { get; set; }
    public Func<SimulatedRebuildHost, RebuildCheckResult> Check { get; set; } = _ => new RebuildCheckResult(true, "ok");

    public ValueTask PrepareAsync(EnvironmentRecipe recipe, CancellationToken cancellationToken = default)
    {
        Files.Clear();
        Packages.Clear();
        Started.Clear();
        BaseIdentity = recipe.BaseIdentity;
        PrepareCount++;
        return ValueTask.CompletedTask;
    }

    public ValueTask InstallPackagesAsync(IReadOnlyList<RecipePackage> packages, CancellationToken cancellationToken = default)
    {
        foreach (var package in packages)
        {
            if (!package.Manager.Equals("apt", StringComparison.Ordinal))
                throw new InvalidOperationException("unsupported package manager " + package.Manager);
            Packages.Add($"{package.Manager}:{package.Name}={package.Version}");
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask ApplyFileAsync(RecipeFile file, CancellationToken cancellationToken = default)
    {
        if (file.Action == RecipeFileAction.Delete)
        {
            Files.Remove(file.Path);
            return ValueTask.CompletedTask;
        }
        if (file.Text is null) throw new InvalidOperationException("missing text for " + file.Path);
        Files[file.Path] = file.Text;
        return ValueTask.CompletedTask;
    }

    public ValueTask StartServiceAsync(RecipeService service, CancellationToken cancellationToken = default)
    {
        if (FailStartService) throw new InvalidOperationException("service start refused: " + service.Name);
        if (service.DependsOn is not null)
        {
            foreach (string dependency in service.DependsOn)
                if (!Started.Contains(dependency, StringComparer.OrdinalIgnoreCase))
                    throw new InvalidOperationException($"dependency '{dependency}' of '{service.Name}' is not running");
        }
        Started.Add(service.Name);
        return ValueTask.CompletedTask;
    }

    public ValueTask<RebuildCheckResult> RunCheckAsync(EnvironmentRecipe recipe, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(Check(this));
}
