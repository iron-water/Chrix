// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Trials;

/// <summary>One persistent directory layout per (work root, task id). Nothing lives in the user profile.</summary>
public sealed class TeamLayout
{
    public TeamLayout(string workDir, string taskId)
    {
        if (string.IsNullOrWhiteSpace(workDir)) throw new TeamCliException("invalid-arguments", "--work requires a directory");
        ValidateTaskId(taskId);
        WorkDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(workDir));
        TaskId = taskId;
        ProjectDir = Path.Combine(WorkDir, "project");
        StoreDir = Path.Combine(WorkDir, "store");
        TaskDir = Path.Combine(WorkDir, "tasks", taskId);
        InputsDir = Path.Combine(TaskDir, "inputs");
        EvidenceDir = Path.Combine(TaskDir, "evidence");
        EffectsDir = Path.Combine(TaskDir, "effects");
        TrialsDir = Path.Combine(TaskDir, "trials");
        FreshDir = Path.Combine(TaskDir, "fresh");
        BudgetPath = Path.Combine(TaskDir, "budget.json");
        ReportPath = Path.Combine(TaskDir, "report.json");
    }

    public string WorkDir { get; }
    public string TaskId { get; }
    public string ProjectDir { get; }
    public string StoreDir { get; }
    public string TaskDir { get; }
    public string InputsDir { get; }
    public string EvidenceDir { get; }
    public string EffectsDir { get; }
    public string TrialsDir { get; }
    public string FreshDir { get; }
    public string BudgetPath { get; }
    public string ReportPath { get; }

    public string TrialScene(string name) => Path.Combine(TrialsDir, name, "scene");

    public static void ValidateTaskId(string taskId)
    {
        if (string.IsNullOrEmpty(taskId) || taskId.Length > 64 ||
            taskId.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c is '/' or '\\'))
            throw new TeamCliException("invalid-arguments",
                "task id must be 1..64 visible characters without whitespace, '/' or '\\'");
    }
}

public sealed class TeamCliException(string code, string message) : Exception(message)
{
    public string Code { get; } = code;
}

/// <summary>Deletes real directories that may contain read-only files (Starry store blobs are read-only).</summary>
public static class FileTree
{
    public static void Delete(string directory)
    {
        if (!Directory.Exists(directory)) return;
        ClearReadOnly(new DirectoryInfo(directory));
        Directory.Delete(directory, recursive: true);
    }

    public static void ClearReadOnly(DirectoryInfo directory)
    {
        foreach (FileInfo file in directory.EnumerateFiles("*", SearchOption.AllDirectories))
        {
            try
            {
                if ((file.Attributes & FileAttributes.ReadOnly) != 0)
                    file.Attributes &= ~FileAttributes.ReadOnly;
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
