// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Tasks.Inputs;

/// <summary>Stable error codes for task inputs, patch artifacts and environment recipes.</summary>
public static class InputErrorCodes
{
    // Paths and manifests.
    public const string PathEmpty = "path-empty";
    public const string PathAbsolute = "path-absolute";
    public const string PathTraversal = "path-traversal";
    public const string PathInvalidCharacter = "path-invalid-character";
    public const string PathEmptySegment = "path-empty-segment";
    public const string PathReservedName = "path-reserved-name";
    public const string PathTrailingDotSpace = "path-trailing-dot-space";
    public const string PathTooLong = "path-too-long";
    public const string PathDuplicate = "path-duplicate";
    public const string PathCaseCollision = "path-case-collision";
    public const string PathKindConflict = "path-kind-conflict";
    public const string PathLink = "path-link";
    public const string ManifestInvalid = "manifest-invalid";
    public const string ManifestInvalidDigest = "manifest-invalid-digest";

    // Selection.
    public const string SelectionInvalidPattern = "selection-invalid-pattern";

    // Content source and store.
    public const string SourceMissing = "source-missing";
    public const string SourceUnreadable = "source-unreadable";
    public const string IntegrityDigestMismatch = "integrity-digest-mismatch";
    public const string IntegrityLengthMismatch = "integrity-length-mismatch";
    public const string IntegrityMissingBlob = "integrity-missing-blob";
    public const string IntegrityBlobTampered = "integrity-blob-tampered";
    public const string IntegritySnapshotTampered = "integrity-snapshot-tampered";
    public const string IntegrityPatchTampered = "integrity-patch-tampered";
    public const string IntegrityRecipeTampered = "integrity-recipe-tampered";
    public const string ManifestDigestMismatch = "manifest-digest-mismatch";

    // Patch artifacts.
    public const string PatchInvalid = "patch-invalid";
    public const string PatchBaselineMismatch = "patch-baseline-mismatch";
    public const string PatchStaleBaseline = "patch-stale-baseline";
    public const string PatchConflict = "patch-conflict";
    public const string PatchPathConflict = "patch-path-conflict";

    // Environment recipes.
    public const string RecipeInvalid = "recipe-invalid";
    public const string RecipeDigestMismatch = "recipe-digest-mismatch";
    public const string RecipeMissingBase = "recipe-missing-base";
    public const string RecipeMissingCheck = "recipe-missing-check";
    public const string RecipeSecretIncluded = "recipe-secret-included";
    public const string RecipeForbiddenPath = "recipe-forbidden-path";
    public const string RecipeServiceDependency = "recipe-service-dependency";
}

/// <summary>Base failure for input handling. <see cref="Code"/> is stable and machine-readable.</summary>
public class InputException : Exception
{
    public InputException(string code, string message, Exception? inner = null) : base(message, inner)
    {
        Code = code ?? throw new ArgumentNullException(nameof(code));
    }

    public string Code { get; }
}

/// <summary>A path or manifest conflict: traversal, reserved names, duplicates, case or kind collisions.</summary>
public sealed class InputPathException : InputException
{
    public InputPathException(string code, string? path, string message, Exception? inner = null)
        : base(code, message, inner)
    {
        Path = path;
    }

    public string? Path { get; }
}

/// <summary>Declared content differs from observed bytes, or the private store no longer matches its digests.</summary>
public sealed class InputIntegrityException : InputException
{
    public InputIntegrityException(string code, string? target, string message, Exception? inner = null)
        : base(code, message, inner)
    {
        Target = target;
    }

    public string? Target { get; }
}

/// <summary>A patch cannot be applied to the supplied baseline, or a stale observation was used for a write.</summary>
public sealed class PatchConflictException : InputException
{
    public PatchConflictException(string code, string? path, string message, Exception? inner = null)
        : base(code, message, inner)
    {
        Path = path;
    }

    public string? Path { get; }
}

/// <summary>A recipe is invalid, incomplete or would carry data that must not enter a template.</summary>
public sealed class RecipeException : InputException
{
    public RecipeException(string code, string? target, string message, Exception? inner = null)
        : base(code, message, inner)
    {
        Target = target;
    }

    public string? Target { get; }
}
