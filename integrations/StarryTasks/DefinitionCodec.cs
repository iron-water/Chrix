// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;
using System.Text.Json.Serialization;

namespace StarryTasks;

/// <summary>Strict JSON codec for the target-owned check definition file stored in a Starry generation.</summary>
public static class DefinitionCodec
{
    public const int MaxBytes = 256 * 1024;

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 16,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static CheckDefinition Parse(ReadOnlySpan<byte> utf8)
    {
        if (utf8.Length == 0 || utf8.Length > MaxBytes)
            throw new TaskBindingException("DefinitionInvalid", "Check definition is empty or larger than the limit.");
        DefinitionDto? dto;
        try { dto = JsonSerializer.Deserialize<DefinitionDto>(utf8, Options); }
        catch (JsonException e) { throw new TaskBindingException("DefinitionInvalid", "Check definition JSON is invalid: " + e.Message); }
        if (dto is null) throw new TaskBindingException("DefinitionInvalid", "Check definition JSON is empty.");
        if (dto.Inputs is null) throw new TaskBindingException("DefinitionInvalid", "Check definition requires an inputs array.");
        if (dto.Inputs.Any(static item => item is null))
            throw new TaskBindingException("DefinitionInvalid", "Inputs must not contain null.");
        if (dto.Argv is { } declaredArgv && declaredArgv.Any(static item => item is null))
            throw new TaskBindingException("DefinitionInvalid", "Argv must not contain null.");
        string[] inputs = dto.Inputs.Select(static item => item!).ToArray();
        string[]? argvList = dto.Argv is { Count: > 0 } ? dto.Argv.Select(static item => item!).ToArray() : null;
        var definition = new CheckDefinition(
            dto.Name ?? "", dto.Command ?? "", dto.Shell ?? "", inputs, dto.MachineIdentity ?? "", argvList);
        try { definition.Validate(); }
        catch (ArgumentException e) { throw new TaskBindingException("DefinitionInvalid", e.Message); }
        return definition;
    }

    public static byte[] ToUtf8(CheckDefinition definition)
    {
        ArgumentNullException.ThrowIfNull(definition);
        definition.Validate();
        var dto = new DefinitionDto
        {
            Name = definition.Name,
            Command = definition.Command,
            Shell = definition.Shell,
            Inputs = [.. definition.Inputs],
            MachineIdentity = definition.MachineIdentity,
            Argv = definition.Argv is { Count: > 0 } list ? [.. list] : null,
        };
        return JsonSerializer.SerializeToUtf8Bytes(dto, Options);
    }

    private sealed class DefinitionDto
    {
        public string? Name { get; set; }
        public string? Command { get; set; }
        public string? Shell { get; set; }
        public List<string?>? Inputs { get; set; }
        public string? MachineIdentity { get; set; }
        public List<string?>? Argv { get; set; }
    }
}
