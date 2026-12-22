// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Chrix.Sdk;

namespace Chrix.Sdk.Tests;

internal static class UnitTests
{
    public static IEnumerable<TestCase> All()
    {
        TestCase Case(string name, Func<TestContext, Task> body) => new()
        {
            Name = name,
            Group = "unit",
            Targets = ["scripted"],
            Body = body,
        };

        yield return Case("pipe_name_resolution", PipeNameResolution);
        yield return Case("public_api_signature_contract", PublicApiSignatureContract);
        yield return Case("capability_gate_table_matches_openrpc", CapabilityGateTableMatchesOpenRpc);
        yield return Case("wire_constants_match_openrpc", WireConstantsMatchOpenRpc);
        yield return Case("connect_missing_pipe_honors_cancellation", ConnectMissingPipeHonorsCancellation);
    }

    private static Task PublicApiSignatureContract(TestContext ctx)
    {
        // The board pins the public surface of Chrix.Sdk.MachineClient; keep it exact.
        var type = typeof(MachineClient);
        Assert.Equal("Chrix.Sdk.MachineClient", type.FullName, "namespace and type name");
        Assert.True(type.IsSealed && type.IsPublic, "MachineClient must be a public sealed class");
        Assert.True(typeof(IAsyncDisposable).IsAssignableFrom(type), "MachineClient must implement IAsyncDisposable");
        Assert.True(type.GetConstructors().Length == 0, "MachineClient must not expose public constructors");

        var connect = type.GetMethod("ConnectAsync", System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static);
        Assert.True(connect is not null, "public static ConnectAsync");
        var connectParams = connect!.GetParameters();
        Assert.Equal(2, connectParams.Length, "ConnectAsync parameter count");
        Assert.Equal(typeof(string), connectParams[0].ParameterType, "ConnectAsync parameter 0");
        Assert.True(connectParams[0].HasDefaultValue && connectParams[0].DefaultValue is null, "ConnectAsync pipeName defaults to null");
        Assert.Equal(typeof(CancellationToken), connectParams[1].ParameterType, "ConnectAsync parameter 1");
        Assert.Equal(typeof(Task<MachineClient>), connect.ReturnType, "ConnectAsync return type");

        var call = type.GetMethod("CallAsync", System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance);
        Assert.True(call is not null, "public instance CallAsync");
        var callParams = call!.GetParameters();
        Assert.Equal(3, callParams.Length, "CallAsync parameter count");
        Assert.Equal(typeof(string), callParams[0].ParameterType, "CallAsync parameter 0");
        Assert.Equal(typeof(object), callParams[1].ParameterType, "CallAsync parameter 1");
        Assert.True(callParams[1].HasDefaultValue && callParams[1].DefaultValue is null, "CallAsync parameters defaults to null");
        Assert.Equal(typeof(CancellationToken), callParams[2].ParameterType, "CallAsync parameter 2");
        Assert.Equal(typeof(Task<JsonElement>), call.ReturnType, "CallAsync return type");

        var open = type.GetMethod("OpenStreamAsync", System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance);
        Assert.True(open is not null, "public instance OpenStreamAsync");
        var openParams = open!.GetParameters();
        Assert.Equal(2, openParams.Length, "OpenStreamAsync parameter count");
        Assert.Equal(typeof(string), openParams[0].ParameterType, "OpenStreamAsync parameter 0");
        Assert.Equal(typeof(CancellationToken), openParams[1].ParameterType, "OpenStreamAsync parameter 1");
        Assert.Equal(typeof(Task<(string, Stream)>), open.ReturnType, "OpenStreamAsync return type");

        var capabilities = type.GetProperty("Capabilities");
        Assert.True(capabilities is not null && capabilities.PropertyType == typeof(IReadOnlySet<string>), "Capabilities must be IReadOnlySet<string>");

        var notification = type.GetEvent("Notification");
        Assert.True(notification is not null && notification.EventHandlerType == typeof(Action<string, JsonElement>),
            "Notification must be Action<string, JsonElement>?");

        var dispose = type.GetMethod("DisposeAsync", System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance);
        Assert.True(dispose is not null && dispose.ReturnType == typeof(ValueTask), "DisposeAsync must return ValueTask");

        return Task.CompletedTask;
    }

    private static async Task PipeNameResolution(TestContext ctx)
    {
        var savedPipe = Environment.GetEnvironmentVariable("CHRIX_PIPE");
        var savedHome = Environment.GetEnvironmentVariable("CHRIX_HOME");
        try
        {
            Environment.SetEnvironmentVariable("CHRIX_PIPE", null);
            Environment.SetEnvironmentVariable("CHRIX_HOME", null);

            var defaultName = MachineClient.ResolvePipeName();
            Assert.True(defaultName.StartsWith("chrix-S-1-", StringComparison.Ordinal),
                $"default pipe must be chrix-<current user SID>, got '{defaultName}'");
            Assert.True(defaultName.All(c => c is not ('\\' or '/' or '\0')), "default pipe must be a bare pipe name");

            Environment.SetEnvironmentVariable("CHRIX_PIPE", "chrix-env-isolated");
            Environment.SetEnvironmentVariable("CHRIX_HOME", "C:\\Some\\Home");
            Assert.Equal("chrix-explicit", MachineClient.ResolvePipeName("chrix-explicit"),
                "an explicit pipeName is used verbatim (no env override, no CHRIX_HOME suffix)");
            Assert.Equal("chrix-env-isolated", MachineClient.ResolvePipeName(),
                "CHRIX_PIPE is explicit isolation: verbatim, no CHRIX_HOME suffix");

            var suffix = ExpectedSuffix("C:\\Some\\Home");
            Assert.Equal(16, suffix.Length, "CHRIX_HOME suffix length");
            Assert.True(Helpers.IsLowerHexString(suffix), $"CHRIX_HOME suffix must be lowercase hex, got '{suffix}'");

            var literal = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("C:\\SOME\\HOME")))[..16];
            Assert.Equal(literal, suffix, "suffix must be SHA-256 over UTF-8 bytes of the uppercased canonical root");
            Assert.Equal(suffix, ExpectedSuffix("c:/some/home"), "case and slash style must not change the suffix");
            Assert.Equal(suffix, ExpectedSuffix("C:\\SOME\\HOME\\\\"), "trailing separators are trimmed before hashing");
            Assert.Equal(suffix, ExpectedSuffix("C:\\Some\\Home\\"), "a single trailing separator is trimmed before hashing");

            Environment.SetEnvironmentVariable("CHRIX_PIPE", null);
            Assert.Equal("chrix-" + ExpectedSid() + "-" + suffix, MachineClient.ResolvePipeName(),
                "default pipe with CHRIX_HOME appends the suffix to chrix-<SID>");

            Environment.SetEnvironmentVariable("CHRIX_PIPE", "   ");
            Assert.Equal("chrix-" + ExpectedSid() + "-" + suffix, MachineClient.ResolvePipeName(),
                "a blank CHRIX_PIPE falls back to the default pipe");

            Environment.SetEnvironmentVariable("CHRIX_HOME", null);
            Assert.Equal("chrix-" + ExpectedSid(), MachineClient.ResolvePipeName(), "default pipe without CHRIX_HOME is chrix-<SID>");
            Assert.Equal("chrix-" + ExpectedSid(), MachineClient.ResolvePipeName(""), "an empty pipeName falls back to the default");
            Assert.Equal("chrix-explicit", MachineClient.ResolvePipeName("chrix-explicit"), "explicit pipeName without env");

            Environment.SetEnvironmentVariable("CHRIX_HOME", null);
            Assert.Throws<ArgumentException>(() => MachineClient.ResolvePipeName("\\\\.\\pipe\\chrix-x"), "a full pipe path must be rejected");
            Assert.Throws<ArgumentException>(() => MachineClient.ResolvePipeName(new string('a', 257)), "an overlong pipe name must be rejected");
            Assert.Throws<ArgumentException>(() => MachineClient.ResolvePipeName("bad\nname"), "control characters must be rejected");
            Assert.Throws<ArgumentException>(() => MachineClient.ResolvePipeName("a/b"), "'/' must be rejected");
            await Task.CompletedTask.ConfigureAwait(false);
        }
        finally
        {
            Environment.SetEnvironmentVariable("CHRIX_PIPE", savedPipe);
            Environment.SetEnvironmentVariable("CHRIX_HOME", savedHome);
        }
    }

    private static Task CapabilityGateTableMatchesOpenRpc(TestContext ctx)
    {
        var spec = ctx.Spec;

        var sdkMethods = CapabilityGates.MethodRequirements.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray();
        var specMethods = spec.MethodRequires.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray();
        Assert.True(sdkMethods.SequenceEqual(specMethods),
            $"SDK method gates drift from openrpc x-chrix-requires: sdk-only=[{string.Join(",", sdkMethods.Except(specMethods))}] spec-only=[{string.Join(",", specMethods.Except(sdkMethods))}]");
        foreach (var (method, requires) in spec.MethodRequires)
        {
            Assert.True(spec.Methods.Contains(method), $"x-chrix-requires references unknown method {method}");
            var sdk = CapabilityGates.MethodRequirements[method].OrderBy(x => x, StringComparer.Ordinal).ToArray();
            Assert.True(sdk.SequenceEqual(requires.OrderBy(x => x, StringComparer.Ordinal)),
                $"SDK gate for {method} drifts: sdk=[{string.Join(",", sdk)}] spec=[{string.Join(",", requires)}]");
            foreach (var capability in requires)
            {
                Assert.True(spec.CapabilityVocabulary.Contains(capability), $"{method} requires undeclared capability '{capability}'");
            }
        }

        var sdkConditionKeys = CapabilityGates.Conditions.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray();
        var specConditionKeys = spec.Conditions.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray();
        Assert.True(sdkConditionKeys.SequenceEqual(specConditionKeys),
            $"SDK conditional gates drift from openrpc x-chrix-capability-conditions: sdk=[{string.Join(",", sdkConditionKeys)}] spec=[{string.Join(",", specConditionKeys)}]");
        foreach (var (method, conditions) in spec.Conditions)
        {
            var sdk = CapabilityGates.Conditions[method];
            Assert.Equal(conditions.Count, sdk.Length, $"{method} condition count");
            for (int i = 0; i < conditions.Count; i++)
            {
                Assert.Equal(conditions[i].Param, sdk[i].Param, $"{method}[{i}].param");
                Assert.Equal(conditions[i].EqualsString, sdk[i].EqualsString, $"{method}[{i}].equals (string)");
                Assert.Equal(conditions[i].EqualsBool, sdk[i].EqualsBool, $"{method}[{i}].equals (bool)");
                Assert.True(conditions[i].Requires.OrderBy(x => x, StringComparer.Ordinal)
                        .SequenceEqual(sdk[i].Requires.OrderBy(x => x, StringComparer.Ordinal)),
                    $"{method}[{i}].requires");
                foreach (var capability in conditions[i].Requires)
                {
                    Assert.True(spec.CapabilityVocabulary.Contains(capability), $"{method} condition requires undeclared capability '{capability}'");
                }
            }
        }

        var sdkKinds = CapabilityGates.EventKindRequirements.OrderBy(kv => kv.Key, StringComparer.Ordinal).ToArray();
        var specKinds = spec.EventKindCapabilities.OrderBy(kv => kv.Key, StringComparer.Ordinal).ToArray();
        Assert.True(sdkKinds.Select(kv => kv.Key).SequenceEqual(specKinds.Select(kv => kv.Key)),
            "SDK event kind table keys drift from openrpc x-chrix-event-kind-capabilities");
        foreach (var (kind, capability) in spec.EventKindCapabilities)
        {
            Assert.Equal(capability, CapabilityGates.EventKindRequirements[kind], $"event kind '{kind}' capability");
            Assert.True(spec.CapabilityVocabulary.Contains(capability), $"event kind '{kind}' references undeclared capability '{capability}'");
        }

        return Task.CompletedTask;
    }

    private static Task WireConstantsMatchOpenRpc(TestContext ctx)
    {
        var spec = ctx.Spec;
        Assert.Equal(spec.ProtocolMajor, MachineWire.ProtocolMajor, "protocol major");
        Assert.Equal(spec.MaxFrameBytes, MachineWire.MaxFrameBytes, "maxFrameBytes");
        Assert.Equal(spec.MinFrameBytes, MachineWire.MinFrameBytes, "minFrameBytes");
        Assert.Equal(4, MachineWire.HeaderBytes, "length prefix bytes");
        Assert.Equal(4, spec.LengthPrefixBytes, "openrpc lengthPrefixBytes");
        Assert.Equal("uint32", spec.LengthPrefixType, "openrpc lengthPrefixType");
        Assert.Equal("littleEndian", spec.LengthPrefixByteOrder, "openrpc lengthPrefixByteOrder");
        Assert.Equal("UTF-8", spec.EncodingName, "openrpc encoding");
        Assert.False(spec.Batch, "transport must forbid batch");
        Assert.Equal("by-name", spec.Params, "transport params must be by-name");
        Assert.Equal("initialize", spec.InitializeMethod, "initializeMethod");
        Assert.True(spec.Notifications.Contains("events.item"), "events.item notification must be declared");
        Assert.True(spec.Methods.Contains("initialize"), "initialize must be declared");
        return Task.CompletedTask;
    }

    private static async Task ConnectMissingPipeHonorsCancellation(TestContext ctx)
    {
        var name = "chrix-sdktest-missing-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(250));
        var watch = Stopwatch.StartNew();
        await Assert.ThrowsAsync<OperationCanceledException>(
            () => MachineClient.ConnectAsync(name, cts.Token),
            "connecting to a missing pipe must honor cancellation").ConfigureAwait(false);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(4), $"cancellation took {watch.Elapsed.TotalSeconds:F1}s");
    }

    private static string ExpectedSuffix(string home)
    {
        var canonical = Path.GetFullPath(home).TrimEnd('\\', '/').ToUpperInvariant();
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)))[..16];
    }

    private static string ExpectedSid()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("default pipe names use the Windows user SID");
        }

        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        return identity.User!.Value;
    }
}
