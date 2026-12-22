// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

if (args.Length != 5) throw new ArgumentException("ArchitectureChecks SCRATCH ARM_KERNEL ARM_INITRD AMD_KERNEL AMD_INITRD");
string scratch = Path.Combine(Path.GetFullPath(args[0]), Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(scratch);
try
{
    var product = Assembly.Load("chrix");
    var identity = product.GetType("Chrix.Product.EngineAssetIdentity", true)!;
    var kernel = identity.GetMethod("VerifyKernel", BindingFlags.NonPublic | BindingFlags.Static)!;
    var initrd = identity.GetMethod("VerifyGuestInitrd", BindingFlags.NonPublic | BindingFlags.Static)!;
    var bridge = product.GetType("Chrix.Product.EngineBridge", true)!;
    var baseline = bridge.GetMethod("Baseline", BindingFlags.NonPublic | BindingFlags.Static)!;
    var platform = bridge.GetMethod("SelectArm64ContainerTarget", BindingFlags.NonPublic | BindingFlags.Static)!;
    void Accept(MethodInfo method, params object[] values) => method.Invoke(null, values);
    static string Hash(string path)
    {
        using var source = File.OpenRead(path);
        return Convert.ToHexStringLower(SHA256.HashData(source));
    }
    static void Reject(MethodInfo method, string diagnostic, params object[] values)
    {
        try { method.Invoke(null, values); }
        catch (TargetInvocationException failure) when (failure.InnerException is IOException error && error.Message.Contains(diagnostic)) { return; }
        throw new InvalidOperationException("missing rejection: " + diagnostic);
    }
    static void Need(bool result, string message)
    {
        if (!result) throw new InvalidOperationException(message);
    }
    string arm = args[1], armInitrd = args[2], amd = args[3], amdInitrd = args[4];
    Accept(kernel, arm, Hash(arm), "arm64", 1u);
    Accept(kernel, amd, Hash(amd), "amd64", 1u);
    Accept(initrd, armInitrd, "arm64");
    Accept(initrd, amdInitrd, "amd64");
    Reject(kernel, "guest architecture", amd, Hash(amd), "arm64", 1u);
    Reject(kernel, "guest architecture", arm, Hash(arm), "amd64", 1u);
    Reject(kernel, "vCPU count", arm, Hash(arm), "arm64", 9u);
    Reject(kernel, "digest", arm, new string('0', 64), "arm64", 1u);
    Reject(initrd, "missing init, its interpreter, or the control agent", amdInitrd, "arm64");
    byte[] swapped = File.ReadAllBytes(armInitrd);
    int firstElf = swapped.AsSpan().IndexOf("\u007fELF\u0002\u0001"u8);
    Need(firstElf >= 0, "missing test initramfs ELF");
    BinaryPrimitives.WriteUInt16LittleEndian(swapped.AsSpan(firstElf + 18), 62);
    string altered = Path.Combine(scratch, "wrong-isa.cpio");
    File.WriteAllBytes(altered, swapped);
    Reject(initrd, "wrong ELF architecture", altered, "arm64");
    string shortInitrd = Path.Combine(scratch, "truncated.cpio");
    File.WriteAllBytes(shortInitrd, File.ReadAllBytes(armInitrd)[..120]);
    Reject(initrd, "truncated", shortInitrd, "arm64");

    var version = JsonNode.Parse("""{"Os":"linux","Arch":"arm64","ApiVersion":"1.50","MinAPIVersion":"1.44"}""")!;
    bool Baseline(string arch) => (bool)baseline.Invoke(null, [version, arch])!;
    Need(Baseline("arm64") && !Baseline("amd64") && !Baseline("arm"), "Engine architecture negotiation");
    version["Arch"] = "amd64";
    Need(Baseline("amd64") && !Baseline("arm64"), "legacy Engine architecture negotiation");
    version["MinAPIVersion"] = "1.49";
    Need(!Baseline("amd64"), "Engine API 1.48 range");
    const string create = "/v1.48/containers/create";
    string Target(string request) => (string)platform.Invoke(null, [request])!;
    Need(Target(create) == create + "?platform=linux%2Farm64", "default Engine platform");
    Need(Target(create + "?name=one") == create + "?name=one&platform=linux%2Farm64", "preserve another Engine query parameter");
    foreach (string query in new[] { "platform=linux%2Farm64", "platform=linux/arm64/v8&name=one" })
        Need(Target(create + "?" + query) == create + "?" + query, "preserve explicit native Engine platform");
    foreach (string invalid in new[] { "platform=windows/amd64", "platform=linux/amd64", "platform=linux/arm64/v9", "platform=", "platform=linux/arm64&platform=linux/arm64" })
        Reject(platform, "ARM64 Docker Engine requires", "/v1.48/containers/create?" + invalid);

    var engineConfig = product.GetType("Chrix.Product.EngineMachine+Config", true)!;
    var isolatedConfig = product.GetType("Chrix.Product.IsolatedBootstrap+Fixture", true)!;
    foreach (var config in new[] { engineConfig, isolatedConfig })
    {
        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        string? Arch(string raw) => config.GetProperty("Architecture")!.GetValue(JsonSerializer.Deserialize(raw, config, json)) as string;
        Need(Arch("{}") == "amd64" && Arch("""{"architecture":"arm64"}""") == "arm64", "configuration defaults or explicit ARM64");
    }
    Console.WriteLine("PASS ARM64 Docker identity: native PE and initramfs, cross-ISA and malformed rejects, API negotiation, amd64 defaults");
}
finally { Directory.Delete(scratch, true); }
