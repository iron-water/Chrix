// SPDX-License-Identifier: GPL-2.0-or-later
// Loader-side AOT proof tag matrix for native/x64/Engine.Aot.cs (PDF 6.2/6.3).
//
// Compiles the real engine sources with AllowUnsafeBlocks=false and exercises
// Cpu.AotProofGate.Validate on synthetic 48-byte JitRuleIdentity payloads and
// adjacent chrix-aot.json sidecars (compilerVersion 9, ruleAbi 1, boolean
// incdecJcc/aluJcc/singlePage/ruleStats flags, arithmeticProof v2:
// {ruleId:'chrix.dynjit.v2', ruleIds:[x64.incdec-reg.jcc.dead.v1,
//  x64.alu-reg.jcc.v1, x64.memory.single-page.v1, runtime.lifecycle.v1],
//  scope, manifestSha256, rulesSha256, solverVersion:'5.5.0', runtimeVerified:false}
// or null for developer builds). Optional first argument: a real chrix-aot.dll
// whose export is read through NativeLibrary.TryGetExport and then validated
// against its adjacent manifest.
using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Chrix.X64;

internal static class ProofLoaderProbe
{
    const ushort FeatIncDec = 1, FeatStats = 2, FeatAlu = 4, FeatSingle = 8;
    const uint Solver = 0x00050500;
    const uint OtherSolver = 0x00050501;
    const ulong Build = 0x0123456789abcdefUL;
    const string Rule = "chrix.dynjit.v2";
    const string OldRule = "x64.incdec-reg.jcc.dead.v1";
    const string SolverText = "5.5.0";
    const string ProofSha = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    const string OtherSha = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
    const string RulesSha = "b1c2d3e4f5061728394a5b6c7d8e9f00b1c2d3e4f5061728394a5b6c7d8e9f00";
    static readonly string[] RuleIds =
    {
        "x64.incdec-reg.jcc.dead.v1",
        "x64.alu-reg.jcc.v1",
        "x64.memory.single-page.v1",
        "runtime.lifecycle.v1",
    };

    static readonly List<string> Dirs = [];
    static int total, failed;

    static void Check(string name, bool ok, string detail = "")
    {
        total++;
        if (ok) Console.WriteLine("PASS " + name);
        else { failed++; Console.WriteLine("FAIL " + name + (detail.Length > 0 ? ": " + detail : "")); }
    }

    static byte[] Identity(ushort abi, ushort features, uint solver, ulong build, string digestHex)
    {
        byte[] b = new byte[48];
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0), abi);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(2), features);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(4), solver);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8), build);
        if (digestHex.Length == 64) Convert.FromHexString(digestHex).CopyTo(b.AsSpan(16));
        return b;
    }

    static Dictionary<string, object?> BaseManifest(ulong buildId, int ruleAbi, bool incdec, bool stats, bool alu, bool single,
                                                    string? dllSha, long? dllBytes, int? pages, int? entries)
    {
        var root = new Dictionary<string, object?>
        {
            ["abiVersion"] = 1,
            ["compilerVersion"] = 9,
            ["ruleAbi"] = ruleAbi,
            ["incdecJcc"] = incdec,
            ["ruleStats"] = stats,
            ["aluJcc"] = alu,
            ["singlePage"] = single,
            ["buildId"] = buildId.ToString("x16", CultureInfo.InvariantCulture),
        };
        if (dllSha != null) root["dllSha256"] = dllSha;
        if (dllBytes != null) root["dllBytes"] = dllBytes.Value;
        if (pages != null) root["pages"] = pages.Value;
        if (entries != null) root["entries"] = entries.Value;
        return root;
    }

    static Dictionary<string, object?> Proof(string proofSha, bool runtimeVerified = false) => new()
    {
        ["ruleId"] = Rule,
        ["ruleIds"] = RuleIds,
        ["scope"] = "register-arithmetic-and-branch-predicates",
        ["manifestSha256"] = proofSha,
        ["rulesSha256"] = RulesSha,
        ["solverVersion"] = SolverText,
        ["runtimeVerified"] = runtimeVerified,
    };

    static string Serialize(Dictionary<string, object?> root, Dictionary<string, object?>? proof,
                            Action<Dictionary<string, object?>>? mutateRoot = null)
    {
        root["arithmeticProof"] = proof;
        mutateRoot?.Invoke(root);
        return JsonSerializer.Serialize(root);
    }

    static string Manifest(ulong buildId, int ruleAbi, bool incdec, bool stats, bool alu, bool single,
                           string? dllSha, long? dllBytes, int? pages, int? entries,
                           string? proofSha, bool runtimeVerified = false)
    {
        return Serialize(BaseManifest(buildId, ruleAbi, incdec, stats, alu, single, dllSha, dllBytes, pages, entries),
                         proofSha == null ? null : Proof(proofSha, runtimeVerified));
    }

    static string LegacyManifest(string dllSha, long dllBytes) => JsonSerializer.Serialize(new Dictionary<string, object?>
    {
        ["abiVersion"] = 1,
        ["compilerVersion"] = 7,
        ["mode"] = "dynjit-only",
        ["dll"] = "chrix-aot.dll",
        ["dllSha256"] = dllSha,
        ["dllBytes"] = dllBytes,
        ["pages"] = 0,
        ["entries"] = 0,
    });

    static (string Dll, string Json) Write(byte[] dllBytes, string? manifestJson)
    {
        string dir = Path.Combine(Path.GetTempPath(), "chrix-proof-probe-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        Dirs.Add(dir);
        string dll = Path.Combine(dir, "chrix-aot.dll");
        File.WriteAllBytes(dll, dllBytes);
        string json = Path.Combine(dir, "chrix-aot.json");
        if (manifestJson != null) File.WriteAllText(json, manifestJson);
        return (dll, json);
    }

    static void Run(string name, byte[] dllBytes, string? manifestJson, Cpu.AotRuleIdentityProbe probe,
                    byte[]? identity, uint pages, uint entries, string? required,
                    bool expectAccepted, Cpu.AotProofState expectState)
    {
        (string dll, _) = Write(dllBytes, manifestJson);
        Cpu.AotProofVerdict v = Cpu.AotProofGate.Validate(dll, probe, identity, pages, entries, required);
        bool ok = v.Accepted == expectAccepted && (!expectAccepted || v.State == expectState);
        Check(name, ok, $"accepted={v.Accepted} state={v.State} detail={v.Detail}");
    }

    static int Main(string[] args)
    {
        try
        {
            byte[] dll = new byte[64];
            for (int i = 0; i < dll.Length; i++) dll[i] = (byte)(i * 7 + 3);
            string dllSha = Convert.ToHexStringLower(SHA256.HashData(dll));
            int len = dll.Length;

            byte[] devId = Identity(1, 0, 0, Build, "");
            byte[] devStatsId = Identity(1, FeatStats, 0, Build, "");
            byte[] devFeaturesId = Identity(1, FeatIncDec | FeatStats, 0, Build, "");
            byte[] proofId = Identity(1, FeatIncDec | FeatStats, Solver, Build, ProofSha);
            byte[] proofAluId = Identity(1, FeatAlu | FeatSingle, Solver, Build, ProofSha);
            byte[] proofAllId = Identity(1, FeatIncDec | FeatStats | FeatAlu | FeatSingle, Solver, Build, ProofSha);
            byte[] proofOtherSolverId = Identity(1, FeatIncDec | FeatStats, OtherSolver, Build, ProofSha);

            string devManifest = Manifest(Build, 1, false, false, false, false, dllSha, len, 0, 0, null);
            string devStatsManifest = Manifest(Build, 1, false, true, false, false, dllSha, len, 0, 0, null);
            string devNoProofWithFeatures = Manifest(Build, 1, true, true, false, false, dllSha, len, 0, 0, null);
            string proofManifest = Manifest(Build, 1, true, true, false, false, dllSha, len, 0, 0, ProofSha);
            string aluManifest = Manifest(Build, 1, false, false, true, true, dllSha, len, 0, 0, ProofSha);
            string allManifest = Manifest(Build, 1, true, true, true, true, dllSha, len, 0, 0, ProofSha);

            string ProofVariant(Action<Dictionary<string, object?>> mutateProof,
                                Action<Dictionary<string, object?>>? mutateRoot = null)
            {
                var p = Proof(ProofSha);
                mutateProof(p);
                return Serialize(BaseManifest(Build, 1, true, true, false, false, dllSha, len, 0, 0), p, mutateRoot);
            }

            // Legacy DLLs (no chrix_aot_rule_identity export) stay compatible unless something
            // claims a proof/identity/feature set or the environment pins a proof digest.
            Run("legacy/no-manifest", dll, null, Cpu.AotRuleIdentityProbe.ExportMissing, null, 0, 0, null, true, Cpu.AotProofState.Legacy);
            Run("legacy/legacy-manifest", dll, LegacyManifest(dllSha, len), Cpu.AotRuleIdentityProbe.ExportMissing, null, 0, 0, null, true, Cpu.AotProofState.Legacy);
            Run("legacy/dll-sha-mismatch", dll, LegacyManifest(OtherSha, len), Cpu.AotRuleIdentityProbe.ExportMissing, null, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("legacy/manifest-declares-proof", dll, proofManifest, Cpu.AotRuleIdentityProbe.ExportMissing, null, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("legacy/manifest-declares-identity", dll, devManifest, Cpu.AotRuleIdentityProbe.ExportMissing, null, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("legacy/v9-manifest", dll, Manifest(Build, 1, false, false, false, false, dllSha, len, 0, 0, null),
                Cpu.AotRuleIdentityProbe.ExportMissing, null, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("legacy/manifest-declares-features", dll,
                JsonSerializer.Serialize(new Dictionary<string, object?>
                {
                    ["compilerVersion"] = 9,
                    ["incdecJcc"] = true,
                    ["ruleStats"] = false,
                    ["aluJcc"] = false,
                    ["singlePage"] = false,
                    ["dllSha256"] = dllSha,
                    ["dllBytes"] = len,
                }),
                Cpu.AotRuleIdentityProbe.ExportMissing, null, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("legacy/required-proof", dll, null, Cpu.AotRuleIdentityProbe.ExportMissing, null, 0, 0, ProofSha, false, Cpu.AotProofState.Rejected);
            Run("legacy/malformed-manifest", dll, "{", Cpu.AotRuleIdentityProbe.ExportMissing, null, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("legacy/export-invalid", dll, null, Cpu.AotRuleIdentityProbe.ExportInvalid, null, 0, 0, null, false, Cpu.AotProofState.Rejected);

            // Unproven builds (solver=0, zero digest) stay accepted with a
            // compilerVersion 9 sidecar. Rule enablement is gated by differential
            // and oracle coverage, while Z3 metadata remains auxiliary.
            Run("dev/no-manifest", dll, null, Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, true, Cpu.AotProofState.DevUnproven);
            Run("dev/manifest", dll, devManifest, Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, true, Cpu.AotProofState.DevUnproven);
            Run("dev/stats-manifest", dll, devStatsManifest, Cpu.AotRuleIdentityProbe.ExportValid, devStatsId, 0, 0, null, true, Cpu.AotProofState.DevUnproven);
            Run("dev/missing-dll-sha", dll, Manifest(Build, 1, false, false, false, false, null, null, 0, 0, null), Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, true, Cpu.AotProofState.DevUnproven);
            Run("dev/required-proof", dll, devManifest, Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, ProofSha, false, Cpu.AotProofState.Rejected);
            Run("dev/unproven-features", dll, devNoProofWithFeatures, Cpu.AotRuleIdentityProbe.ExportValid, devFeaturesId, 0, 0, null, true, Cpu.AotProofState.DevUnproven);
            Run("dev/manifest-claims-proof", dll, proofManifest, Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/old-compiler-version", dll, Manifest(Build, 1, false, false, false, false, dllSha, len, 0, 0, null)
                .Replace("\"compilerVersion\":9", "\"compilerVersion\":8"), Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/missing-compiler-version", dll, Manifest(Build, 1, false, false, false, false, dllSha, len, 0, 0, null)
                .Replace("\"compilerVersion\":9,", ""), Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/compiler-version-not-number", dll, Manifest(Build, 1, false, false, false, false, dllSha, len, 0, 0, null)
                .Replace("\"compilerVersion\":9", "\"compilerVersion\":\"9\""), Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/missing-feature-flag", dll, Manifest(Build, 1, false, false, false, false, dllSha, len, 0, 0, null)
                .Replace("\"singlePage\":false,", ""), Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/feature-flag-not-bool", dll, Manifest(Build, 1, false, false, false, false, dllSha, len, 0, 0, null)
                .Replace("\"ruleStats\":false", "\"ruleStats\":0"), Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/build-mismatch", dll, Manifest(Build + 1, 1, false, false, false, false, dllSha, len, 0, 0, null), Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/rule-abi-mismatch", dll, Manifest(Build, 2, false, false, false, false, dllSha, len, 0, 0, null), Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/missing-rule-abi", dll, Manifest(Build, 1, false, false, false, false, dllSha, len, 0, 0, null)
                .Replace("\"ruleAbi\":1,", ""), Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/missing-build-id", dll, Manifest(Build, 1, false, false, false, false, dllSha, len, 0, 0, null)
                .Replace("\"buildId\":\"" + Build.ToString("x16", CultureInfo.InvariantCulture) + "\",", ""),
                Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/features-mismatch", dll, devStatsManifest, Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/dll-sha-mismatch", dll, Manifest(Build, 1, false, false, false, false, OtherSha, len, 0, 0, null), Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/dll-bytes-mismatch", dll, Manifest(Build, 1, false, false, false, false, dllSha, len + 1, 0, 0, null), Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/pages-mismatch", dll, Manifest(Build, 1, false, false, false, false, dllSha, len, 5, 0, null), Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("dev/pages-match", dll, Manifest(Build, 1, false, false, false, false, dllSha, len, 5, 9, null), Cpu.AotRuleIdentityProbe.ExportValid, devId, 5, 9, null, true, Cpu.AotProofState.DevUnproven);
            Run("dev/entries-mismatch", dll, Manifest(Build, 1, false, false, false, false, dllSha, len, 0, 9, null), Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, null, false, Cpu.AotProofState.Rejected);

            // Proof-declaring identities: the adjacent manifest must match field by field
            // and carry the complete v2 arithmeticProof contract.
            Run("proof/accepted", dll, proofManifest, Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, true, Cpu.AotProofState.ProofVerified);
            Run("proof/alu-single", dll, aluManifest, Cpu.AotRuleIdentityProbe.ExportValid, proofAluId, 0, 0, null, true, Cpu.AotProofState.ProofVerified);
            Run("proof/all-features", dll, allManifest, Cpu.AotRuleIdentityProbe.ExportValid, proofAllId, 0, 0, null, true, Cpu.AotProofState.ProofVerified);
            Run("proof/missing-manifest", dll, null, Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/null-arithmeticProof", dll, devNoProofWithFeatures, Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/proof-sha-mismatch", dll, Manifest(Build, 1, true, true, false, false, dllSha, len, 0, 0, OtherSha), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/dll-sha-mismatch", dll, Manifest(Build, 1, true, true, false, false, OtherSha, len, 0, 0, ProofSha), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/missing-dll-sha", dll, Manifest(Build, 1, true, true, false, false, null, null, 0, 0, ProofSha), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/build-mismatch", dll, Manifest(Build + 1, 1, true, true, false, false, dllSha, len, 0, 0, ProofSha), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/rule-abi-mismatch", dll, Manifest(Build, 2, true, true, false, false, dllSha, len, 0, 0, ProofSha), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/features-mismatch", dll, Manifest(Build, 1, false, true, false, false, dllSha, len, 0, 0, ProofSha), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/pages-mismatch", dll, Manifest(Build, 1, true, true, false, false, dllSha, len, 7, 0, ProofSha), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/entries-mismatch", dll, Manifest(Build, 1, true, true, false, false, dllSha, len, 0, 9, ProofSha), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/dll-bytes-mismatch", dll, Manifest(Build, 1, true, true, false, false, dllSha, len + 1, 0, 0, ProofSha), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/runtime-verified-true", dll, Manifest(Build, 1, true, true, false, false, dllSha, len, 0, 0, ProofSha, runtimeVerified: true), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/malformed-manifest", dll, "{ not json", Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/uppercase-proof-sha", dll, Manifest(Build, 1, true, true, false, false, dllSha, len, 0, 0, ProofSha.ToUpperInvariant()), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);

            // v2 proof contract: legacy proof format, missing/mismatched rules, version or digest.
            Run("proof/old-proof-format", dll, Serialize(BaseManifest(Build, 1, true, true, false, false, dllSha, len, 0, 0),
                new Dictionary<string, object?>
                {
                    ["ruleId"] = OldRule,
                    ["scope"] = "register-arithmetic-and-branch-predicates",
                    ["manifestSha256"] = ProofSha,
                    ["runtimeVerified"] = false,
                }), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/old-rule-id", dll, ProofVariant(p => p["ruleId"] = OldRule), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/unknown-rule-id", dll, ProofVariant(p => p["ruleId"] = "chrix.dynjit.v1"), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/missing-rule-id", dll, ProofVariant(p => p.Remove("ruleId")), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/missing-rule-ids", dll, ProofVariant(p => p.Remove("ruleIds")), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/rule-ids-not-array", dll, ProofVariant(p => p["ruleIds"] = "x64.incdec-reg.jcc.dead.v1"), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/rule-ids-wrong-order", dll, ProofVariant(p => p["ruleIds"] = new[] { RuleIds[0], RuleIds[2], RuleIds[1], RuleIds[3] }), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/rule-ids-short", dll, ProofVariant(p => p["ruleIds"] = new[] { RuleIds[0], RuleIds[1], RuleIds[2] }), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/rule-ids-extra", dll, ProofVariant(p => p["ruleIds"] = RuleIds.Append("runtime.lifecycle.v2").ToArray()), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/rule-ids-wrong-entry", dll, ProofVariant(p => p["ruleIds"] = new[] { RuleIds[0], RuleIds[1], RuleIds[2], "runtime.lifecycle.v2" }), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/rule-ids-empty-entry", dll, ProofVariant(p => p["ruleIds"] = new[] { RuleIds[0], RuleIds[1], RuleIds[2], "" }), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/missing-scope", dll, ProofVariant(p => p.Remove("scope")), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/empty-scope", dll, ProofVariant(p => p["scope"] = ""), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/scope-not-string", dll, ProofVariant(p => p["scope"] = 1), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/missing-rules-sha", dll, ProofVariant(p => p.Remove("rulesSha256")), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/rules-sha-mismatch-shape", dll, ProofVariant(p => p["rulesSha256"] = RulesSha.ToUpperInvariant()), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/rules-sha-zero", dll, ProofVariant(p => p["rulesSha256"] = new string('0', 64)), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/missing-solver-version", dll, ProofVariant(p => p.Remove("solverVersion")), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/solver-version-mismatch", dll, ProofVariant(p => p["solverVersion"] = "5.5.1"), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/solver-version-malformed", dll, ProofVariant(p => p["solverVersion"] = "5.5"), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/solver-identity-mismatch", dll, proofManifest, Cpu.AotRuleIdentityProbe.ExportValid, proofOtherSolverId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/compiler-version-mismatch", dll, ProofVariant(_ => { }, r => r["compilerVersion"] = 8), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/missing-compiler-version", dll, ProofVariant(_ => { }, r => r.Remove("compilerVersion")), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/missing-feature-flag", dll, ProofVariant(_ => { }, r => r.Remove("aluJcc")), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("proof/runtime-verified-not-bool", dll, ProofVariant(p => p["runtimeVerified"] = "false"), Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, null, false, Cpu.AotProofState.Rejected);

            // CHRIX_REQUIRED_PROOF_SHA256 pins the expected digest externally.
            Run("required/match", dll, proofManifest, Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, ProofSha, true, Cpu.AotProofState.ProofVerified);
            Run("required/uppercase-pin", dll, proofManifest, Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, ProofSha.ToUpperInvariant(), true, Cpu.AotProofState.ProofVerified);
            Run("required/mismatch", dll, proofManifest, Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, OtherSha, false, Cpu.AotProofState.Rejected);
            Run("required/malformed-pin", dll, proofManifest, Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, "not-a-sha256", false, Cpu.AotProofState.Rejected);
            Run("required/proof-required-but-dev", dll, devManifest, Cpu.AotRuleIdentityProbe.ExportValid, devId, 0, 0, ProofSha, false, Cpu.AotProofState.Rejected);
            Run("required/proof-required-missing-manifest", dll, null, Cpu.AotRuleIdentityProbe.ExportValid, proofId, 0, 0, ProofSha, false, Cpu.AotProofState.Rejected);

            // Identity structural invariants (mirror jitc_identity_valid + new feature bits).
            Run("identity/unknown-feature-bit", dll, null, Cpu.AotRuleIdentityProbe.ExportValid, Identity(1, 0x10, 0, Build, ""), 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("identity/incdec-without-proof", dll, null, Cpu.AotRuleIdentityProbe.ExportValid, Identity(1, FeatIncDec, 0, Build, ""), 0, 0, null, true, Cpu.AotProofState.DevUnproven);
            Run("identity/alu-without-proof", dll, null, Cpu.AotRuleIdentityProbe.ExportValid, Identity(1, FeatAlu, 0, Build, ""), 0, 0, null, true, Cpu.AotProofState.DevUnproven);
            Run("identity/single-without-proof", dll, null, Cpu.AotRuleIdentityProbe.ExportValid, Identity(1, FeatSingle, 0, Build, ""), 0, 0, null, true, Cpu.AotProofState.DevUnproven);
            Run("identity/solver-without-digest", dll, null, Cpu.AotRuleIdentityProbe.ExportValid, Identity(1, FeatStats, Solver, Build, ""), 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("identity/digest-without-solver", dll, null, Cpu.AotRuleIdentityProbe.ExportValid, Identity(1, 0, 0, Build, ProofSha), 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("identity/abi-mismatch", dll, null, Cpu.AotRuleIdentityProbe.ExportValid, Identity(2, 0, 0, Build, ""), 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("identity/build-zero", dll, null, Cpu.AotRuleIdentityProbe.ExportValid, Identity(1, 0, 0, 0, ""), 0, 0, null, false, Cpu.AotProofState.Rejected);
            Run("identity/short-bytes", dll, null, Cpu.AotRuleIdentityProbe.ExportValid, new byte[47], 0, 0, null, false, Cpu.AotProofState.Rejected);

            Cpu.AotRuleIdentityProbe nullProbe = Cpu.AotProofGate.ReadRuleIdentity(IntPtr.Zero, out byte[] nullId);
            Check("read-identity/null-handle", nullProbe == Cpu.AotRuleIdentityProbe.ExportMissing && nullId.Length == 0, nullProbe.ToString());

            if (args.Length > 0 && File.Exists(args[0]))
            {
                string real = Path.GetFullPath(args[0]);
                nint h = NativeLibrary.Load(real);
                try
                {
                    Cpu.AotRuleIdentityProbe p = Cpu.AotProofGate.ReadRuleIdentity(h, out byte[] rid);
                    Check("real/identity-export", p == Cpu.AotRuleIdentityProbe.ExportValid && rid.Length == 48, p.ToString());
                    uint pages = 0, entries = 0;
                    string jp = Path.ChangeExtension(real, ".json");
                    if (File.Exists(jp))
                    {
                        using JsonDocument doc = JsonDocument.Parse(File.ReadAllBytes(jp));
                        if (doc.RootElement.TryGetProperty("pages", out JsonElement pe) && pe.TryGetUInt32(out uint pv)) pages = pv;
                        if (doc.RootElement.TryGetProperty("entries", out JsonElement ee) && ee.TryGetUInt32(out uint ev)) entries = ev;
                    }
                    Cpu.AotProofVerdict v = Cpu.AotProofGate.Validate(real, p, rid, pages, entries, null);
                    Check("real/validate", v.Accepted, v.Detail);
                    Console.WriteLine($"REAL state={v.State} {v.Detail}");
                }
                finally { NativeLibrary.Free(h); }
            }

            Console.WriteLine($"SUMMARY total={total} failed={failed}");
            return failed == 0 ? 0 : 1;
        }
        finally
        {
            foreach (string d in Dirs) { try { Directory.Delete(d, true); } catch { } }
        }
    }
}
