// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Tasks.Projection.WhpTests;

sealed class GuestResultRecord
{
    public string Name { get; set; } = "";
    public bool Ok { get; set; }
    public string Detail { get; set; } = "";
}

sealed class HostCheckRecord
{
    public string Name { get; set; } = "";
    public bool Ok { get; set; }
    public string Detail { get; set; } = "";
}

sealed class SwitchRecord
{
    public string Argument { get; set; } = "";
    public long GenerationId { get; set; }
    public string Digest { get; set; } = "";
    public string Baseline { get; set; } = "";
}

sealed class EntryRecord
{
    public string Kind { get; set; } = "";
    public string Path { get; set; } = "";
    public string? Digest { get; set; }
}

sealed class GapRecord
{
    public string Kind { get; set; } = "";
    public string? Path { get; set; }
    public string Detail { get; set; } = "";
}

sealed class AssetsRecord
{
    public string Kernel { get; set; } = "";
    public string KernelSha256 { get; set; } = "";
    public string Vmm { get; set; } = "";
    public string VmmSha256 { get; set; } = "";
    public string Initrd { get; set; } = "";
    public string InitrdSha256 { get; set; } = "";
    public string GuestSource { get; set; } = "";
    public string GuestSourceSha256 { get; set; } = "";
    public string GuestBinary { get; set; } = "";
    public string GuestBinarySha256 { get; set; } = "";
}

sealed class ReadSetRecord
{
    public long WindowId { get; set; }
    public long GenerationId { get; set; }
    public string? BaselineId { get; set; }
    public bool ColdWindow { get; set; }
    public bool Complete { get; set; }
    public List<EntryRecord> Entries { get; set; } = new();
    public List<GapRecord> Gaps { get; set; } = new();
}

sealed class Report
{
    public bool Ok { get; set; }
    public string GeneratedAtUtc { get; set; } = "";
    public string RepoRoot { get; set; } = "";
    public AssetsRecord Assets { get; set; } = new();
    public int? VmmExitCode { get; set; }
    public bool TimedOut { get; set; }
    public long DurationMs { get; set; }
    public long TotalFuseRequests { get; set; }
    public int ProtocolFaults { get; set; }
    public bool InitSeen { get; set; }
    public long InitMajor { get; set; }
    public long InitMinor { get; set; }
    public bool SessionInitialized { get; set; }
    public bool SessionDestroyed { get; set; }
    public bool SessionFaulted { get; set; }
    public int? NegotiatedServerMinor { get; set; }
    public List<GuestResultRecord> GuestResults { get; set; } = new();
    public List<HostCheckRecord> HostChecks { get; set; } = new();
    public List<SwitchRecord> Switches { get; set; } = new();
    public Dictionary<string, long> OpcodeCounts { get; set; } = new();
    public ReadSetRecord ReadSet { get; set; } = new();
    public bool ByeReceived { get; set; }
    public string ByePayload { get; set; } = "";
    public string? FailureReason { get; set; }
    public long ListxattrSizeZeroProbes { get; set; }
    public long ListxattrSizeZeroProbesWithOutarg { get; set; }
    public int FuseReplyRetransmits { get; set; }
}
