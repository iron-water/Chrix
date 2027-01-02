// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.WhpTests;

// Drives the guest serial protocol: answers FUSE_REQ frames with the real
// ReadOnlyFuseProjection, answers CTRL frames (generation switches, opcode
// counting marks), collects guest RESULT frames, and finally asserts on the
// server-side read set, counters and the loaded fixtures.
sealed class Experiment
{
    static readonly (string Name, FuseOpcode Op)[] NamedOps =
    {
        ("init", FuseOpcode.Init), ("lookup", FuseOpcode.Lookup), ("forget", FuseOpcode.Forget),
        ("batchforget", FuseOpcode.BatchForget), ("getattr", FuseOpcode.Getattr),
        ("setattr", FuseOpcode.Setattr), ("readlink", FuseOpcode.Readlink),
        ("open", FuseOpcode.Open), ("read", FuseOpcode.Read), ("write", FuseOpcode.Write),
        ("flush", FuseOpcode.Flush), ("release", FuseOpcode.Release), ("fsync", FuseOpcode.Fsync),
        ("fsyncdir", FuseOpcode.Fsyncdir), ("statfs", FuseOpcode.Statfs),
        ("opendir", FuseOpcode.Opendir), ("readdir", FuseOpcode.Readdir),
        ("releasedir", FuseOpcode.Releasedir), ("access", FuseOpcode.Access),
        ("create", FuseOpcode.Create), ("mkdir", FuseOpcode.Mkdir), ("unlink", FuseOpcode.Unlink),
        ("rmdir", FuseOpcode.Rmdir), ("rename", FuseOpcode.Rename), ("rename2", FuseOpcode.Rename2),
        ("setxattr", FuseOpcode.Setxattr), ("getxattr", FuseOpcode.Getxattr),
        ("listxattr", FuseOpcode.Listxattr), ("removexattr", FuseOpcode.Removexattr),
        ("destroy", FuseOpcode.Destroy), ("lseek", FuseOpcode.Lseek),
        ("interrupt", FuseOpcode.Interrupt), ("fallocate", FuseOpcode.Fallocate),
        ("copyfilerange", FuseOpcode.CopyFileRange), ("tmpfile", FuseOpcode.Tmpfile),
        ("syncfs", FuseOpcode.Syncfs), ("statx", FuseOpcode.Statx),
    };

    readonly FixtureSet _fixtures;
    readonly ReadOnlyFuseProjection _session;
    readonly VmmProcess _vmm;
    ProjectionGeneration _currentGeneration;
    long _listxattrProbesSeen;
    long _listxattrProbesWithOutarg;

    readonly List<GuestResultRecord> _guestResults = new();
    readonly List<HostCheckRecord> _hostChecks = new();
    readonly List<string> _guestLogs = new();
    readonly List<SwitchRecord> _switches = new();
    readonly Dictionary<FuseOpcode, long> _counts = new();
    readonly Dictionary<string, Dictionary<FuseOpcode, long>> _marks = new();

    long _totalFuseRequests;
    int _protocolFaults;
    byte[]? _pendingPayload;
    byte _pendingType;
    long _pendingReplyAt;
    int _pendingRetransmits;
    int _replyRetransmits;
    bool _helloSeen;
    bool _byeReceived;
    string _byePayload = "";
    bool _initSeen;
    uint _initMajor;
    uint _initMinor;
    bool _timedOut;
    string? _failureReason;

    public Experiment(FixtureSet fixtures, ReadOnlyFuseProjection session,
        ProjectionGeneration initialGeneration, VmmProcess vmm)
    {
        _fixtures = fixtures;
        _session = session;
        _currentGeneration = initialGeneration;
        _vmm = vmm;
    }

    public IReadOnlyList<GuestResultRecord> GuestResults => _guestResults;
    public IReadOnlyList<HostCheckRecord> HostChecks => _hostChecks;
    public IReadOnlyList<string> GuestLogs => _guestLogs;
    public IReadOnlyList<SwitchRecord> Switches => _switches;
    public bool TimedOut => _timedOut;
    public string? FailureReason => _failureReason;

    public void Run(int timeoutSeconds)
    {
        long deadline = Environment.TickCount64 + timeoutSeconds * 1000L;
        while (true)
        {
            if (_vmm.TryTakeFrame(out WireFrame frame, 100))
            {
                HandleFrame(frame);
                continue;
            }
            // Application-level retransmit for a reply that may have been
            // dropped on the guest's COM1 receive path (the VMM's 8250 RX
            // interrupt edge can be missed while THRI is pending).  TX from
            // the guest is polled /dev/port and never lost.  If the kernel
            // already consumed the first copy, writing the same frame again
            // only fails with ENOENT inside /dev/fuse, which the guest logs
            // and ignores.
            if (_pendingPayload != null &&
                Environment.TickCount64 - _pendingReplyAt >= 1500 &&
                _pendingRetransmits < 10)
            {
                _vmm.SendFrame(_pendingType, _pendingPayload);
                _pendingReplyAt = Environment.TickCount64;
                _pendingRetransmits++;
                _replyRetransmits++;
                continue;
            }
            if (_vmm.HasExited)
            {
                for (int i = 0; i < 100; i++)
                {
                    if (_vmm.TryTakeFrame(out WireFrame after, 50))
                    {
                        HandleFrame(after);
                        continue;
                    }
                    if (_vmm.FrameReaderCompleted) break;
                }
                break;
            }
            if (Environment.TickCount64 > deadline)
            {
                _timedOut = true;
                _failureReason = $"host deadline of {timeoutSeconds}s expired before the VMM exited";
                _vmm.Kill();
                break;
            }
        }
        _vmm.WaitForExit(3000);
        EvaluateAfterExit();
    }

    void HandleFrame(WireFrame frame)
    {
        switch (frame.Type)
        {
            case FrameType.Hello:
                _helloSeen = true;
                _vmm.SendText(FrameType.HelloAck, "ack");
                break;
            case FrameType.Log:
                _guestLogs.Add(Encoding.UTF8.GetString(frame.Payload));
                break;
            case FrameType.Result:
                ClearPendingReply();
                HandleResult(Encoding.UTF8.GetString(frame.Payload));
                break;
            case FrameType.Ctrl:
                ClearPendingReply();
                HandleCtrl(Encoding.UTF8.GetString(frame.Payload));
                break;
            case FrameType.Bye:
                ClearPendingReply();
                _byeReceived = true;
                _byePayload = Encoding.UTF8.GetString(frame.Payload);
                break;
            case FrameType.FuseReq:
                HandleFuseRequest(frame.Payload);
                break;
        }
    }

    void ClearPendingReply()
    {
        _pendingPayload = null;
        _pendingRetransmits = 0;
    }

    void SetPendingReply(byte type, byte[] payload)
    {
        _pendingType = type;
        _pendingPayload = payload;
        _pendingReplyAt = Environment.TickCount64;
        _pendingRetransmits = 0;
    }

    void HandleResult(string text)
    {
        string[] parts = text.Split('\t', 3);
        if (parts.Length != 3)
        {
            _protocolFaults++;
            _guestLogs.Add("malformed RESULT frame: " + text);
            return;
        }
        _guestResults.Add(new GuestResultRecord
        {
            Name = parts[0],
            Ok = parts[1] == "1",
            Detail = parts[2],
        });
    }

    void HandleFuseRequest(byte[] payload)
    {
        if (payload.Length < FuseWire.InHeaderSize)
        {
            _protocolFaults++;
            return;
        }
        FuseInHeader header;
        try
        {
            header = FuseWire.ParseInHeader(payload);
        }
        catch (Exception)
        {
            _protocolFaults++;
            return;
        }
        _totalFuseRequests++;
        _counts[header.Opcode] = _counts.GetValueOrDefault(header.Opcode) + 1;
        if (header.Opcode != FuseOpcode.Forget && header.Opcode != FuseOpcode.BatchForget &&
            header.Opcode != FuseOpcode.Interrupt)
        {
            ClearPendingReply();
        }

        if (header.Opcode == FuseOpcode.Init && payload.Length >= FuseWire.InHeaderSize + FuseWire.InitInSize)
        {
            try
            {
                FuseInitIn init = FuseWire.ParseInitIn(payload.AsSpan(FuseWire.InHeaderSize));
                _initSeen = true;
                _initMajor = init.Major;
                _initMinor = init.Minor;
            }
            catch (Exception)
            {
            }
        }

        byte[]? reply;
        try
        {
            reply = _session.Process(payload);
        }
        catch (FuseProtocolException e)
        {
            _protocolFaults++;
            _guestLogs.Add("host FUSE protocol fault: " + e.Message);
            return;
        }

        // Linux's size==0 LISTXATTR probe expects struct fuse_getxattr_out
        // (8 bytes: uint32 size, uint32 padding) in the reply body; a
        // header-only reply is turned into EIO by fuse_copy_out_args and
        // breaks overlayfs copy-up / whiteout / rename.  Verify the server's
        // reply shape for every such probe instead of altering it.
        if (reply != null && header.Opcode == FuseOpcode.Listxattr &&
            payload.Length == FuseWire.InHeaderSize + FuseWire.GetxattrInSize)
        {
            FuseGetxattrIn inarg = FuseWire.ParseGetxattrIn(payload.AsSpan(FuseWire.InHeaderSize));
            if (inarg.Size == 0)
            {
                _listxattrProbesSeen++;
                bool hasOutarg = reply.Length == FuseWire.OutHeaderSize + FuseWire.GetxattrOutSize &&
                                 FuseWire.ParseOutHeader(reply).Error == 0 &&
                                 System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(
                                     reply.AsSpan(FuseWire.OutHeaderSize)) == 0;
                if (hasOutarg) _listxattrProbesWithOutarg++;
            }
        }
        if (reply != null)
        {
            _vmm.SendFrame(FrameType.FuseReply, reply);
            SetPendingReply(FrameType.FuseReply, reply);
        }
    }

    void HandleCtrl(string text)
    {
        int sp = text.IndexOf(' ');
        string id = sp > 0 ? text[..sp] : text;
        string cmd = sp > 0 ? text[(sp + 1)..].Trim() : "";
        string resp;
        if (cmd == "info")
        {
            resp = GenInfo();
        }
        else if (cmd.StartsWith("switch ", StringComparison.Ordinal))
        {
            resp = HandleSwitch(cmd[7..].Trim());
        }
        else if (cmd.StartsWith("mark ", StringComparison.Ordinal))
        {
            string tag = cmd[5..].Trim();
            _marks[tag] = new Dictionary<FuseOpcode, long>(_counts);
            resp = "ok";
        }
        else if (cmd.StartsWith("since ", StringComparison.Ordinal))
        {
            resp = HandleSince(cmd[6..].Trim());
        }
        else
        {
            resp = "err unknown-command";
        }
        byte[] responseBytes = Encoding.UTF8.GetBytes($"{id} {resp}");
        _vmm.SendFrame(FrameType.CtrlResp, responseBytes);
        SetPendingReply(FrameType.CtrlResp, responseBytes);
    }

    string GenInfo()
    {
        ProjectionGeneration gen = _currentGeneration;
        return $"ok gen={gen.GenerationId} digest={gen.ManifestDigest} baseline={gen.BaselineId}";
    }

    string HandleSwitch(string name)
    {
        CasManifest? manifest = name switch
        {
            "genB" => _fixtures.ManifestB,
            "genA2" => _fixtures.ManifestA,
            "genA" => _fixtures.ManifestA,
            _ => null,
        };
        if (manifest == null) return $"err unknown-generation {name}";
        ProjectionGeneration gen = _session.SwitchGeneration(manifest);
        _currentGeneration = gen;
        _switches.Add(new SwitchRecord
        {
            Argument = name,
            GenerationId = gen.GenerationId,
            Digest = gen.ManifestDigest,
            Baseline = gen.BaselineId,
        });
        return $"ok gen={gen.GenerationId} digest={gen.ManifestDigest} baseline={gen.BaselineId}";
    }

    string HandleSince(string tag)
    {
        if (!_marks.TryGetValue(tag, out Dictionary<FuseOpcode, long>? mark))
            return "err no-mark";
        var sb = new StringBuilder("ok");
        long total = 0;
        foreach (var pair in _counts)
        {
            total += pair.Value - mark.GetValueOrDefault(pair.Key);
        }
        sb.Append(" total=").Append(total);
        long named = 0;
        foreach (var (name, op) in NamedOps)
        {
            long delta = _counts.GetValueOrDefault(op) - mark.GetValueOrDefault(op);
            named += delta;
            sb.Append(' ').Append(name).Append('=').Append(delta);
        }
        sb.Append(" other=").Append(total - named);
        _marks.Remove(tag);
        return sb.ToString();
    }

    long Count(FuseOpcode op) => _counts.GetValueOrDefault(op);

    void Check(string name, bool ok, string detail)
    {
        _hostChecks.Add(new HostCheckRecord { Name = name, Ok = ok, Detail = detail });
    }

    void EvaluateAfterExit()
    {
        int? exit = _vmm.ExitCode;
        Check("vmm.exit", exit == 0,
            $"exit={(exit.HasValue ? exit.Value.ToString() : "<none>")} timedOut={_timedOut} writeErrors={_vmm.WriteErrors}");

        Check("guest.hello", _helloSeen, _helloSeen ? "hello frame received" : "no hello frame");
        Check("guest.bye", _byeReceived, _byeReceived ? _byePayload : "no bye frame");

        int distinctNames = _guestResults.Select(r => r.Name).Distinct(StringComparer.Ordinal).Count();
        Check("guest.result_count", _guestResults.Count >= 30 && distinctNames == _guestResults.Count,
            $"results={_guestResults.Count} distinct={distinctNames}");
        var failedGuest = _guestResults.Where(r => !r.Ok).ToList();
        Check("guest.all_results_ok", failedGuest.Count == 0,
            failedGuest.Count == 0
                ? $"{_guestResults.Count} guest results PASS"
                : "FAILED: " + string.Join(" | ", failedGuest.Select(r => $"{r.Name}: {r.Detail}")));

        Check("session.initialized", _session.Initialized,
            $"Initialized={_session.Initialized} negotiatedMinor={(_session.Initialized ? _session.NegotiatedMinor : 0)}");
        Check("session.negotiated_minor", _session.Initialized && _session.NegotiatedMinor == 31,
            $"serverMin={(_session.Initialized ? _session.NegotiatedMinor : 0)} kernelMinor={_initMinor}");
        Check("session.not_faulted", !_session.Faulted, $"Faulted={_session.Faulted} protocolFaults={_protocolFaults}");
        Check("init.seen_once", _initSeen && Count(FuseOpcode.Init) == 1,
            $"initCount={Count(FuseOpcode.Init)} major={_initMajor} minor={_initMinor}");
        Check("init.kernel_version", _initSeen && _initMajor == 7 && _initMinor >= 31,
            $"major={_initMajor} minor={_initMinor}");
        Check("session.destroyed_informational", true,
            $"Destroyed={_session.Destroyed} destroyOpcodeCount={Count(FuseOpcode.Destroy)}");
        Check("fuse.listxattr_size0_probe",
            _listxattrProbesSeen > 0 && _listxattrProbesWithOutarg == _listxattrProbesSeen,
            $"sizeZeroProbes={_listxattrProbesSeen} withFuseGetxattrOut(8B,size=0)={_listxattrProbesWithOutarg} " +
            "(overlayfs probes the lower inode with size==0 before copy-up/whiteout/rename)");
        Check("fuse.reply_retransmits_informational", true,
            $"retransmits={_replyRetransmits} (application-level resend when a reply may have been lost on the " +
            "guest COM1 RX interrupt path)");

        long lookup = Count(FuseOpcode.Lookup), getattr = Count(FuseOpcode.Getattr);
        long open = Count(FuseOpcode.Open), read = Count(FuseOpcode.Read);
        long opendir = Count(FuseOpcode.Opendir), readdir = Count(FuseOpcode.Readdir);
        long release = Count(FuseOpcode.Release), releasedir = Count(FuseOpcode.Releasedir);
        long readlink = Count(FuseOpcode.Readlink), forget = Count(FuseOpcode.Forget);
        long access = Count(FuseOpcode.Access), destroy = Count(FuseOpcode.Destroy);
        long getxattr = Count(FuseOpcode.Getxattr), listxattr = Count(FuseOpcode.Listxattr);
        long statfs = Count(FuseOpcode.Statfs), flush = Count(FuseOpcode.Flush);
        Check("fuse.core_opcodes",
            lookup > 0 && getattr > 0 && open > 0 && read > 0 && opendir > 0 && readdir > 0 &&
            release > 0 && releasedir > 0 && readlink > 0,
            $"total={_totalFuseRequests} lookup={lookup} getattr={getattr} open={open} read={read} " +
            $"opendir={opendir} readdir={readdir} release={release} releasedir={releasedir} " +
            $"readlink={readlink} forget={forget} access={access} flush={flush} " +
            $"getxattr={getxattr} listxattr={listxattr} statfs={statfs} destroy={destroy}");

        // The direct-FUSE read-only probes (guest phase fuse.rofs.*) make the
        // kernel send CREATE / MKDIR / UNLINK / RENAME to the server, which
        // answers EROFS (the guest asserts errno 30).  The overlayfs writes go
        // to the tmpfs upper layer and must never produce FUSE data writes,
        // setattr or xattr mutations on the read-only lower.
        long unexpected = Count(FuseOpcode.Write) + Count(FuseOpcode.Setattr) + Count(FuseOpcode.Setxattr) +
                          Count(FuseOpcode.Removexattr) + Count(FuseOpcode.Fallocate) +
                          Count(FuseOpcode.CopyFileRange) + Count(FuseOpcode.Tmpfile) +
                          Count(FuseOpcode.Syncfs) + Count(FuseOpcode.Symlink) + Count(FuseOpcode.Mknod) +
                          Count(FuseOpcode.Link);
        Check("fuse.no_lower_mutations", unexpected == 0,
            $"unexpectedMutations={unexpected} (write={Count(FuseOpcode.Write)} setattr={Count(FuseOpcode.Setattr)} " +
            $"setxattr={Count(FuseOpcode.Setxattr)} fallocate={Count(FuseOpcode.Fallocate)} " +
            $"copyfilerange={Count(FuseOpcode.CopyFileRange)} tmpfile={Count(FuseOpcode.Tmpfile)} " +
            $"syncfs={Count(FuseOpcode.Syncfs)} symlink={Count(FuseOpcode.Symlink)} mknod={Count(FuseOpcode.Mknod)} " +
            $"link={Count(FuseOpcode.Link)})");
        long rofsProbes = Count(FuseOpcode.Create) + Count(FuseOpcode.Mkdir) + Count(FuseOpcode.Unlink) +
                          Count(FuseOpcode.Rename) + Count(FuseOpcode.Rename2);
        Check("fuse.rofs_probe_opcodes", rofsProbes == 4,
            $"create={Count(FuseOpcode.Create)} mkdir={Count(FuseOpcode.Mkdir)} unlink={Count(FuseOpcode.Unlink)} " +
            $"rename={Count(FuseOpcode.Rename)} rename2={Count(FuseOpcode.Rename2)}");

        Check("switches.count", _switches.Count == 3, $"count={_switches.Count}");
        if (_switches.Count == 3)
        {
            var s0 = _switches[0];
            var s1 = _switches[1];
            var s2 = _switches[2];
            Check("switches.generation_ids", s0.GenerationId == 2 && s1.GenerationId == 3 && s2.GenerationId == 4,
                $"gen ids={s0.GenerationId},{s1.GenerationId},{s2.GenerationId}");
            Check("switches.digests",
                s0.Digest != s1.Digest && s1.Digest == s2.Digest &&
                s1.Digest == _fixtures.ManifestA.Digest && s0.Digest == _fixtures.ManifestB.Digest,
                $"genB={s0.Digest[..16]} genA2={s1.Digest[..16]} genA={s2.Digest[..16]} " +
                $"digestA={_fixtures.ManifestA.Digest[..16]} digestB={_fixtures.ManifestB.Digest[..16]}");
        }

        EvaluateReadSet();
    }

    void EvaluateReadSet()
    {
        ReadSetSnapshot snapshot = _session.TakeReadSet(false);

        Check("readset.cold_window", snapshot.ColdWindow, $"ColdWindow={snapshot.ColdWindow} window={snapshot.WindowId}");
        Check("readset.not_complete", !snapshot.Complete,
            $"Complete={snapshot.Complete} cold={snapshot.ColdWindow} entries={snapshot.Entries.Count} gaps={snapshot.Gaps.Count}");

        Check("readset.content.hello",
            snapshot.Find(ReadEntryKind.ContentRead, "hello.txt")?.Digest == _fixtures.DigestHelloA,
            DigestDetail(snapshot, ReadEntryKind.ContentRead, "hello.txt", _fixtures.DigestHelloA));
        Check("readset.content.only_in_b",
            snapshot.Find(ReadEntryKind.ContentRead, "only-in-B.txt")?.Digest == _fixtures.DigestOnlyB,
            DigestDetail(snapshot, ReadEntryKind.ContentRead, "only-in-B.txt", _fixtures.DigestOnlyB));
        Check("readset.content.hot",
            snapshot.Find(ReadEntryKind.ContentRead, "hot.txt")?.Digest == _fixtures.DigestHot,
            DigestDetail(snapshot, ReadEntryKind.ContentRead, "hot.txt", _fixtures.DigestHot));
        Check("readset.content.nested",
            snapshot.Find(ReadEntryKind.ContentRead, "spec/nested/data.bin")?.Digest == _fixtures.DigestData,
            DigestDetail(snapshot, ReadEntryKind.ContentRead, "spec/nested/data.bin", _fixtures.DigestData));
        Check("readset.content.readme",
            snapshot.Find(ReadEntryKind.ContentRead, "spec/readme.md")?.Digest == _fixtures.DigestReadme,
            DigestDetail(snapshot, ReadEntryKind.ContentRead, "spec/readme.md", _fixtures.DigestReadme));
        Check("readset.content.extra",
            snapshot.Find(ReadEntryKind.ContentRead, "spec/extra.txt")?.Digest == _fixtures.DigestExtra,
            DigestDetail(snapshot, ReadEntryKind.ContentRead, "spec/extra.txt", _fixtures.DigestExtra));
        Check("readset.content.shared",
            snapshot.Find(ReadEntryKind.ContentRead, "shared.txt")?.Digest == _fixtures.DigestShared,
            DigestDetail(snapshot, ReadEntryKind.ContentRead, "shared.txt", _fixtures.DigestShared));

        string expectedRootListing = _currentGeneration.Root.ListingDigest ?? "";
        string expectedDocsListing = _currentGeneration.Find("spec")?.ListingDigest ?? "";
        Check("readset.listing.root",
            snapshot.Find(ReadEntryKind.DirListing, "")?.Digest == expectedRootListing &&
            expectedRootListing.Length == 64,
            ListingDetail(snapshot, "", expectedRootListing));
        Check("readset.listing.docs",
            snapshot.Find(ReadEntryKind.DirListing, "spec")?.Digest == expectedDocsListing &&
            expectedDocsListing.Length == 64,
            ListingDetail(snapshot, "spec", expectedDocsListing));

        Check("readset.stat.hello", snapshot.Find(ReadEntryKind.StatOnly, "hello.txt") != null,
            "StatOnly hello.txt present=" + (snapshot.Find(ReadEntryKind.StatOnly, "hello.txt") != null));
        Check("readset.lookup_miss.nope", snapshot.Find(ReadEntryKind.LookupMiss, "nope.txt") != null,
            "LookupMiss nope.txt present=" + (snapshot.Find(ReadEntryKind.LookupMiss, "nope.txt") != null));
        Check("readset.lookup_miss.only_in_a",
            snapshot.Find(ReadEntryKind.LookupMiss, "only-in-A.txt") != null,
            "LookupMiss only-in-A.txt present=" +
            (snapshot.Find(ReadEntryKind.LookupMiss, "only-in-A.txt") != null));

        var stale = snapshot.Gaps.Where(g => g.Kind == CoverageGapKind.StaleGeneration).ToList();
        Check("readset.gap.stale_generation",
            stale.Count > 0 && stale.Any(g => g.Path == "hello.txt"),
            $"staleGaps={stale.Count} paths=[{string.Join(",", stale.Select(g => g.Path).Distinct())}]");
        var changed = snapshot.Gaps.Where(g => g.Kind == CoverageGapKind.GenerationChanged).ToList();
        Check("readset.gap.generation_changed", changed.Count > 0, $"generationChangedGaps={changed.Count}");
        Check("readset.no_hot_window", snapshot.Gaps.All(g => g.Kind != CoverageGapKind.HotWindow),
            $"hotWindowGaps={snapshot.Gaps.Count(g => g.Kind == CoverageGapKind.HotWindow)}");
    }

    static string DigestDetail(ReadSetSnapshot snapshot, ReadEntryKind kind, string path, string digest)
    {
        ReadEntry? entry = snapshot.Find(kind, path);
        if (entry == null) return $"{kind} {path} MISSING (expected digest {digest[..16]}...)";
        string actual = entry.Digest ?? "<null>";
        string shown = actual.Length > 16 ? actual[..16] : actual;
        return $"{kind} {path} digest={shown}... expected={digest[..16]}... ok={entry.Digest == digest}";
    }

    static string ListingDetail(ReadSetSnapshot snapshot, string path, string expected)
    {
        ReadEntry? entry = snapshot.Find(ReadEntryKind.DirListing, path);
        return entry == null
            ? $"DirListing '{path}' MISSING (expected {expected[..Math.Min(16, expected.Length)]}...)"
            : $"DirListing '{path}' digest={entry.Digest} expected={expected} ok={entry.Digest == expected}";
    }

    public Report BuildReport(AssetsRecord assets, string repoRoot, int? vmmExitCode, long durationMs)
    {
        bool guestOk = _guestResults.Count >= 30 && _guestResults.All(r => r.Ok);
        bool hostOk = _hostChecks.All(c => c.Ok);
        bool ok = guestOk && hostOk && !_timedOut && vmmExitCode == 0 && _protocolFaults == 0;
        ReadSetSnapshot snapshot = _session.TakeReadSet(false);

        var report = new Report
        {
            Ok = ok,
            GeneratedAtUtc = DateTime.UtcNow.ToString("o"),
            RepoRoot = repoRoot,
            Assets = assets,
            VmmExitCode = vmmExitCode,
            TimedOut = _timedOut,
            DurationMs = durationMs,
            TotalFuseRequests = _totalFuseRequests,
            ProtocolFaults = _protocolFaults,
            InitSeen = _initSeen,
            InitMajor = _initMajor,
            InitMinor = _initMinor,
            SessionInitialized = _session.Initialized,
            NegotiatedServerMinor = _session.Initialized ? (int?)_session.NegotiatedMinor : null,
            SessionDestroyed = _session.Destroyed,
            SessionFaulted = _session.Faulted,
            GuestResults = _guestResults.ToList(),
            HostChecks = _hostChecks.ToList(),
            Switches = _switches.ToList(),
            OpcodeCounts = _counts
                .OrderByDescending(p => p.Value)
                .ToDictionary(p => p.Key.ToString(), p => p.Value),
            ByeReceived = _byeReceived,
            ByePayload = _byePayload,
            FailureReason = _failureReason,
            ListxattrSizeZeroProbes = _listxattrProbesSeen,
            ListxattrSizeZeroProbesWithOutarg = _listxattrProbesWithOutarg,
            FuseReplyRetransmits = _replyRetransmits,
            ReadSet = new ReadSetRecord
            {
                WindowId = snapshot.WindowId,
                GenerationId = snapshot.GenerationId,
                BaselineId = snapshot.BaselineId,
                ColdWindow = snapshot.ColdWindow,
                Complete = snapshot.Complete,
                Entries = snapshot.Entries.Select(e => new EntryRecord
                {
                    Kind = e.Kind.ToString(),
                    Path = e.Path,
                    Digest = e.Digest,
                }).ToList(),
                Gaps = snapshot.Gaps.Select(g => new GapRecord
                {
                    Kind = g.Kind.ToString(),
                    Path = g.Path,
                    Detail = g.Detail,
                }).ToList(),
            },
        };
        if (!ok && report.FailureReason == null)
        {
            var problems = new List<string>();
            if (vmmExitCode != 0) problems.Add($"vmmExit={vmmExitCode}");
            var badGuest = _guestResults.Where(r => !r.Ok).Select(r => r.Name).ToList();
            if (badGuest.Count > 0) problems.Add("guestFailed=" + string.Join(",", badGuest));
            var badHost = _hostChecks.Where(c => !c.Ok).Select(c => c.Name).ToList();
            if (badHost.Count > 0) problems.Add("hostFailed=" + string.Join(",", badHost));
            if (_protocolFaults > 0) problems.Add($"protocolFaults={_protocolFaults}");
            report.FailureReason = string.Join("; ", problems);
        }
        return report;
    }
}
