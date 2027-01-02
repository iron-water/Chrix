// SPDX-License-Identifier: GPL-2.0-or-later
// chrix-memory-probe: P0-07 (E3) and P3-03 (E3') experiment entry point.
// Builds with MSVC C++20 (/std:c++20 /W4 /WX) and prints one JSON report.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "experiments.hpp"

using namespace chrix::memory;

namespace {

inline constexpr double kMiB = 1024.0 * 1024.0;

const char* kHelp =
    "chrix-memory-probe - E3 / E3' sparse PAGE_WRITECOPY + WHP GPA memory experiments\n"
    "\n"
    "Suites:\n"
    "  --suite all|e3|e3prime|selftest|capabilities   (default: all)\n"
    "  --mode auto|whp|host-only                      (default: auto)\n"
    "E3:\n"
    "  --levels 1,4,8,16          machines per level (4 GiB VMs by default)\n"
    "  --gib 4                    guest RAM per machine\n"
    "  --allocated-percent 6.25   share of 1 MiB chunks backed by the baseline section\n"
    "  --baseline-fill sample|full  sample = one 4 KiB page per chunk, full = whole chunk\n"
    "  --write-mib 16             CoW pages written per machine (round-robin over chunks)\n"
    "  --write-full               write every mapped chunk instead of --write-mib\n"
    "  --hole-pages 8             64 KiB hole chunks committed+written per machine\n"
    "  --seed <u32>               deterministic bitmap seed\n"
    "E3':\n"
    "  --e3p-gib <n>              guest RAM for the generation chain (default: --gib)\n"
    "  --e3p-generations 1,3,5    chain depths to compare\n"
    "  --e3p-gen-dirty-percent 1.5625  dirty 1 MiB chunks added per incremental generation\n"
    "  --e3p-seed <u32>\n"
    "  --no-flatten               skip the flatten phase\n"
    "Stop-loss:\n"
    "  --min-free-commit-mib 1024   never leave less than this much free system commit\n"
    "  --max-process-private-mib 4096  per-process commit ceiling\n"
    "  --projection-overhead-mib 16    per-VM allowance for page tables/EPT in the precheck\n"
    "Output:\n"
    "  --out <file>               also write the JSON report to a file\n"
    "  --compact                  single-line JSON\n"
    "  --help\n"
    "Internal (spawned by the WHP E3 driver):\n"
    "  --worker-e3 --section-handle <n>   one-machine worker process; speaks a line protocol on stdin/stdout\n"
    "\n"
    "Exit codes: 0 ok (including a triggered stop-loss), 1 experiment failure,\n"
    "            2 usage error, 3 WHP requested but unavailable.\n";

bool ParseU32List(const char* text, std::vector<uint32_t>& out) {
    out.clear();
    const char* p = text;
    while (*p) {
        char* end = nullptr;
        unsigned long v = std::strtoul(p, &end, 10);
        if (end == p || v > 100000ul) return false;
        out.push_back(static_cast<uint32_t>(v));
        p = end;
        if (*p == ',') ++p;
        else if (*p != '\0') return false;
    }
    return !out.empty();
}

bool ParseDouble(const char* text, double& out) {
    char* end = nullptr;
    const double v = std::strtod(text, &end);
    if (end == text || *end != '\0') return false;
    out = v;
    return true;
}

bool ParseU32(const char* text, uint32_t& out) {
    char* end = nullptr;
    const unsigned long v = std::strtoul(text, &end, 10);
    if (end == text || *end != '\0' || v > 0xFFFFFFFFul) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

int Usage(const char* message) {
    if (message && *message) std::fprintf(stderr, "chrix-memory-probe: %s\n", message);
    std::fputs(kHelp, stderr);
    return 2;
}

Json ConfigJson(const Config& cfg) {
    Json o = Json::object();
    o.set("suite", cfg.suite);
    o.set("mode", cfg.mode);
    o.set("gibPerVm", cfg.gibPerVm);
    Json levels = Json::array();
    for (uint32_t v : cfg.levels) levels.push(v);
    o.set("levels", std::move(levels));
    o.set("allocatedPercent", cfg.allocatedPercent);
    o.set("baselineFill", cfg.baselineFill);
    o.set("writeMiBPerVm", cfg.writeMiBPerVm);
    o.set("writeFull", cfg.writeFull);
    o.set("holePagesPerVm", cfg.holePagesPerVm);
    o.set("seed", cfg.seed);
    o.set("e3pGib", cfg.e3pGib);
    Json gens = Json::array();
    for (uint32_t v : cfg.e3pGenerations) gens.push(v);
    o.set("e3pGenerations", std::move(gens));
    o.set("e3pGenDirtyPercent", cfg.e3pGenDirtyPercent);
    o.set("e3pFlatten", cfg.e3pFlatten);
    o.set("e3pSeed", cfg.e3pSeed);
    o.set("minFreeCommitMiB", cfg.minFreeCommitMiB);
    o.set("maxProcessPrivateMiB", cfg.maxProcessPrivateMiB);
    o.set("projectionOverheadMiBPerVm", cfg.projectionOverheadMiBPerVm);
    return o;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    Config cfg;
    bool workerMode = false;
    uintptr_t sectionHandle = 0;
    for (int i = 1; i < argc; ++i) {
        std::string arg;
        {
            const wchar_t* w = argv[i];
            while (*w) {
                if (*w < 128) arg.push_back(static_cast<char>(*w));
                ++w;
            }
        }
        // Wide argv -> narrow next token helper.
        auto nextValue = [&](std::string& out) -> bool {
            if (i + 1 >= argc) return false;
            ++i;
            out.clear();
            const wchar_t* w = argv[i];
            while (*w) {
                if (*w < 128) out.push_back(static_cast<char>(*w));
                ++w;
            }
            return true;
        };
        std::string value;
        if (arg == "--help" || arg == "-h") {
            std::fputs(kHelp, stdout);
            return 0;
        } else if (arg == "--suite") {
            if (!nextValue(value)) return Usage("--suite needs a value");
            if (value != "all" && value != "e3" && value != "e3prime" && value != "selftest" &&
                value != "capabilities") {
                return Usage("unknown suite");
            }
            cfg.suite = value;
        } else if (arg == "--mode") {
            if (!nextValue(value)) return Usage("--mode needs a value");
            if (value != "auto" && value != "whp" && value != "host-only") return Usage("unknown mode");
            cfg.mode = value;
        } else if (arg == "--levels") {
            if (!nextValue(value) || !ParseU32List(value.c_str(), cfg.levels)) return Usage("bad --levels list");
        } else if (arg == "--gib") {
            if (!nextValue(value) || !ParseDouble(value.c_str(), cfg.gibPerVm) || cfg.gibPerVm <= 0.0 ||
                cfg.gibPerVm > 16.0) {
                return Usage("bad --gib");
            }
        } else if (arg == "--allocated-percent") {
            if (!nextValue(value) || !ParseDouble(value.c_str(), cfg.allocatedPercent) ||
                cfg.allocatedPercent < 0.0 || cfg.allocatedPercent > 100.0) {
                return Usage("bad --allocated-percent");
            }
        } else if (arg == "--baseline-fill") {
            if (!nextValue(value)) return Usage("--baseline-fill needs a value");
            if (value != "sample" && value != "full") return Usage("bad --baseline-fill");
            cfg.baselineFill = value;
        } else if (arg == "--write-mib") {
            if (!nextValue(value) || !ParseDouble(value.c_str(), cfg.writeMiBPerVm) || cfg.writeMiBPerVm < 0.0) {
                return Usage("bad --write-mib");
            }
        } else if (arg == "--write-full") {
            cfg.writeFull = true;
        } else if (arg == "--hole-pages") {
            if (!nextValue(value) || !ParseU32(value.c_str(), cfg.holePagesPerVm)) return Usage("bad --hole-pages");
        } else if (arg == "--seed") {
            if (!nextValue(value) || !ParseU32(value.c_str(), cfg.seed)) return Usage("bad --seed");
        } else if (arg == "--e3p-gib") {
            if (!nextValue(value) || !ParseDouble(value.c_str(), cfg.e3pGib) || cfg.e3pGib < 0.0 ||
                cfg.e3pGib > 16.0) {
                return Usage("bad --e3p-gib");
            }
        } else if (arg == "--e3p-generations") {
            if (!nextValue(value) || !ParseU32List(value.c_str(), cfg.e3pGenerations)) {
                return Usage("bad --e3p-generations");
            }
        } else if (arg == "--e3p-gen-dirty-percent") {
            if (!nextValue(value) || !ParseDouble(value.c_str(), cfg.e3pGenDirtyPercent) ||
                cfg.e3pGenDirtyPercent < 0.0 || cfg.e3pGenDirtyPercent > 100.0) {
                return Usage("bad --e3p-gen-dirty-percent");
            }
        } else if (arg == "--e3p-seed") {
            if (!nextValue(value) || !ParseU32(value.c_str(), cfg.e3pSeed)) return Usage("bad --e3p-seed");
        } else if (arg == "--no-flatten") {
            cfg.e3pFlatten = false;
        } else if (arg == "--min-free-commit-mib") {
            if (!nextValue(value) || !ParseDouble(value.c_str(), cfg.minFreeCommitMiB) || cfg.minFreeCommitMiB < 0.0) {
                return Usage("bad --min-free-commit-mib");
            }
        } else if (arg == "--max-process-private-mib") {
            if (!nextValue(value) || !ParseDouble(value.c_str(), cfg.maxProcessPrivateMiB) ||
                cfg.maxProcessPrivateMiB <= 0.0) {
                return Usage("bad --max-process-private-mib");
            }
        } else if (arg == "--projection-overhead-mib") {
            if (!nextValue(value) || !ParseDouble(value.c_str(), cfg.projectionOverheadMiBPerVm) ||
                cfg.projectionOverheadMiBPerVm < 0.0) {
                return Usage("bad --projection-overhead-mib");
            }
        } else if (arg == "--out") {
            if (!nextValue(value)) return Usage("--out needs a value");
            cfg.outPath = value;
        } else if (arg == "--compact") {
            cfg.pretty = false;
        } else if (arg == "--worker-e3") {
            workerMode = true;
        } else if (arg == "--section-handle") {
            if (!nextValue(value)) return Usage("--section-handle needs a value");
            sectionHandle = static_cast<uintptr_t>(_strtoui64(value.c_str(), nullptr, 10));
        } else {
            char buf[200];
            std::snprintf(buf, sizeof(buf), "unknown argument: %s", arg.c_str());
            return Usage(buf);
        }
    }

    if (workerMode) {
        return RunE3WorkerMode(cfg, sectionHandle);
    }

    WhpApi api;
    const WhpCapabilities caps = ProbeWhp(api);
    std::vector<WhpMapVariantResult> variants;
    GuestWriteProbe guestProbe;
    MultiPartitionProbe multiPartition;
    Json missing = Json::array();
    const bool probeWhpDetails = cfg.suite != "selftest";
    if (probeWhpDetails && caps.available()) {
        variants = ProbeMapVariants(api);
        multiPartition = ProbeMultiPartitionLimit(api);
        guestProbe = RunGuestWriteProbe(api);
    }
    Json whpJson = BuildWhpCapabilitiesJson(api, caps, variants, guestProbe, &missing);
    if (multiPartition.attempted) {
        Json mp = Json::object();
        mp.set("supported", multiPartition.supported);
        mp.set("firstMapHr", HrText(multiPartition.firstMapHr));
        mp.set("secondMapHr", HrText(multiPartition.secondMapHr));
        mp.set("secondMapHrName", HrName(multiPartition.secondMapHr));
        if (!multiPartition.detail.empty()) mp.set("detail", multiPartition.detail);
        whpJson.set("multiPartitionSameProcess", std::move(mp));
        if (!multiPartition.supported && caps.available()) {
            Json lim = Json::object();
            lim.set("id", "whp.multi_partition_per_process");
            lim.set("detail", multiPartition.detail.empty()
                                  ? "second live partition rejects WHvMapGpaRange in the same process"
                                  : multiPartition.detail);
            lim.set("hresult", HrText(multiPartition.secondMapHr));
            missing.push(std::move(lim));
        }
    }
    whpJson.set("missing", std::move(missing));

    if (cfg.suite == "capabilities") {
        Json report = Json::object();
        report.set("schema", "chrix.memory.capabilities.v1");
        report.set("tool", "chrix-memory-probe");
        report.set("version", "1.0.0");
        report.set("generatedAtUtc", FormatIsoUtcNow());
        report.set("host", BuildHostJson());
        report.set("whp", std::move(whpJson));
        const std::string text = cfg.pretty ? report.dump(2) : report.dump(0);
        std::fputs(text.c_str(), stdout);
        if (!cfg.outPath.empty()) {
            FILE* f = nullptr;
            if (fopen_s(&f, cfg.outPath.c_str(), "wb") == 0 && f) {
                std::fwrite(text.data(), 1, text.size(), f);
                std::fclose(f);
            }
        }
        return 0;
    }

    bool useWhp = false;
    std::string fallbackReason;
    if (cfg.mode == "host-only") {
        fallbackReason = "requested";
    } else if (!caps.available()) {
        if (cfg.mode == "whp") {
            Json report = Json::object();
            report.set("schema", "chrix.memory.e3.v1");
            report.set("tool", "chrix-memory-probe");
            report.set("version", "1.0.0");
            report.set("generatedAtUtc", FormatIsoUtcNow());
            report.set("suite", cfg.suite);
            report.set("mode", cfg.mode);
            report.set("backend", "unavailable");
            report.set("error", "WHP requested with --mode whp but the Windows Hypervisor Platform is unavailable");
            report.set("whp", std::move(whpJson));
            const std::string text = cfg.pretty ? report.dump(2) : report.dump(0);
            std::fputs(text.c_str(), stdout);
            return 3;
        }
        fallbackReason = "whp-unavailable";
    } else {
        bool cowWriteOk = false;
        for (const WhpMapVariantResult& v : variants) {
            if (v.name == "cow_view_read_write_track" && v.ok) cowWriteOk = true;
        }
        if (cowWriteOk) {
            useWhp = true;
        } else {
            fallbackReason = "whp-cow-write-map-rejected";
        }
    }

    Json report = Json::object();
    report.set("schema", "chrix.memory.e3.v1");
    report.set("tool", "chrix-memory-probe");
    report.set("version", "1.0.0");
    report.set("generatedAtUtc", FormatIsoUtcNow());
    report.set("suite", cfg.suite);
    report.set("mode", cfg.mode);
    report.set("backend", useWhp ? "whp" : "host-only");
    if (!fallbackReason.empty()) report.set("fallbackReason", fallbackReason);
    report.set("config", ConfigJson(cfg));
    report.set("host", BuildHostJson());
    report.set("whp", std::move(whpJson));

    Json notes = Json::array();
    notes.push("PAGE_WRITECOPY section views are charged against process commit for the whole mapped view at "
               "map time; see selftest.cow_view_commit_charge and e3 levels[].memory.processPrivateDeltaMapBytes.");
    notes.push("system.* counters come from GetPerformanceInfo and are machine-wide (they move with other "
               "processes); process.privateUsageBytes is this probe's own commit charge.");
    notes.push("WHvQueryGpaRangeDirtyBitmap returns the dirty bitmap and clears the queried dirty state "
               "(see whp.guestWriteProbe.dirtyBitPersistsAfterQuery).");
    notes.push("E3 writes are host-side stores through the mapped PAGE_WRITECOPY view; the guest EPT write path "
               "is validated separately by whp.guestWriteProbe (real-mode vCPU store).");
    notes.push("faultMs samples bracket one 8-byte store with two QueryPerformanceCounter calls and include QPC "
               "overhead.");
    notes.push("Holes stay MEM_RESERVE; the hole write phase commits 64 KiB chunks explicitly, mirroring "
               "chrix_commit_ram in native/g3/shim-device.c.");
    notes.push("On this Windows build a second live WHP partition in the same process rejects WHvMapGpaRange with "
               "0xC0370008 (see whp.multiPartitionSameProcess); the WHP E3 backend therefore runs one worker process "
               "per machine, matching Chrix's per-machine Worker layout.");
    notes.push("e3.write.faultMs percentiles for the WHP backend are combined across worker processes by "
               "page-count-weighted mean.");
    report.set("notes", std::move(notes));

    bool ok = true;

    if (cfg.suite == "selftest") {
        Json st = RunSelfTest(cfg);
        const Json* passed = st.find("passed");
        ok = passed && passed->as_bool(false);
        report.set("selftest", std::move(st));
    } else {
        if (cfg.suite == "all" || cfg.suite == "e3" || cfg.suite == "e3prime") {
            Json hostOnly = RunHostOnlyCheck(cfg);
            const Json* hostOnlyOk = hostOnly.find("ok");
            if (!(hostOnlyOk && hostOnlyOk->as_bool(false)) && !useWhp) ok = false;
            report.set("hostOnlyCheck", std::move(hostOnly));
        }
        if (cfg.suite == "all" || cfg.suite == "e3") {
            ExperimentOutcome outcome = RunE3(cfg, api, useWhp, fallbackReason);
            if (!outcome.ok) ok = false;
            report.set("e3", std::move(outcome.json));
        }
        if (cfg.suite == "all" || cfg.suite == "e3prime") {
            ExperimentOutcome outcome = RunE3Prime(cfg, api, useWhp, fallbackReason);
            if (!outcome.ok) ok = false;
            report.set("e3prime", std::move(outcome.json));
        }
    }

    const std::string text = cfg.pretty ? report.dump(2) : report.dump(0);
    std::fputs(text.c_str(), stdout);
    if (!cfg.outPath.empty()) {
        FILE* f = nullptr;
        if (fopen_s(&f, cfg.outPath.c_str(), "wb") != 0 || !f) {
            std::fprintf(stderr, "chrix-memory-probe: cannot write %s\n", cfg.outPath.c_str());
            return 1;
        }
        std::fwrite(text.data(), 1, text.size(), f);
        std::fclose(f);
    }
    api.Unload();
    return ok ? 0 : 1;
}
