// SPDX-License-Identifier: GPL-2.0-or-later
// Entry point for the standalone WHP probe (P0-06).
//
//   whp_probe.exe self   [--iterations N] [--out file]   probe the current process context
//   whp_probe.exe matrix [--iterations N] [--out file]   probe self + non-elevated child +
//                                                         zero-capability AppContainer child
#include "json.hpp"
#include "whp_checks.hpp"
#include "win_context.hpp"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <WinHvPlatformDefs.h>

#include <cstdio>
#include <cstdlib>
#include <string>
#include <utility>
#include <vector>

namespace whp_probe {

namespace {

using pfn_WHvCreatePartition = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE*);
using pfn_WHvDeletePartition = HRESULT(WINAPI*)(WHV_PARTITION_HANDLE);

template <typename T>
T LoadSymbol(HMODULE module, const char* name) {
#pragma warning(push)
#pragma warning(disable : 4191)
    return reinterpret_cast<T>(GetProcAddress(module, name));
#pragma warning(pop)
}

std::wstring ExePath() {
    wchar_t buffer[32768];
    const DWORD length = GetModuleFileNameW(nullptr, buffer, 32768);
    return std::wstring(buffer, length);
}

std::string TrimToJsonObject(const std::string& text) {
    const size_t first = text.find('{');
    const size_t last = text.rfind('}');
    if (first == std::string::npos || last == std::string::npos || last < first) return {};
    return text.substr(first, last - first + 1);
}

bool WriteTextFile(const std::wstring& path, const std::string& text) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(file, text.data(), static_cast<DWORD>(text.size()), &written, nullptr) != FALSE &&
                    written == text.size();
    CloseHandle(file);
    return ok;
}

const JsonValue* Field(const JsonValue* value, const char* key) {
    return value ? value->find(key) : nullptr;
}

bool BoolField(const JsonValue* value, const char* key, bool fallback = false) {
    const JsonValue* field = Field(value, key);
    return field && field->isBool() ? field->boolean : fallback;
}

std::string StringField(const JsonValue* value, const char* key, const char* fallback = "") {
    const JsonValue* field = Field(value, key);
    return field && field->isString() ? field->string : std::string(fallback);
}

double NumberField(const JsonValue* value, const char* key, double fallback = 0.0) {
    const JsonValue* field = Field(value, key);
    return field && field->isNumber() ? field->number : fallback;
}

struct ContextEntry {
    std::string name;
    std::string source;  // "self" | "spawned" | "skipped"
    std::string skipReason;
    ChildLaunch launch;
    std::string resultJson;
    bool resultValid = false;
    JsonValue parsed;
    std::string parseError;
};

void AdoptChildOutput(ContextEntry& entry) {
    entry.launch.stdoutValidJson = false;
    const std::string trimmed = TrimToJsonObject(entry.launch.stdoutText);
    if (trimmed.empty()) {
        entry.parseError = "child stdout did not contain a JSON object";
        return;
    }
    if (!ParseJson(trimmed, entry.parsed, &entry.parseError)) {
        return;
    }
    entry.resultJson = trimmed;
    entry.resultValid = true;
    entry.launch.stdoutValidJson = true;
}

struct ContextSummary {
    bool valid = false;
    bool elevated = false;
    bool appContainer = false;
    double capabilityCount = 0;
    std::string integrityRid;
    bool apiLoaded = false;
    std::string hypervisorHr;
    bool hypervisorOk = false;
    bool hypervisorValue = false;
    bool whpAvailable = false;
    std::string createPartitionHr;
    bool createPartitionOk = false;
    std::string minimalStatus;
    bool minimalOk = false;
    bool cancelOk = false;
    bool doorbellOk = false;
    bool reclaimRan = false;
    bool reclaimAllStepsOk = false;
    bool reclaimLeaked = false;
    double reclaimDelta = 0;
};

ContextSummary Summarize(const ContextEntry& entry) {
    ContextSummary summary;
    if (!entry.resultValid) return summary;
    const JsonValue& result = entry.parsed;
    summary.valid = true;
    const JsonValue* context = result.find("context");
    summary.elevated = BoolField(context, "elevated");
    summary.appContainer = BoolField(context, "appContainer");
    summary.capabilityCount = NumberField(context, "capabilityCount");
    summary.integrityRid = StringField(context, "integrityRid");
    summary.apiLoaded = BoolField(result.find("api"), "loaded");
    const JsonValue* hypervisor = Field(result.find("capabilities"), "hypervisorPresent");
    if (hypervisor) {
        summary.hypervisorHr = StringField(hypervisor, "hr");
        summary.hypervisorOk = BoolField(hypervisor, "ok");
        summary.hypervisorValue = BoolField(hypervisor, "value");
    }
    summary.whpAvailable = BoolField(&result, "whpAvailable");
    const JsonValue* minimal = result.find("minimalExecution");
    summary.minimalStatus = StringField(minimal, "status");
    summary.minimalOk = BoolField(minimal, "ok");
    const JsonValue* createStep = Field(Field(minimal, "steps"), "createPartition");
    summary.createPartitionHr = StringField(createStep, "hr");
    summary.createPartitionOk = BoolField(createStep, "ok");
    summary.cancelOk = BoolField(result.find("cancellation"), "ok");
    summary.doorbellOk = BoolField(result.find("doorbell"), "ok");
    const JsonValue* reclaim = result.find("handleReclaim");
    if (reclaim) {
        summary.reclaimRan = !BoolField(reclaim, "skipped");
        summary.reclaimAllStepsOk = BoolField(reclaim, "allStepsOk");
        summary.reclaimLeaked = BoolField(reclaim, "leaked");
        summary.reclaimDelta = NumberField(reclaim, "delta");
    }
    return summary;
}

struct HandoffProbe {
    bool tested = false;
    bool createCalled = false;
    HRESULT createHr = E_FAIL;
    bool getHandleInformationCalled = false;
    bool getHandleInformationOk = false;
    DWORD getHandleInformationError = 0;
    DWORD handleFlags = 0;
    bool duplicateHandleCalled = false;
    bool duplicateHandleOk = false;
    DWORD duplicateHandleError = 0;
    bool deleteCalled = false;
    HRESULT deleteHr = E_FAIL;
    bool duplicable = false;
};

HandoffProbe RunHandoffProbe() {
    HandoffProbe probe;
    HMODULE module = LoadLibraryExW(L"WinHvPlatform.dll", nullptr, 0);
    if (!module) return probe;
    auto createPartition = LoadSymbol<pfn_WHvCreatePartition>(module, "WHvCreatePartition");
    auto deletePartition = LoadSymbol<pfn_WHvDeletePartition>(module, "WHvDeletePartition");
    if (!createPartition || !deletePartition) {
        FreeLibrary(module);
        return probe;
    }
    WHV_PARTITION_HANDLE partition = nullptr;
    probe.tested = true;
    probe.createCalled = true;
    probe.createHr = createPartition(&partition);
    if (FAILED(probe.createHr)) {
        FreeLibrary(module);
        return probe;
    }
    probe.getHandleInformationCalled = true;
    DWORD flags = 0;
    const BOOL infoOk = GetHandleInformation(reinterpret_cast<HANDLE>(partition), &flags);
    probe.getHandleInformationOk = infoOk != FALSE;
    probe.getHandleInformationError = infoOk ? 0 : GetLastError();
    probe.handleFlags = flags;

    probe.duplicateHandleCalled = true;
    HANDLE duplicate = nullptr;
    const BOOL dupOk = DuplicateHandle(GetCurrentProcess(), reinterpret_cast<HANDLE>(partition),
                                       GetCurrentProcess(), &duplicate, 0, TRUE, DUPLICATE_SAME_ACCESS);
    probe.duplicateHandleOk = dupOk != FALSE;
    probe.duplicateHandleError = dupOk ? 0 : GetLastError();
    if (duplicate) CloseHandle(duplicate);
    probe.duplicable = probe.getHandleInformationOk && probe.duplicateHandleOk;

    probe.deleteCalled = true;
    probe.deleteHr = deletePartition(partition);
    FreeLibrary(module);
    return probe;
}

void WriteHandoffProbe(JsonWriter& json, const HandoffProbe& probe) {
    json.beginObject();
    json.key("attempted"); json.boolean(probe.tested);
    if (!probe.tested) {
        json.key("reason"); json.string("WinHvPlatform.dll or partition exports unavailable");
        json.endObject();
        return;
    }
    json.key("createPartition");
    json.beginObject();
    json.key("called"); json.boolean(probe.createCalled);
    json.key("hr"); json.string(Hex32(static_cast<uint32_t>(probe.createHr)));
    json.key("ok"); json.boolean(SUCCEEDED(probe.createHr));
    json.endObject();
    json.key("getHandleInformation");
    json.beginObject();
    json.key("called"); json.boolean(probe.getHandleInformationCalled);
    json.key("ok"); json.boolean(probe.getHandleInformationOk);
    json.key("win32"); json.number(static_cast<uint64_t>(probe.getHandleInformationError));
    json.key("flags"); json.string(Hex32(probe.handleFlags));
    json.endObject();
    json.key("duplicateHandle");
    json.beginObject();
    json.key("called"); json.boolean(probe.duplicateHandleCalled);
    json.key("ok"); json.boolean(probe.duplicateHandleOk);
    json.key("win32"); json.number(static_cast<uint64_t>(probe.duplicateHandleError));
    json.endObject();
    json.key("deletePartition");
    json.beginObject();
    json.key("called"); json.boolean(probe.deleteCalled);
    json.key("hr"); json.string(Hex32(static_cast<uint32_t>(probe.deleteHr)));
    json.key("ok"); json.boolean(SUCCEEDED(probe.deleteHr));
    json.endObject();
    json.key("duplicable"); json.boolean(probe.duplicable);
    json.endObject();
}

std::string BuildMatrixJson(int iterations) {
    const TokenIdentity selfIdentity = QuerySelfIdentity();
    const std::wstring executable = ExePath();
    const std::wstring childArgs = L"self --iterations " + std::to_wstring(iterations);

    ContextEntry elevated, standard, appContainer;
    elevated.name = "elevated";
    standard.name = "standard";
    appContainer.name = "appcontainer";

    const bool selfIsAppContainer = selfIdentity.appContainer;
    const bool selfIsElevated = selfIdentity.elevated && !selfIsAppContainer;
    const bool selfIsStandard = !selfIdentity.elevated && !selfIsAppContainer;

    HANDLE restrictedToken = nullptr;
    if (selfIsElevated) restrictedToken = CreateRestrictedStandardToken();

    // The current process is the context that matches its own token.
    if (selfIsElevated) {
        elevated.source = "self";
        elevated.resultJson = RunSelfProbeJson(iterations);
        elevated.resultValid = ParseJson(elevated.resultJson, elevated.parsed, &elevated.parseError);
    } else {
        elevated.source = "skipped";
        elevated.skipReason = selfIsAppContainer ? "caller is an AppContainer token"
                                                 : "caller token is not elevated (TokenIsElevated = 0)";
    }
    if (selfIsStandard) {
        standard.source = "self";
        standard.resultJson = RunSelfProbeJson(iterations);
        standard.resultValid = ParseJson(standard.resultJson, standard.parsed, &standard.parseError);
    }
    if (selfIsAppContainer) {
        appContainer.source = "self";
        appContainer.resultJson = RunSelfProbeJson(iterations);
        appContainer.resultValid = ParseJson(appContainer.resultJson, appContainer.parsed, &appContainer.parseError);
    }

    if (!selfIsStandard) {
        standard.source = "spawned";
        if (!selfIsElevated) {
            standard.source = "skipped";
            standard.skipReason = "caller is an AppContainer token; cannot spawn a medium-IL child";
        } else if (!restrictedToken) {
            standard.source = "skipped";
            standard.skipReason = "CreateRestrictedStandardToken failed (win32 " +
                                  std::to_string(GetLastError()) + ")";
        } else {
            standard.launch = SpawnStandardChild(executable, childArgs, restrictedToken);
            AdoptChildOutput(standard);
        }
    }
    if (!selfIsAppContainer) {
        appContainer.source = "spawned";
        appContainer.launch = SpawnAppContainerChild(executable, childArgs, selfIsElevated ? restrictedToken : nullptr);
        AdoptChildOutput(appContainer);
    }
    if (restrictedToken) CloseHandle(restrictedToken);

    const std::vector<ContextEntry*> ordered = {&elevated, &standard, &appContainer};
    std::vector<ContextSummary> summaries;
    summaries.reserve(ordered.size());
    for (const ContextEntry* entry : ordered) summaries.push_back(Summarize(*entry));

    const HandoffProbe handoff = RunHandoffProbe();

    JsonWriter json;
    json.beginObject();
    json.key("schema"); json.string("chrix.whp-probe/1");
    json.key("mode"); json.string("matrix");
    {
        SYSTEMTIME utc{};
        GetSystemTime(&utc);
        char stamp[32];
        std::snprintf(stamp, sizeof(stamp), "%04u-%02u-%02uT%02u:%02u:%02uZ",
                      static_cast<unsigned>(utc.wYear), static_cast<unsigned>(utc.wMonth),
                      static_cast<unsigned>(utc.wDay), static_cast<unsigned>(utc.wHour),
                      static_cast<unsigned>(utc.wMinute), static_cast<unsigned>(utc.wSecond));
        json.key("generatedAtUtc"); json.string(stamp);
    }
    json.key("host"); WriteHostFacts(json);
    json.key("caller"); WriteIdentity(json, selfIdentity);

    json.key("contexts");
    json.beginArray();
    for (size_t i = 0; i < ordered.size(); ++i) {
        const ContextEntry& entry = *ordered[i];
        json.beginObject();
        json.key("name"); json.string(entry.name);
        json.key("source"); json.string(entry.source);
        if (entry.source == "skipped") {
            json.key("skipped"); json.boolean(true);
            json.key("reason"); json.string(entry.skipReason);
        } else {
            if (entry.source == "spawned") {
                json.key("launch"); WriteChildLaunch(json, entry.launch);
            }
            json.key("result");
            if (entry.resultValid) {
                json.raw(entry.resultJson);
            } else {
                json.beginObject();
                json.key("parseError"); json.string(entry.parseError);
                json.key("stdout"); json.string(entry.launch.stdoutText);
                json.key("stderr"); json.string(entry.launch.stderrText);
                json.endObject();
            }
        }
        json.endObject();
    }
    json.endArray();

    json.key("crossProcessPartitionHandle"); WriteHandoffProbe(json, handoff);

    json.key("summary");
    json.beginObject();
    json.key("contextsRun");
    json.beginArray();
    for (const ContextEntry* entry : ordered) {
        if (entry->source != "skipped") json.string(entry->name);
    }
    json.endArray();
    json.key("contextsSkipped");
    json.beginArray();
    for (const ContextEntry* entry : ordered) {
        if (entry->source == "skipped") {
            json.beginObject();
            json.key("name"); json.string(entry->name);
            json.key("reason"); json.string(entry->skipReason);
            json.endObject();
        }
    }
    json.endArray();

    auto writeBoolMap = [&](const char* key, bool (*getter)(const ContextSummary&, bool&)) {
        json.key(key);
        json.beginObject();
        for (size_t i = 0; i < ordered.size(); ++i) {
            json.key(ordered[i]->name);
            bool hasValue = false;
            const bool value = getter(summaries[i], hasValue);
            if (hasValue) json.boolean(value); else json.nullValue();
        }
        json.endObject();
    };
    auto writeStringMap = [&](const char* key, std::string (*getter)(const ContextSummary&, bool&)) {
        json.key(key);
        json.beginObject();
        for (size_t i = 0; i < ordered.size(); ++i) {
            json.key(ordered[i]->name);
            bool hasValue = false;
            const std::string value = getter(summaries[i], hasValue);
            if (hasValue) json.string(value); else json.nullValue();
        }
        json.endObject();
    };

    writeBoolMap("whpApiAccess", [](const ContextSummary& s, bool& has) { has = s.valid; return s.whpAvailable; });
    writeStringMap("whpApiAccessHr", [](const ContextSummary& s, bool& has) {
        has = s.valid && !s.hypervisorHr.empty();
        return s.hypervisorHr;
    });
    writeStringMap("createPartitionHr", [](const ContextSummary& s, bool& has) {
        has = s.valid && !s.createPartitionHr.empty();
        return s.createPartitionHr;
    });
    writeBoolMap("createPartitionOk", [](const ContextSummary& s, bool& has) {
        has = s.valid && !s.createPartitionHr.empty();
        return s.createPartitionOk;
    });
    writeStringMap("minimalExecutionStatus", [](const ContextSummary& s, bool& has) {
        has = s.valid;
        return s.minimalStatus;
    });
    writeBoolMap("minimalVcpuExecutionOk", [](const ContextSummary& s, bool& has) {
        has = s.valid && s.minimalStatus == "ok";
        return s.minimalOk;
    });
    writeBoolMap("cancellationOk", [](const ContextSummary& s, bool& has) {
        has = s.valid && s.minimalOk;
        return s.cancelOk;
    });
    writeBoolMap("doorbellOk", [](const ContextSummary& s, bool& has) {
        has = s.valid && s.minimalOk;
        return s.doorbellOk;
    });

    json.key("handleReclaim");
    json.beginObject();
    for (size_t i = 0; i < ordered.size(); ++i) {
        json.key(ordered[i]->name);
        const ContextSummary& s = summaries[i];
        if (!s.valid) {
            json.nullValue();
            continue;
        }
        json.beginObject();
        json.key("ran"); json.boolean(s.reclaimRan);
        json.key("allStepsOk"); json.boolean(s.reclaimAllStepsOk);
        json.key("delta"); json.number(static_cast<int64_t>(s.reclaimDelta));
        json.key("leaked"); json.boolean(s.reclaimLeaked);
        json.endObject();
    }
    json.endObject();
    json.endObject();  // summary

    json.endObject();
    return json.take();
}

void PrintUsage() {
    std::fprintf(stderr, "usage: whp_probe.exe <self|matrix> [--iterations N] [--out <file>]\n");
}

}  // namespace

}  // namespace whp_probe

int wmain(int argc, wchar_t** argv) {
    using namespace whp_probe;

    std::wstring mode = L"self";
    int iterations = 16;
    std::wstring outPath;
    for (int i = 1; i < argc; ++i) {
        const std::wstring arg = argv[i];
        if (arg == L"--iterations" && i + 1 < argc) {
            iterations = _wtoi(argv[++i]);
        } else if (arg == L"--out" && i + 1 < argc) {
            outPath = argv[++i];
        } else if (arg == L"self" || arg == L"matrix" || arg == L"child") {
            mode = arg;
        } else {
            PrintUsage();
            return 2;
        }
    }
    if (iterations < 1) iterations = 1;
    if (iterations > 1000) iterations = 1000;

    std::string document;
    if (mode == L"matrix") {
        document = BuildMatrixJson(iterations);
    } else {
        document = RunSelfProbeJson(iterations);
    }
    document.push_back('\n');

    if (!outPath.empty()) {
        if (!WriteTextFile(outPath, document)) {
            std::fprintf(stderr, "whp_probe: cannot write output file (win32 %lu)\n", GetLastError());
            return 3;
        }
    } else {
        std::fwrite(document.data(), 1, document.size(), stdout);
        std::fflush(stdout);
    }
    return 0;
}
