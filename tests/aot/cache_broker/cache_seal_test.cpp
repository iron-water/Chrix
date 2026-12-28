// SPDX-License-Identifier: GPL-2.0-or-later
// Run with run-seal.ps1. The fixture emits both template kinds deterministically.
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <cstring>
#include <filesystem>
#include <cstdio>
#include <stdexcept>
#include <thread>
#include "aot_jitcache.h"

#ifdef CHRIX_SEAL_FIXTURE
#pragma comment(lib, "bcrypt.lib")
extern "C" __declspec(dllexport) void chrix_aot_sha256_4k(const uint8_t *page, uint8_t *sha) {
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<BYTE *>(page), 4096, sha, 32) < 0) std::abort();
}
extern "C" __declspec(dllexport) int chrix_aot_rule_identity(JitRuleIdentity *id) {
    *id = {};
    id->rule_abi = CHRIX_RULE_ABI;
    id->build_id = 42;
    return 1;
}
extern "C" __declspec(dllexport) int chrix_aot_jitcache_compile_trace(const uint8_t *page, uint16_t off, uint16_t flags,
                                                                     uint8_t *dst, uint32_t cap, uint32_t *len) {
    if (cap < 256) return 0;
    std::memset(dst, 0, 256);
    auto *th = reinterpret_cast<JitTplHdr *>(dst);
    th->n_entries = 1;
    th->n_relocs = off == 16 ? 1 : 0;
    th->key_flags = flags;
    th->main_len = th->code_len = 8;
    chrix_aot_rule_identity(&th->identity);
    chrix_aot_sha256_4k(page, reinterpret_cast<uint8_t *>(th->page_sha));
    auto *entry = reinterpret_cast<JitTplEntry *>(th + 1);
    entry->start_off = off;
    auto *rel = reinterpret_cast<JitTplReloc *>(entry + 1);
    if (th->n_relocs) *rel = {4, JIT_RELOC_SLAB0_REL32, JSTUB_EXIT, 0};
    auto *code = reinterpret_cast<uint8_t *>(rel + th->n_relocs);
    const uint8_t marker[8] = {0xf3, 0x0f, 0x1e, 0xfa, 0xcc, 0xcc, 0xcc, 0xcc};
    std::memcpy(code, marker, sizeof(marker));
    *len = th->rec_bytes = (static_cast<uint32_t>(code - dst) + 8u + 7u) & ~7u;
    th->checksum = jitc_checksum(th);
    return 1;
}
#else
namespace fs = std::filesystem;
static fs::path profile;
// Keep real DPAPI and ACL checks, isolating only the known folder in the test directory.
static HRESULT test_folder(REFKNOWNFOLDERID, DWORD, HANDLE, PWSTR *out) {
    size_t n = (profile.native().size() + 1) * sizeof(wchar_t);
    *out = static_cast<PWSTR>(CoTaskMemAlloc(n));
    if (!*out) return E_OUTOFMEMORY;
    std::memcpy(*out, profile.c_str(), n);
    return S_OK;
}
#define SHGetKnownFolderPath test_folder
#include "../../../native/g3/jitcache-broker.hpp"
#undef SHGetKnownFolderPath
using namespace chrix_jc;
static fs::path dll, cache;
static unsigned checks = 0;
static void require(bool ok, const char *what) {
    if (!ok) {
        std::fprintf(stderr, "FAIL %s (Win32 %lu)\n", what, GetLastError());
        throw std::runtime_error(what);
    }
    ++checks;
}
struct Session : PreparedCache {
    Session() { prepare({}, dll, *this, 1); require(missView != nullptr, "miss feedback available"); }
    ~Session() { cleanup_handles(*this); }
    void miss(uint16_t off, bool pair = false) {
        auto *p = static_cast<JitMissHdr *>(missView);
        std::memset(p->pages[0].sha256, 0xab, 32);
        const uint8_t guest[] = {0xb8, 0x34, 0x12, 0, 0, 0x83, 0xc0, 1, 0xc3};
        for (unsigned i = 0; i < 4; ++i) std::memcpy(p->pages[0].bytes + i * 16, guest, sizeof(guest));
        p->entries[0] = {0, off, 0};
        p->entries[1] = {0, 16, 0};
        p->n_pages = 1;
        p->n_entries = pair ? 2 : 1;
    }
};
static std::vector<BYTE> read_bytes(const fs::path &path) {
    MappedRo data;
    require(!data.open(path.wstring(), GENERIC_READ, 1), "read fixture file");
    return {data.view, data.view + data.size};
}
static void replace_bytes(const fs::path &path, const std::vector<BYTE> &bytes) {
    CacheHandle w;
    w.h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD done = 0;
    require(w.h != INVALID_HANDLE_VALUE && WriteFile(w.h, bytes.data(), static_cast<DWORD>(bytes.size()), &done, nullptr)
            && done == bytes.size(), "write test fixture");
}
static void check_section(HANDLE section, HANDLE pin, const fs::path &path, DWORD protection) {
    DWORD flags = 0;
    require(section && GetHandleInformation(section, &flags) && (flags & HANDLE_FLAG_INHERIT), "inheritable section");
    require(pin && GetHandleInformation(pin, &flags) && !(flags & HANDLE_FLAG_INHERIT), "private file pin");
    require(!MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0), "section denies write");
    if (protection == PAGE_READONLY) require(!MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0), "no executable metadata");
    DWORD access = FILE_MAP_READ | (protection == PAGE_READONLY ? 0u : FILE_MAP_EXECUTE);
    const void *view = MapViewOfFile(section, access, 0, 0, 0);
    MEMORY_BASIC_INFORMATION info{};
    require(view && VirtualQuery(view, &info, sizeof(info)) && info.Protect == protection && info.Type == MEM_MAPPED,
            "exact file view protection");
    UnmapViewOfFile(view);
    CacheHandle writer;
    writer.h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    require(writer.h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION, "active mapping denies writer");
}
static void run(bool fixture) {
    SealSecret key;
    require(key.load(true), "private Broker entropy");
    Session cold;
    cold.miss(0, true);
    commit(cold);
    require(cold.commitReason == JITC_R_WRITE_OK && cold.compiled == 2, "cold compile and publication");
    const auto bin = cache / (hex64(cold.buildTag) + L"-1.bin");
    Sidecars files(bin);
    auto data = read_bytes(bin), proof = read_bytes(files.seal);
    auto *hdr = reinterpret_cast<JitCacheHdr *>(data.data());
    require(jitc_check_header(hdr, data.size(), cold.buildTag) == JITC_OK, "unchanged v2 layout");
    std::vector<BYTE> expected(data.size(), 0xcc);
    unsigned count = 0;
    for (uint32_t pos = hdr->recs_off; pos < hdr->total_bytes;) {
        const auto *th = jitcache_validate_tpl(data.data(), hdr->recs_off, hdr->total_bytes, pos);
        require(th != nullptr, "valid Broker template");
        if (th->n_relocs == 0) {
            const auto start = pos + sizeof(*th) + th->n_entries * sizeof(JitTplEntry);
            std::memcpy(expected.data() + start, data.data() + start, th->code_len);
            ++count;
        }
        pos += th->rec_bytes;
    }
    require(!fixture || count == 1, "fixture exercises both relocation paths");
    require(count ? expected == read_bytes(files.pic) : !fs::exists(files.pic), "only PIC code at matching offsets");
    {
        Session hit;
        require(hit.roBytes == data.size() && hit.prepareReason == JITC_R_HIT_CACHE, "authenticated template hit");
        check_section(hit.roChildSec, hit.roPin, bin, PAGE_READONLY);
        if (count) check_section(hit.picChildSec, hit.picPin, files.pic, PAGE_EXECUTE_READ);
        else require(!hit.picChildSec, "no eligible code");
        commit(hit);
        require(!hit.picPin && !hit.roPin && !hit.picChildSec && !hit.roChildSec, "pins and sections cleaned up");
    }
    for (const auto &path : {bin, files.pic}) {
        if (!fs::exists(path)) continue;
        CacheHandle writer;
        writer.h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        require(writer.h != INVALID_HANDLE_VALUE, "competing writer opened");
        Session s;
        require(!s.picChildSec && ((path == bin) == !s.roChildSec), "no trust while a writer holds the file");
    }
    SetEnvironmentVariableW(L"CHRIX_NO_SHARED_PIC", L"1");
    { Session s; require(s.roChildSec && !s.picChildSec, "private template opt-out"); }
    SetEnvironmentVariableW(L"CHRIX_NO_SHARED_PIC", nullptr);
    if (count) {
        auto bad = expected;
        bad.back() ^= 1;
        replace_bytes(files.pic, bad);
        { Session s; require(s.roChildSec && !s.picChildSec, "tampered PIC gives private fallback"); }
        replace_bytes(files.pic, expected);
    }
    CacheSeal plain{};
    require(read_seal(files.seal, plain), "parse generated DPAPI seal");
    DATA_BLOB input{sizeof(plain), reinterpret_cast<BYTE *>(&plain)}, untrusted{};
    require(CryptProtectData(&input, L"Chrix jitcache", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &untrusted) != 0,
            "make account-only DPAPI test blob");
    replace_bytes(files.seal, {untrusted.pbData, untrusted.pbData + untrusted.cbData});
    LocalFree(untrusted.pbData);
    { Session s; require(!s.roChildSec && !s.picChildSec, "account-only DPAPI cannot authenticate cache"); }
    replace_bytes(files.seal, proof);
    const auto secretPath = fs::directory_iterator(profile / L"Chrix")->path();
    const auto saved = profile / L"saved.key";
    fs::rename(secretPath, saved);
    replace_bytes(secretPath, read_bytes(saved));
    { Session s; require(!s.roChildSec && !s.picChildSec, "same entropy under untrusted ACL is rejected"); }
    fs::remove(secretPath);
    fs::rename(saved, secretPath);
    fs::remove(files.seal);
    { Session s; require(!s.roChildSec && !s.picChildSec && s.prepareReason == JITC_R_DISCARD_SEAL, "no seal rejects template and PIC"); }
    auto damaged = proof;
    damaged.back() ^= 1;
    replace_bytes(files.seal, damaged);
    { Session s; require(!s.roChildSec && !s.picChildSec, "tampered seal"); }
    damaged = proof;
    damaged.push_back(0);
    replace_bytes(files.seal, damaged);
    { Session s; require(!s.roChildSec && !s.picChildSec, "extra bytes after seal rejected"); }
    replace_bytes(files.seal, proof);
    Session pending;
    require(pending.roChildSec != nullptr, "base cache accepted");
    // Plant a newer file while the first generation is pinned. Even a valid template
    // checksum and a copied prior seal must not suffice for merge or duplicate lookup.
    const auto newer = cache / (hex64(cold.buildTag) + L"-2.bin");
    Sidecars next(newer);
    fs::copy_file(files.seal, next.seal);
    fs::copy_file(bin, newer);
    { Session s; require(!s.roChildSec && !s.picChildSec, "seal is sequence-bound"); }
    auto *th = reinterpret_cast<JitTplHdr *>(data.data() + hdr->recs_off);
    th->page_sha[2] ^= 1;
    th->checksum = jitc_checksum(th);
    replace_bytes(newer, data);
    pending.miss(32);
    commit(pending);
    require(!pending.carried && pending.compiled == 1 && pending.commitReason == JITC_R_WRITE_OK, "unsealed merge rejected");
    require(!fs::exists(bin) && !fs::exists(files.seal) && !fs::exists(files.pic), "old generation GC");
    Session a, b;
    require(a.seq == 3 && a.roChildSec && b.roChildSec, "replacement verified");
    a.miss(0); b.miss(16);
    std::thread first([&]() { commit(a); });
    std::thread second([&]() { commit(b); });
    first.join(); second.join();
    require(a.commitReason == JITC_R_WRITE_OK && b.commitReason == JITC_R_WRITE_OK && a.carried + b.carried == 3,
            "concurrent commits reauthenticate latest generation");
    fs::path latest;
    { Session s; require(s.seq == 5 && s.roChildSec, "concurrent generations committed"); latest = s.cachePath; }
    auto finalData = read_bytes(latest);
    // Mutate code without breaking the public checksum or lookup key. Only the
    // authenticated digest distinguishes this file from a usable cache hit.
    const auto *lastHdr = reinterpret_cast<const JitCacheHdr *>(finalData.data());
    const auto *slots = reinterpret_cast<const JitCacheSlot *>(lastHdr + 1);
    uint32_t off0 = 0;
    for (uint32_t i = 0; i < lastHdr->n_slots; ++i) {
        if (slots[i].rec_off && slots[i].off == 0) { off0 = slots[i].rec_off; break; }
    }
    require(off0 && jitcache_validate_tpl(finalData.data(), lastHdr->recs_off, lastHdr->total_bytes, off0),
            "pristine offset-zero record");
    auto *target = reinterpret_cast<JitTplHdr *>(finalData.data() + off0);
    auto *code = finalData.data() + off0 + sizeof(*target) + target->n_entries * sizeof(JitTplEntry)
                 + target->n_relocs * sizeof(JitTplReloc);
    require(target->code_len > 4, "mutable non-entry code byte");
    const std::vector<BYTE> pristine(code, code + target->code_len);
    code[target->code_len - 1] ^= 1;
    target->checksum = jitc_checksum(target);
    const auto *sha = reinterpret_cast<const uint8_t *>(target->page_sha);
    require(jitcache_lookup(finalData.data(), lastHdr->total_bytes, cold.buildTag, sha, 0, 0) == target,
            "modified code still passes the legacy checksum and lookup");
    replace_bytes(latest, finalData);
    Session broken;
    require(!broken.roChildSec && !broken.picChildSec && broken.prepareReason == JITC_R_DISCARD_SEAL, "full template digest");
    broken.miss(0);
    commit(broken);
    require(!broken.carried && broken.compiled == 1 && broken.commitReason == JITC_R_WRITE_OK, "tampering bypasses duplicate fast path");
    Session clean;
    require(clean.seq == 6 && clean.roChildSec, "replacement generation authenticated");
    auto repaired = read_bytes(clean.cachePath);
    const auto *only = jitcache_lookup(repaired.data(), clean.roBytes, clean.buildTag, sha, 0, 0);
    require(reinterpret_cast<const JitCacheHdr *>(repaired.data())->n_records == 1 && only &&
            only->code_len == pristine.size(), "only independently recompiled record persisted");
    const auto *recompiled = reinterpret_cast<const BYTE *>(only + 1) + only->n_entries * sizeof(JitTplEntry)
                             + only->n_relocs * sizeof(JitTplReloc);
    require(std::memcmp(recompiled, pristine.data(), pristine.size()) == 0, "tampered code never resealed");
    std::printf("PASS %u checks, %u zero-relocation templates of 2\n", checks, count);
}
int wmain(int argc, wchar_t **argv) {
    if (argc != 2 && argc != 3) return 2;
    dll = fs::absolute(argv[1]);
    profile = fs::absolute(argv[0]).parent_path() / (L"seal-test-" + std::to_wstring(GetCurrentProcessId()));
    if (!fs::create_directory(profile)) return 2;
    cache = profile / L"custom-cache";
    SetEnvironmentVariableW(L"CHRIX_JITCACHE_DIR", cache.c_str());
    SetEnvironmentVariableW(L"CHRIX_NO_JITCACHE", nullptr);
    SetEnvironmentVariableW(L"CHRIX_NO_SHARED_PIC", nullptr);
    int rc = 0;
    try { run(argc == 2); }
    catch (const std::exception &e) { std::fprintf(stderr, "%s\n", e.what()); rc = 1; }
    fs::remove_all(profile);
    return rc;
}
#endif
