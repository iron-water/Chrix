// Boot assets (bzImage + initramfs), zero page, cmdline, e820 and ACPI tables.
#include "../vmm.h"

#include "../attached_devices.h"

#include <bcrypt.h>
#include <cstring>
#include <cstdio>

#pragma comment(lib, "bcrypt.lib")

namespace chrix::whp::linuxvm {

namespace {

uint16_t Rd16(const uint8_t* p) { uint16_t v; memcpy(&v, p, 2); return v; }
uint32_t Rd32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; }
uint64_t Rd64(const uint8_t* p) { uint64_t v; memcpy(&v, p, 8); return v; }
void Wr16(uint8_t* p, uint16_t v) { memcpy(p, &v, 2); }
void Wr32(uint8_t* p, uint32_t v) { memcpy(p, &v, 4); }
void Wr64(uint8_t* p, uint64_t v) { memcpy(p, &v, 8); }

bool ReadWholeFile(const std::wstring& path, std::vector<uint8_t>& out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h, &size) || size.QuadPart < 0 || size.QuadPart > (512ll << 20)) {
        CloseHandle(h);
        return false;
    }
    out.resize((size_t)size.QuadPart);
    size_t done = 0;
    while (done < out.size()) {
        DWORD got = 0;
        DWORD want = (DWORD)std::min<size_t>(out.size() - done, 1u << 20);
        if (!ReadFile(h, out.data() + done, want, &got, nullptr) || got == 0) {
            CloseHandle(h);
            return false;
        }
        done += got;
    }
    CloseHandle(h);
    return true;
}

void FillTableHeader(std::vector<uint8_t>& t, const char sig[4], uint32_t length, uint8_t revision,
                     const char oem[6], const char oemTable[8], uint32_t oemRev) {
    t.assign(length, 0);
    memcpy(t.data(), sig, 4);
    Wr32(t.data() + 4, length);
    t[8] = revision;
    t[9] = 0;  // checksum filled later
    memcpy(t.data() + 10, oem, 6);
    memcpy(t.data() + 16, oemTable, 8);
    Wr32(t.data() + 24, oemRev);
    memcpy(t.data() + 28, "CHRX", 4);
    Wr32(t.data() + 32, 1);
}

void FixChecksum(std::vector<uint8_t>& t) {
    t[9] = 0;
    uint8_t sum = 0;
    for (uint8_t b : t) sum = (uint8_t)(sum + b);
    t[9] = (uint8_t)(0 - sum);
}

void AppendPkgLength(std::vector<uint8_t>& out, size_t len) {
    if (len <= 0x3F) {
        out.push_back((uint8_t)len);
    } else if (len <= 0xFFF) {
        out.push_back((uint8_t)(0x40 | (len & 0x0F)));
        out.push_back((uint8_t)((len >> 4) & 0xFF));
    } else if (len <= 0xFFFFF) {
        out.push_back((uint8_t)(0x80 | (len & 0x0F)));
        out.push_back((uint8_t)((len >> 4) & 0xFF));
        out.push_back((uint8_t)((len >> 12) & 0xFF));
    } else {
        out.push_back((uint8_t)(0xC0 | (len & 0x0F)));
        out.push_back((uint8_t)((len >> 4) & 0xFF));
        out.push_back((uint8_t)((len >> 12) & 0xFF));
        out.push_back((uint8_t)((len >> 20) & 0xFF));
    }
}

std::vector<uint8_t> AmlPkg(uint8_t opcode, const std::vector<uint8_t>& body) {
    std::vector<uint8_t> out;
    out.push_back(opcode);
    // AML PkgLength includes the encoded length itself, excluding the opcode.
    const size_t n = body.size();
    AppendPkgLength(out, n + (n < 63 ? 1 : n < 4094 ? 2 : n < 1048573 ? 3 : 4));
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

void AmlAppend(std::vector<uint8_t>& dst, const std::vector<uint8_t>& src) {
    dst.insert(dst.end(), src.begin(), src.end());
}

void AmlNameSeg(std::vector<uint8_t>& out, const char* name) {
    char padded[4] = {'_', '_', '_', '_'};
    size_t n = strlen(name);
    for (size_t i = 0; i < 4 && i < n; ++i) padded[i] = name[i];
    for (int i = 0; i < 4; ++i) out.push_back((uint8_t)padded[i]);
}

void AmlNamePathRoot(std::vector<uint8_t>& out, const char* name) {
    out.push_back(0x5C);  // RootChar
    AmlNameSeg(out, name);
}

void AmlString(std::vector<uint8_t>& out, const char* s) {
    out.push_back(0x0D);  // StringPrefix
    while (*s) out.push_back((uint8_t)*s++);
    out.push_back(0x00);
}

// Minimal DSDT: \_S5 sleep package (ACPI power off) + VMGENID ACPI device.
// The Linux vmgenid driver binds to ACPI HID "VMGENCTR" and evaluates ADDR,
// which must return Package { low32, high32 } of the 16-byte generation ID.
std::vector<uint8_t> BuildDsdtAml(uint64_t vmgenidAddr) {
    std::vector<uint8_t> aml;

    // Name (\_S5, Package (0x04) { Zero, Zero, Zero, Zero })
    {
        std::vector<uint8_t> body;
        body.push_back(0x04);  // NumElements
        for (int i = 0; i < 4; ++i) body.push_back(0x00);  // ZeroOp
        auto pkg = AmlPkg(0x12, body);
        aml.push_back(0x08);  // NameOp
        AmlNamePathRoot(aml, "_S5");
        AmlAppend(aml, pkg);
    }

    // Scope (\_SB) { Device (VGEN) { Name (_HID, "VMGENCTR") Method (ADDR, ...) } }
    {
        std::vector<uint8_t> devBody;
        AmlNameSeg(devBody, "VGEN");
        // Name (_HID, "VMGENCTR")
        devBody.push_back(0x08);
        AmlNameSeg(devBody, "_HID");
        AmlString(devBody, "VMGENCTR");
        // Method (ADDR, 0, NotSerialized) { Return (Package (0x02) { addr_lo, addr_hi }) }
        {
            std::vector<uint8_t> pkgBody;
            pkgBody.push_back(0x02);
            pkgBody.push_back(0x0C);  // DWordConst
            uint32_t lo = (uint32_t)vmgenidAddr;
            pkgBody.push_back((uint8_t)(lo & 0xFF));
            pkgBody.push_back((uint8_t)((lo >> 8) & 0xFF));
            pkgBody.push_back((uint8_t)((lo >> 16) & 0xFF));
            pkgBody.push_back((uint8_t)((lo >> 24) & 0xFF));
            pkgBody.push_back(0x00);  // high 32 bits = Zero
            auto pkg = AmlPkg(0x12, pkgBody);
            std::vector<uint8_t> methodBody;
            AmlNameSeg(methodBody, "ADDR");
            methodBody.push_back(0x00);  // MethodFlags: 0 args, not serialized
            methodBody.push_back(0xA4);  // ReturnOp
            AmlAppend(methodBody, pkg);
            auto method = AmlPkg(0x14, methodBody);
            AmlAppend(devBody, method);
        }
        auto dev = AmlPkg(0x82, devBody);  // DeviceOp is 0x5B 0x82
        std::vector<uint8_t> devFull;
        devFull.push_back(0x5B);
        AmlAppend(devFull, dev);

        std::vector<uint8_t> scopeBody;
        scopeBody.push_back(0x5C);  // RootChar
        AmlNameSeg(scopeBody, "_SB");
        AmlAppend(scopeBody, devFull);
        auto scope = AmlPkg(0x10, scopeBody);  // ScopeOp
        AmlAppend(aml, scope);
    }

    return aml;
}

}  // namespace

bool Machine::LoadKernelImage() {
    if (!ReadWholeFile(opt_.kernelPath, kernelFile_)) {
        LogError("cannot read kernel image: %ls", opt_.kernelPath.c_str());
        return false;
    }
    if (kernelFile_.size() < 0x4000) {
        LogError("kernel image too small (%zu bytes)", kernelFile_.size());
        return false;
    }
    if (Rd32(kernelFile_.data() + 0x202) != 0x53726448 /* 'HdrS' */ || Rd16(kernelFile_.data() + 0x1FE) != 0xAA55) {
        LogError("kernel is not a Linux bzImage (missing HdrS/0xAA55 header)");
        return false;
    }
    uint8_t setupSects = kernelFile_[0x1F1];
    if (setupSects == 0) setupSects = 4;
    size_t payloadOff = (size_t)(setupSects + 1) * 512;
    if (payloadOff >= kernelFile_.size()) {
        LogError("bzImage setup size (%zu) exceeds file size (%zu)", payloadOff, kernelFile_.size());
        return false;
    }
    uint64_t initSize = Rd32(kernelFile_.data() + 0x260);
    uint64_t pref = Rd64(kernelFile_.data() + 0x258);
    uint32_t version = Rd16(kernelFile_.data() + 0x206);
    LogInfo("kernel: %zu bytes, setup %u sects, payload %zu bytes, boot protocol 0x%04x, init_size 0x%llx, pref 0x%llx",
            kernelFile_.size(), setupSects, kernelFile_.size() - payloadOff, version,
            (unsigned long long)initSize, (unsigned long long)pref);

    if (!opt_.initrdPath.empty()) {
        if (!ReadWholeFile(opt_.initrdPath, initrdFile_)) {
            LogError("cannot read initrd image: %ls", opt_.initrdPath.c_str());
            return false;
        }
        LogInfo("initrd: %zu bytes", initrdFile_.size());
    }
    return true;
}

bool Machine::BuildGuestMemory() {
    ramSize_ = (size_t)opt_.memoryMiB << 20;
    if (opt_.memoryMiB < 64 || opt_.memoryMiB > 4096) {
        LogError("--memory-mib out of range (64..4096): %u", opt_.memoryMiB);
        return false;
    }
    if (opt_.cpus < 1 || opt_.cpus > kMaxCpus) {
        LogError("--cpus out of range (1..%u): %u", kMaxCpus, opt_.cpus);
        return false;
    }
    ram_ = (uint8_t*)VirtualAlloc(nullptr, ramSize_, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!ram_) {
        LogError("VirtualAlloc(%zu MiB) failed: %lu", (size_t)opt_.memoryMiB, GetLastError());
        return false;
    }
    memset(ram_, 0, ramSize_);

    const uint8_t* k = kernelFile_.data();
    uint8_t setupSects = k[0x1F1];
    if (setupSects == 0) setupSects = 4;
    size_t payloadOff = (size_t)(setupSects + 1) * 512;
    size_t payloadLen = kernelFile_.size() - payloadOff;
    uint64_t initSize = Rd32(k + 0x260);
    uint64_t pref = Rd64(k + 0x258);
    if (pref == 0) pref = 0x1000000;

    // The decompressor needs [pref, pref+init_size) free of other payloads.
    if (pref + initSize + (1ull << 20) > ramSize_) {
        LogError("RAM (%u MiB) too small for kernel init_size 0x%llx at 0x%llx; need at least %llu MiB",
                 opt_.memoryMiB, (unsigned long long)initSize, (unsigned long long)pref,
                 (unsigned long long)((pref + initSize + (1ull << 20)) >> 20));
        return false;
    }
    if (0x100000ull + payloadLen > ramSize_) {
        LogError("kernel payload does not fit into RAM");
        return false;
    }

    // Protected-mode kernel image at 1 MiB.
    layout_.kernelEntry = 0x100000;
    memcpy(ram_ + layout_.kernelEntry, k + payloadOff, payloadLen);

    // boot_params zero page at 0x10000.
    layout_.bootParams = 0x10000;
    uint8_t* bp = ram_ + layout_.bootParams;
    memset(bp, 0, 0x1000);
    memcpy(bp + 0x1F1, k + 0x1F1, 0x7F);  // setup_header (up to 0x270)

    // cmdline at 0x20000
    uint32_t cmdlineMax = Rd32(k + 0x238);
    if (cmdlineMax == 0) cmdlineMax = 2047;
    uint32_t room = 0xE0000 - 0x20000 - 1;
    if (cmdlineMax > room) cmdlineMax = room;
    layout_.cmdline = 0x20000;
    std::string cl = opt_.cmdline;
    UINT64 tscHz = 0;
    UINT32 bytes = 0;
    if (SUCCEEDED(WHvGetCapability(WHvCapabilityCodeProcessorClockFrequency, &tscHz, sizeof(tscHz), &bytes)) &&
        bytes == sizeof(tscHz) && tscHz >= 1000000 && tscHz < 100000000000ULL) {
        // The emulated PIT is scheduled by the host. Use WHP's TSC rate before calibrating the LAPIC.
        tscKHz_ = (uint32_t)((tscHz + 500) / 1000);
        if (cl.find("tsc_early_khz=") == std::string::npos)
            cl = "tsc_early_khz=" + std::to_string(tscKHz_) + " " + cl;
    }
    if (opt_.devices) {
        // --devices: let Linux bind virtio-mmio to the attached slots
        // (virtio_mmio.device=4K@<base>:<gsi>; CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES).
        AttachedDevices::Config cfg;
        cfg.block_mib = opt_.devicesBlockMiB;
        if (opt_.taskVsock) {
            cfg.net = cfg.block = false;
            cl += " chrix.result=vsock";
        }
        const std::string extra = AttachedDevices::CmdlineArguments(cfg);
        if (!extra.empty()) {
            if (!cl.empty()) cl.push_back(' ');
            cl += extra;
        }
    }
    if (cl.size() > cmdlineMax) {
        LogError("kernel command line exceeds %u bytes", cmdlineMax);
        return false;
    }
    memcpy(ram_ + layout_.cmdline, cl.c_str(), cl.size() + 1);

    // initrd near the top of RAM, page aligned.
    if (!initrdFile_.empty()) {
        uint64_t initrdMax = Rd32(k + 0x22C);
        if (initrdMax == 0) initrdMax = 0x37FFFFFFull;
        const uint64_t top = initrdMax < ramSize_ ? initrdMax + 1 : ramSize_;
        if (initrdFile_.size() > top) {
            LogError("initrd exceeds guest RAM or boot protocol address range");
            return false;
        }
        uint64_t addr = (top - initrdFile_.size()) & ~0xFFFull;
        if (addr < pref + initSize + (1ull << 20)) {
            LogError("cannot place initrd (%zu bytes): no room above kernel image", initrdFile_.size());
            return false;
        }
        layout_.initrd = addr;
        layout_.initrdSize = initrdFile_.size();
        memcpy(ram_ + addr, initrdFile_.data(), initrdFile_.size());
    }

    // setup_header fields.
    uint8_t loadflags = k[0x211];
    loadflags = (uint8_t)((loadflags & ~0x02u) | 0x01u);  // LOADED_HIGH, no KASLR flag by default
    if (opt_.kaslr) loadflags |= 0x02;
    bp[0x210] = 0xFF;  // type_of_loader = undefined
    bp[0x211] = loadflags;
    Wr32(bp + 0x214, 0x100000);  // code32_start
    Wr32(bp + 0x218, (uint32_t)layout_.initrd);
    Wr32(bp + 0x21C, (uint32_t)layout_.initrdSize);
    Wr32(bp + 0x228, (uint32_t)layout_.cmdline);
    Wr32(bp + 0x23C, 0);  // hardware_subarch = PC
    Wr32(bp + 0x0C0, 0);  // ext_ramdisk_image
    Wr32(bp + 0x0C8, 0);  // ext_cmd_line_ptr

    // e820 table
    struct E820 { uint64_t addr, size; uint32_t type; };
    E820 map[] = {
        {0x00000000ull, 0x0009FC00ull, 1},                              // conventional memory
        {0x0009FC00ull, 0x00000400ull, 2},                              // EBDA
        {0x000A0000ull, 0x00060000ull, 2},                              // VGA / ROM / ACPI tables
        {0x00100000ull, (uint64_t)ramSize_ - 0x00100000ull, 1},         // extended memory
    };
    static_assert(sizeof(map) / sizeof(map[0]) <= 128, "e820 overflow");
    uint8_t* e820 = bp + 0x2D0;
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); ++i) {
        Wr64(e820 + i * 20 + 0, map[i].addr);
        Wr64(e820 + i * 20 + 8, map[i].size);
        Wr32(e820 + i * 20 + 16, map[i].type);
    }
    bp[0x1E8] = (uint8_t)(sizeof(map) / sizeof(map[0]));

    if (!BuildAcpiTables()) return false;

    // boot_params.acpi_rsdp_addr
    Wr64(bp + 0x070, layout_.rsdp);
    return true;
}

bool Machine::BuildAcpiTables() {
    layout_.rsdp = 0xE0000;
    layout_.vmgenidPage = 0xE2000;

    const uint64_t xsdtAddr = 0xE0100;
    const uint64_t rsdtAddr = 0xE0140;
    const uint64_t fadtAddr = 0xE0200;
    const uint64_t madtAddr = 0xE0400;
    const uint64_t vmgnAddr = 0xE0600;
    const uint64_t dsdtAddr = 0xE0700;

    // ---- DSDT ----
    std::vector<uint8_t> dsdt;
    {
        auto aml = BuildDsdtAml(layout_.vmgenidPage);
        uint32_t len = (uint32_t)(36 + aml.size());
        FillTableHeader(dsdt, "DSDT", len, 2, "CHRIX ", "CHRIXVM", 1);
        std::copy(aml.begin(), aml.end(), dsdt.begin() + 36);
        FixChecksum(dsdt);
        if (dsdtAddr + dsdt.size() > layout_.vmgenidPage) {
            LogError("DSDT too large");
            return false;
        }
        memcpy(ram_ + dsdtAddr, dsdt.data(), dsdt.size());
    }

    // ---- MADT ----
    std::vector<uint8_t> madt;
    {
        const uint32_t baseLen = 44;
        uint32_t entries = (uint32_t)(opt_.cpus * 8 + 12 + 10 + 10);
        FillTableHeader(madt, "APIC", baseLen + entries, 3, "CHRIX ", "CHRIXVM", 1);
        madt.resize(baseLen);
        Wr32(madt.data() + 36, 0xFEE00000);  // local APIC address
        Wr32(madt.data() + 40, 1);           // PCAT_COMPAT (dual 8259 present)
        for (uint32_t i = 0; i < opt_.cpus; ++i) {
            madt.push_back(0);     // type 0: Processor Local APIC
            madt.push_back(8);     // length
            madt.push_back((uint8_t)i);  // ACPI processor uid
            madt.push_back((uint8_t)i);  // APIC ID
            uint8_t fl[4] = {1, 0, 0, 0};  // enabled
            madt.insert(madt.end(), fl, fl + 4);
        }
        // type 1: I/O APIC
        uint8_t ioapic[12] = {1, 12, 0, 0, 0x00, 0x00, 0xC0, 0xFE, 0, 0, 0, 0};
        madt.insert(madt.end(), ioapic, ioapic + 12);
        // type 2: Interrupt Source Override: ISA IRQ0 -> GSI2, conforms (edge/high)
        uint8_t iso[10] = {2, 10, 0, 0, 2, 0, 0, 0, 0, 0};
        madt.insert(madt.end(), iso, iso + 10);
        // type 2: ISA IRQ4 -> GSI4, conforms (edge/high)
        uint8_t iso4[10] = {2, 10, 0, 4, 4, 0, 0, 0, 0, 0};
        madt.insert(madt.end(), iso4, iso4 + 10);
        if (madt.size() != baseLen + entries) {
            LogError("MADT length mismatch");
            return false;
        }
        FixChecksum(madt);
        memcpy(ram_ + madtAddr, madt.data(), madt.size());
    }

    // ---- VMGENID ----
    std::vector<uint8_t> vmgn;
    {
        FillTableHeader(vmgn, "VMGN", 44, 1, "CHRIX ", "CHRIXVM", 1);
        Wr32(vmgn.data() + 36, (uint32_t)layout_.vmgenidPage);
        Wr32(vmgn.data() + 40, 0);  // reserved
        FixChecksum(vmgn);
        memcpy(ram_ + vmgnAddr, vmgn.data(), vmgn.size());
    }
    // Generation ID page: 16 random bytes.
    {
        memset(ram_ + layout_.vmgenidPage, 0, 0x1000);
        uint8_t guid[16];
        if (BCryptGenRandom(nullptr, guid, sizeof(guid), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            for (int i = 0; i < 16; ++i) guid[i] = (uint8_t)(0x40 + i);
        }
        // RFC 4122 v4 UUID shape.
        guid[6] = (uint8_t)((guid[6] & 0x0F) | 0x40);
        guid[8] = (uint8_t)((guid[8] & 0x3F) | 0x80);
        memcpy(ram_ + layout_.vmgenidPage, guid, 16);
    }

    // ---- FADT ----
    std::vector<uint8_t> fadt;
    {
        FillTableHeader(fadt, "FACP", 276, 6, "CHRIX ", "CHRIXVM", 1);
        Wr32(fadt.data() + 0x28, (uint32_t)dsdtAddr);        // DSDT
        fadt[0x2D] = 0;                                      // preferred PM profile: unspecified
        Wr16(fadt.data() + 0x2E, 9);                         // SCI_INT = GSI9
        fadt[0x34] = 0;                                      // ACPI_ENABLE
        fadt[0x35] = 0;                                      // ACPI_DISABLE
        Wr32(fadt.data() + 0x38, 0x600);                     // PM1a_EVT_BLK
        Wr32(fadt.data() + 0x40, 0x604);                     // PM1a_CNT_BLK
        Wr32(fadt.data() + 0x4C, 0x608);                     // PM_TMR_BLK
        fadt[0x58] = 4;                                      // PM1_EVT_LEN
        fadt[0x59] = 2;                                      // PM1_CNT_LEN
        fadt[0x5B] = 4;                                      // PM_TMR_LEN
        Wr16(fadt.data() + 0x60, 0x65);                      // P_LVL2_LAT (unsupported)
        Wr16(fadt.data() + 0x62, 0x65);                      // P_LVL3_LAT
        // flags: WBINVD | PROC_C1 | RESET_REG_SUP | FORCE_APIC_PHYSICAL_DESTINATION_MODE
        Wr32(fadt.data() + 0x70, (1u << 0) | (1u << 2) | (1u << 10) | (1u << 19));
        // ResetReg (Generic Address): System IO, 8 bit, address 0xCF9
        fadt[0x74] = 1;  // space id: system I/O
        fadt[0x75] = 8;  // bit width
        fadt[0x76] = 0;  // bit offset
        fadt[0x77] = 1;  // access width (byte)
        Wr64(fadt.data() + 0x78, 0xCF9);
        fadt[0x80] = 0x06;  // reset value
        Wr64(fadt.data() + 0x8C, dsdtAddr);  // X_DSDT
        // X_PM1a_EVT_BLK (0x94): System IO, 32 bit, addr 0x600
        fadt[0x94] = 1; fadt[0x95] = 32; fadt[0x97] = 2; Wr64(fadt.data() + 0x98, 0x600);
        // X_PM1a_CNT_BLK (0xAC): System IO, 16 bit, addr 0x604
        fadt[0xAC] = 1; fadt[0xAD] = 16; fadt[0xAF] = 2; Wr64(fadt.data() + 0xB0, 0x604);
        // X_PM_TMR_BLK (0xD0): System IO, 32 bit, addr 0x608
        fadt[0xD0] = 1; fadt[0xD1] = 32; fadt[0xD3] = 3; Wr64(fadt.data() + 0xD4, 0x608);
        FixChecksum(fadt);
        memcpy(ram_ + fadtAddr, fadt.data(), fadt.size());
    }

    // ---- XSDT / RSDT / RSDP ----
    {
        std::vector<uint8_t> xsdt;
        std::vector<uint8_t> rsdt;
        FillTableHeader(xsdt, "XSDT", 36 + 8 * 3, 1, "CHRIX ", "CHRIXVM", 1);
        Wr64(xsdt.data() + 36 + 0, fadtAddr);
        Wr64(xsdt.data() + 36 + 8, madtAddr);
        Wr64(xsdt.data() + 36 + 16, vmgnAddr);
        FixChecksum(xsdt);
        memcpy(ram_ + xsdtAddr, xsdt.data(), xsdt.size());
        FillTableHeader(rsdt, "RSDT", 36 + 4 * 3, 1, "CHRIX ", "CHRIXVM", 1);
        Wr32(rsdt.data() + 36 + 0, (uint32_t)fadtAddr);
        Wr32(rsdt.data() + 36 + 4, (uint32_t)madtAddr);
        Wr32(rsdt.data() + 36 + 8, (uint32_t)vmgnAddr);
        FixChecksum(rsdt);
        memcpy(ram_ + rsdtAddr, rsdt.data(), rsdt.size());

        uint8_t rsdp[36]{};
        memcpy(rsdp, "RSD PTR ", 8);
        memcpy(rsdp + 9, "CHRIX ", 6);
        rsdp[15] = 2;  // ACPI 2.0
        Wr32(rsdp + 16, (uint32_t)rsdtAddr);
        Wr32(rsdp + 20, 36);
        Wr64(rsdp + 24, xsdtAddr);
        uint8_t sum = 0;
        for (int i = 0; i < 20; ++i) sum = (uint8_t)(sum + rsdp[i]);
        rsdp[8] = (uint8_t)(0 - sum);
        sum = 0;
        for (int i = 0; i < 36; ++i) sum = (uint8_t)(sum + rsdp[i]);
        rsdp[31] = (uint8_t)(0 - sum);
        memcpy(ram_ + layout_.rsdp, rsdp, 36);
    }
    return true;
}

}  // namespace chrix::whp::linuxvm
