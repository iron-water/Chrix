// whp-linux: standalone Windows Hypervisor Platform Linux VMM (P1-01 core).
#include "../vmm.h"

#include <fcntl.h>
#include <io.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace chrix::whp::linuxvm;

namespace {

void PrintUsage() {
    fprintf(stderr,
        "whp-linux - standalone Windows Hypervisor Platform (WHP) Linux VMM\n"
        "\n"
        "Usage:\n"
        "  whp-linux --kernel <bzImage> [--initrd <cpio>] [--cmdline <string>]\n"
        "            [--memory-mib <N>] [--cpus <N>] [--timeout-ms <N>] [--debug <0-3>]\n"
        "            [--devices] [--devices-block-mib <N>]\n"
        "\n"
        "Options:\n"
        "  --kernel <path>     Linux x86_64 bzImage (required, 'HdrS' boot protocol)\n"
        "  --initrd <path>     initramfs cpio (newc, optional)\n"
        "  --cmdline <string>  kernel command line\n"
        "  --memory-mib <N>    guest RAM in MiB (default 512, range 64..4096)\n"
        "  --cpus <N>          vCPU count (default 1, range 1..8)\n"
        "  --timeout-ms <N>    wall clock budget, 0 disables (default 30000)\n"
        "  --debug <0-3>       stderr diagnostics verbosity (default 1)\n"
        "  --no-stdin          do not feed stdin into COM1 RX\n"
        "  --kaslr             allow kernel KASLR (default off, deterministic 16 MiB)\n"
        "  --task-vsock        only the PID 1 vsock result stream on stdout (COM1 to stderr)\n"
        "  --devices           attach native/whp/devices (default off): slot 0 private\n"
        "                      in-memory block disk, slot 1 vsock echo/sink endpoints\n"
        "                      (host ports 5555/5556), slot 2 offline net loopback; adds\n"
        "                      virtio_mmio.device=4K@0xfeb00000:5,... to the cmdline\n"
        "  --devices-block-mib <N>  private block disk size in MiB with --devices (1..256, default 16)\n"
        "  --help              show this help\n"
        "\n"
        "stdout carries raw COM1 serial bytes; diagnostics go to stderr.\n"
        "Exit codes: 0 guest shutdown (ACPI S5 / reset / debug port), 1 usage/asset error,\n"
        "            2 timeout, 3 WHP/host error, 4 guest fault, 64..127 guest debug port 0x501 value.\n");
}

std::string Narrow(const wchar_t* w) {
    if (!w) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string s((size_t)n, '\0');
    if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr)) return {};
    s.resize((size_t)n - 1);
    return s;
}

bool NeedsValue(int i, int argc) {
    if (i + 1 >= argc) {
        LogError("missing argument value");
        return false;
    }
    return true;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    _setmode(_fileno(stdout), _O_BINARY);
    static char outBuf[1 << 16];
    setvbuf(stdout, outBuf, _IOFBF, sizeof(outBuf));

    Options opt;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        auto next = [&](const wchar_t*& out) -> bool {
            if (i + 1 >= argc) return false;
            out = argv[++i];
            return true;
        };
        const wchar_t* v = nullptr;
        if (a == L"--help" || a == L"-h" || a == L"/?") {
            PrintUsage();
            return kExitUsage;
        } else if (a == L"--kernel") {
            if (!next(v)) { PrintUsage(); return kExitUsage; }
            opt.kernelPath = v;
        } else if (a == L"--initrd") {
            if (!next(v)) { PrintUsage(); return kExitUsage; }
            opt.initrdPath = v;
        } else if (a == L"--cmdline") {
            if (!next(v)) { PrintUsage(); return kExitUsage; }
            opt.cmdline = Narrow(v);
        } else if (a == L"--memory-mib") {
            if (!next(v)) { PrintUsage(); return kExitUsage; }
            opt.memoryMiB = (uint32_t)wcstoul(v, nullptr, 0);
        } else if (a == L"--cpus") {
            if (!next(v)) { PrintUsage(); return kExitUsage; }
            opt.cpus = (uint32_t)wcstoul(v, nullptr, 0);
        } else if (a == L"--timeout-ms") {
            if (!next(v)) { PrintUsage(); return kExitUsage; }
            opt.timeoutMs = wcstoull(v, nullptr, 0);
        } else if (a == L"--debug" || a == L"-v") {
            if (!next(v)) { PrintUsage(); return kExitUsage; }
            opt.debug = (int)wcstol(v, nullptr, 0);
        } else if (a == L"--no-stdin") {
            opt.stdinSerial = false;
        } else if (a == L"--kaslr") {
            opt.kaslr = true;
        } else if (a == L"--task-vsock") {
            opt.devices = opt.taskVsock = true;
        } else if (a == L"--devices") {
            opt.devices = true;
        } else if (a == L"--devices-block-mib") {
            if (!next(v)) { PrintUsage(); return kExitUsage; }
            opt.devicesBlockMiB = (uint32_t)wcstoul(v, nullptr, 0);
        } else {
            LogError("unknown option: %ls", a.c_str());
            PrintUsage();
            return kExitUsage;
        }
    }
    if (opt.kernelPath.empty()) {
        LogError("--kernel is required");
        PrintUsage();
        return kExitUsage;
    }
    if (opt.devices && (opt.devicesBlockMiB < 1 || opt.devicesBlockMiB > 256)) {
        LogError("--devices-block-mib out of range (1..256): %u", opt.devicesBlockMiB);
        return kExitUsage;
    }
    g_opt = opt;

    Machine machine(opt);
    int code = machine.Run();
    fflush(stdout);
    return code;
}
