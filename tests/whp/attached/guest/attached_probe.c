// SPDX-License-Identifier: GPL-2.0-or-later
// Static guest probe for the --devices WHP smoke test.
//
// Runs inside the Linux guest as /task/attached_probe (packed into the
// guest/task initramfs by tests/whp/attached/smoke.py).  Usage:
//   attached_probe all              sysfs + mmio + block + net + vsock
//   attached_probe off              assert no virtio-mmio devices exist
//   attached_probe sysfs,block,...  selected checks
//
// Every line starts with "ATTACHED " so the host script can parse them; the
// program exits 0 only when no check failed.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/vm_sockets.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;
// The task-initramfs only carries /dev/{console,null,ttyS0}; mounting devtmpfs
// at /devtmpfs exposes /dev/vda and /dev/mem without touching /dev.
static int g_devtmpfs = 0;

static const char* dev_path(const char* name, char* buf, size_t cap) {
    if (g_devtmpfs) snprintf(buf, cap, "/devtmpfs/%s", name);
    else snprintf(buf, cap, "/dev/%s", name);
    return buf;
}

static void mount_devtmpfs(void) {
    (void)mkdir("/devtmpfs", 0755);
    if (mount("devtmpfs", "/devtmpfs", "devtmpfs", 0, NULL) == 0) g_devtmpfs = 1;
}

static void report(int ok, const char* fmt, ...) {
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    if (ok) ++g_passed;
    else ++g_failed;
    printf("ATTACHED %s %s\n", ok ? "ok" : "FAIL", msg);
    fflush(stdout);
}

static int read_file(const char* path, char* buf, size_t cap) {
    if (cap == 0) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = 0;
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = 0;
    return (int)n;
}

static int exists(const char* path) {
    struct stat st;
    return stat(path, &st) == 0;
}

// ---------------------------------------------------------------------------
// sysfs: virtio bus devices seen by the Linux virtio_mmio/virtio core
// ---------------------------------------------------------------------------
static void read_virtio_ids(uint32_t* ids, int* count, int max, char* names, size_t names_cap) {
    *count = 0;
    if (names_cap) names[0] = 0;
    DIR* d = opendir("/sys/bus/virtio/devices");
    if (!d) return;
    struct dirent* e;
    char namebuf[64][24];
    int nbuf = 0;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, "virtio", 6) != 0) continue;
        if (nbuf < 64) {
            size_t nl = strlen(e->d_name);
            if (nl > 20) nl = 20;
            memcpy(namebuf[nbuf], e->d_name, nl);
            namebuf[nbuf][nl] = 0;
            ++nbuf;
        }
    }
    closedir(d);
    // Stable order: virtio0, virtio1, ...
    for (int i = 0; i < nbuf; ++i)
        for (int j = i + 1; j < nbuf; ++j)
            if (strcmp(namebuf[j], namebuf[i]) < 0) {
                char t[24];
                memcpy(t, namebuf[i], 24);
                memcpy(namebuf[i], namebuf[j], 24);
                memcpy(namebuf[j], t, 24);
            }
    for (int i = 0; i < nbuf && *count < max; ++i) {
        char path[128], txt[64];
        snprintf(path, sizeof path, "/sys/bus/virtio/devices/%.23s/device", namebuf[i]);
        if (read_file(path, txt, sizeof txt) < 0) continue;
        ids[*count] = (uint32_t)strtoul(txt, NULL, 0);
        if (names && *count == 0) snprintf(names, names_cap, "%.23s", namebuf[i]);
        ++*count;
    }
}

static void check_sysfs(void) {
    uint32_t ids[16];
    int count = 0;
    char first[24];
    read_virtio_ids(ids, &count, 16, first, sizeof first);
    int has_blk = 0, has_vsock = 0, has_net = 0;
    char idmsg[128] = {0};
    for (int i = 0; i < count; ++i) {
        if (ids[i] == 2) has_blk = 1;
        if (ids[i] == 19) has_vsock = 1;
        if (ids[i] == 1) has_net = 1;
        char one[16];
        snprintf(one, sizeof one, "%s0x%04x", i ? "," : "", ids[i]);
        strncat(idmsg, one, sizeof idmsg - strlen(idmsg) - 1);
    }
    report(count == 3 && has_blk && has_vsock && has_net, "sysfs virtio=%d ids=%s", count,
           count ? idmsg : "-");

    char mac[64] = {0};
    int have_mac = read_file("/sys/class/net/eth0/address", mac, sizeof mac) > 0;
    report(have_mac, "sysfs eth0 initialised=%d mac=%s", have_mac, have_mac ? mac : "-");
    char vda[64];
    dev_path("vda", vda, sizeof vda);
    report(exists("/sys/block/vda") && exists(vda), "sysfs vda sysfs=%d node=%d",
           exists("/sys/block/vda"), exists(vda));
}

// ---------------------------------------------------------------------------
// /dev/mem: read the virtio-mmio identity registers straight from the bus
// ---------------------------------------------------------------------------
static void check_mmio(void) {
    char mempath[64];
    dev_path("mem", mempath, sizeof mempath);
    int fd = open(mempath, O_RDWR | O_SYNC | O_CLOEXEC);
    if (fd < 0) {
        report(0, "mmio /dev/mem open errno=%d", errno);
        return;
    }
    const uint64_t base = 0xFEB00000ull;
    const size_t span = 0x3000;
    void* p = mmap(NULL, span, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)base);
    if (p == MAP_FAILED) {
        report(0, "mmio mmap errno=%d", errno);
        close(fd);
        return;
    }
    volatile uint32_t* r = (volatile uint32_t*)p;
    const uint32_t want_id[3] = {2, 19, 1};
    int ok = 1;
    char seen[96] = {0};
    for (int i = 0; i < 3; ++i) {
        uint32_t magic = r[i * 0x400 + 0x000 / 4];
        uint32_t version = r[i * 0x400 + 0x004 / 4];
        uint32_t devid = r[i * 0x400 + 0x008 / 4];
        uint32_t vendor = r[i * 0x400 + 0x00C / 4];
        if (magic != 0x74726976u || version != 2u || devid != want_id[i] || vendor != 0x58524843u)
            ok = 0;
        char one[32];
        snprintf(one, sizeof one, "%s%d", i ? "," : "", (int)devid);
        strncat(seen, one, sizeof seen - strlen(seen) - 1);
    }
    report(ok, "mmio magic=virt version=2 ids=%s", seen);
    munmap(p, span);
    close(fd);
}

// ---------------------------------------------------------------------------
// virtio-blk: /dev/vda backed by the private in-memory disk
// ---------------------------------------------------------------------------
static void check_block(void) {
    char vdapath[64];
    dev_path("vda", vdapath, sizeof vdapath);
    int fd = open(vdapath, O_RDWR | O_DIRECT | O_CLOEXEC);
    int direct = 1;
    if (fd < 0) {
        direct = 0;
        fd = open(vdapath, O_RDWR | O_CLOEXEC);
    }
    if (fd < 0) {
        report(0, "block /dev/vda open errno=%d", errno);
        return;
    }
    void* buf = NULL;
    if (posix_memalign(&buf, 4096, 4096) != 0 || !buf) {
        report(0, "block alloc failed");
        close(fd);
        return;
    }
    uint8_t* b = (uint8_t*)buf;
    // The fresh private disk is all zero.
    ssize_t n = pread(fd, b, 512, 0);
    int zero_ok = (n == 512);
    for (int i = 0; zero_ok && i < 512; ++i)
        if (b[i] != 0) zero_ok = 0;
    report(zero_ok, "block sector0 zeros=%d direct=%d", zero_ok, direct);

    for (int i = 0; i < 512; ++i) b[i] = (uint8_t)(i * 7 + 0x31);
    n = pwrite(fd, b, 512, 512);
    int write_ok = (n == 512);
    fsync(fd);
    memset(b, 0, 512);
    n = pread(fd, b, 512, 512);
    int read_ok = (n == 512);
    for (int i = 0; read_ok && i < 512; ++i)
        if (b[i] != (uint8_t)(i * 7 + 0x31)) read_ok = 0;
    report(write_ok && read_ok, "block sector1 write=%d readback=%d", write_ok, read_ok);

    // Sector 0 must be untouched by the sector-1 write.
    memset(b, 0, 512);
    memset(b, 0xFF, 512);
    n = pread(fd, b, 512, 0);
    int untouched = (n == 512);
    for (int i = 0; untouched && i < 512; ++i)
        if (b[i] != 0) untouched = 0;
    report(untouched, "block sector0 untouched=%d", untouched);
    free(buf);
    close(fd);
}

// ---------------------------------------------------------------------------
// virtio-net: offline loopback (guest TX frame returns on guest RX)
// ---------------------------------------------------------------------------
static void check_net(void) {
    char mac[64] = {0};
    if (read_file("/sys/class/net/eth0/address", mac, sizeof mac) <= 0) {
        report(0, "net eth0 missing");
        return;
    }
    report(strcmp(mac, "02:00:00:00:00:01") == 0, "net mac=%s", mac);

    int ctl = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (ctl < 0) {
        report(0, "net ctl socket errno=%d", errno);
        return;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "eth0");
    int up_ok = 0;
    if (ioctl(ctl, SIOCGIFINDEX, &ifr) == 0) {
        int ifindex = ifr.ifr_ifindex;
        struct ifreq flags;
        memset(&flags, 0, sizeof flags);
        snprintf(flags.ifr_name, sizeof flags.ifr_name, "eth0");
        if (ioctl(ctl, SIOCGIFFLAGS, &flags) == 0) {
            flags.ifr_flags |= IFF_UP | IFF_RUNNING;
            if (ioctl(ctl, SIOCSIFFLAGS, &flags) == 0) up_ok = 1;
        }
        report(up_ok, "net eth0 up=%d ifindex=%d", up_ok, ifindex);
        if (!up_ok) {
            close(ctl);
            return;
        }
        usleep(100 * 1000);  // let the driver post RX buffers

        int raw = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
        if (raw < 0) {
            report(0, "net packet socket errno=%d", errno);
            close(ctl);
            return;
        }
        int ignore_out = 1;
        setsockopt(raw, SOL_PACKET, PACKET_IGNORE_OUTGOING, &ignore_out, sizeof ignore_out);
        struct sockaddr_ll sll;
        memset(&sll, 0, sizeof sll);
        sll.sll_family = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_ALL);
        sll.sll_ifindex = ifindex;
        if (bind(raw, (struct sockaddr*)&sll, sizeof sll) != 0) {
            report(0, "net packet bind errno=%d", errno);
            close(raw);
            close(ctl);
            return;
        }
        struct timeval tv = {4, 0};
        setsockopt(raw, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

        uint8_t frame[60];
        for (int i = 0; i < 60; ++i) frame[i] = (uint8_t)(i * 3 + 0x40);
        uint8_t devmac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
        memcpy(frame, devmac, 6);
        memcpy(frame + 6, devmac, 6);
        frame[12] = 0x88;
        frame[13] = 0xB5;
        struct sockaddr_ll dst;
        memset(&dst, 0, sizeof dst);
        dst.sll_family = AF_PACKET;
        dst.sll_protocol = htons(0x88B5);
        dst.sll_ifindex = ifindex;
        dst.sll_halen = 6;
        memcpy(dst.sll_addr, devmac, 6);
        ssize_t sent = sendto(raw, frame, sizeof frame, 0, (struct sockaddr*)&dst, sizeof dst);
        int loop_ok = 0;
        if (sent == (ssize_t)sizeof frame) {
            uint8_t got[2048];
            for (int attempt = 0; attempt < 16; ++attempt) {
                ssize_t n = recv(raw, got, sizeof got, 0);
                if (n < 0) break;
                if (n == (ssize_t)sizeof frame && got[12] == 0x88 && got[13] == 0xB5 &&
                    memcmp(got, frame, sizeof frame) == 0) {
                    loop_ok = 1;
                    break;
                }
            }
        }
        report(sent == (ssize_t)sizeof frame && loop_ok, "net loopback sent=%zd got=%d",
               sent, loop_ok);
        close(raw);
    } else {
        report(0, "net eth0 ifindex errno=%d", errno);
    }
    close(ctl);
}

// ---------------------------------------------------------------------------
// virtio-vsock: load the Ubuntu modules, echo (5555) and sink (5556)
// ---------------------------------------------------------------------------
static int load_module(const char* base, char* used, size_t used_cap) {
    char path[160];
    // Prefer the uncompressed .ko (smoke.py decompresses the .ko.zst modules
    // with WSL python3 compression.zstd); fall back to .ko.zst loaded through
    // MODULE_INIT_COMPRESSED_FILE (4) when CONFIG_MODULE_DECOMPRESS=y.
    snprintf(path, sizeof path, "/modules/%s.ko", base);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        long rc = syscall(SYS_finit_module, fd, "", 0);
        int err = rc == 0 ? 0 : errno;
        if (rc != 0 && err == ENOEXEC) {
            lseek(fd, 0, SEEK_SET);
            rc = syscall(SYS_finit_module, fd, "", 4);
            err = rc == 0 ? 0 : errno;
        }
        close(fd);
        if (err == EEXIST) err = 0;
        snprintf(used, used_cap, "%s.ko", base);
        return err == 0 ? 0 : -err;
    }
    snprintf(path, sizeof path, "/modules/%s.ko.zst", base);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    long rc = syscall(SYS_finit_module, fd, "", 4);
    int err = rc == 0 ? 0 : errno;
    if (rc != 0 && err == ENOEXEC) {
        lseek(fd, 0, SEEK_SET);
        rc = syscall(SYS_finit_module, fd, "", 0);
        err = rc == 0 ? 0 : errno;
    }
    close(fd);
    if (err == EEXIST) err = 0;
    snprintf(used, used_cap, "%s.ko.zst", base);
    return err == 0 ? 0 : -err;
}

static void check_vsock(void) {
    const char* mods[] = {"vsock", "vmw_vsock_virtio_transport_common",
                          "vmw_vsock_virtio_transport"};
    for (int i = 0; i < 3; ++i) {
        char used[64] = {0};
        int rc = load_module(mods[i], used, sizeof used);
        report(rc == 0, "vsock module %s rc=%d", used, rc);
        if (rc != 0) {
            printf("ATTACHED note vsock modules unavailable: host must pack them (see smoke.py)\n");
            return;
        }
    }

    int s = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) {
        report(0, "vsock socket errno=%d", errno);
        return;
    }
    struct timeval tv = {5, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_vm sa;
    memset(&sa, 0, sizeof sa);
    sa.svm_family = AF_VSOCK;
    sa.svm_cid = VMADDR_CID_HOST;
    sa.svm_port = 5555;
    if (connect(s, (struct sockaddr*)&sa, sizeof sa) != 0) {
        report(0, "vsock connect echo errno=%d", errno);
        close(s);
        return;
    }
    const char* msg = "hello-vsock";
    size_t len = strlen(msg);
    ssize_t w = send(s, msg, len, 0);
    char back[64];
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(s, back + got, sizeof back - got, 0);
        if (n <= 0) break;
        got += (size_t)n;
    }
    report(w == (ssize_t)len && got == len && memcmp(back, msg, len) == 0,
           "vsock echo sent=%zd got=%zu", w, got);
    close(s);

    // Receive/sink port: send data and close; nothing comes back.
    int s2 = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s2 < 0) {
        report(0, "vsock sink socket errno=%d", errno);
        return;
    }
    setsockopt(s2, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    sa.svm_port = 5556;
    if (connect(s2, (struct sockaddr*)&sa, sizeof sa) != 0) {
        report(0, "vsock connect sink errno=%d", errno);
        close(s2);
        return;
    }
    const char* sink = "sink-payload";
    ssize_t sw = send(s2, sink, strlen(sink), 0);
    shutdown(s2, SHUT_WR);
    usleep(100 * 1000);
    close(s2);
    report(sw == (ssize_t)strlen(sink), "vsock sink sent=%zd", sw);
}

// ---------------------------------------------------------------------------
// default-off assertion: no virtio-mmio devices and no cmdline tokens
// ---------------------------------------------------------------------------
static void check_off(void) {
    uint32_t ids[16];
    int count = 0;
    read_virtio_ids(ids, &count, 16, NULL, 0);
    report(count == 0, "off virtio=%d", count);
    report(!exists("/sys/block/vda"), "off vda absent=%d", !exists("/sys/block/vda"));
    report(!exists("/sys/class/net/eth0"), "off eth0 absent=%d", !exists("/sys/class/net/eth0"));
    char cl[4096] = {0};
    int have_cl = read_file("/proc/cmdline", cl, sizeof cl) > 0;
    report(have_cl && strstr(cl, "virtio_mmio.device=") == NULL,
           "off cmdline virtio_mmio.device=%d", have_cl && strstr(cl, "virtio_mmio.device=") != NULL);
}

static int want(const char* selected, const char* name) {
    return strstr(selected, "all") != NULL || strstr(selected, name) != NULL;
}

int main(int argc, char** argv) {
    const char* sel = argc > 1 ? argv[1] : "all";
    printf("ATTACHED info cpu=%ld pid=%ld mode=%s\n", sysconf(_SC_NPROCESSORS_ONLN), (long)getpid(),
           sel);
    fflush(stdout);

    if (strstr(sel, "off") != NULL) {
        check_off();
    } else {
        mount_devtmpfs();
        if (want(sel, "sysfs")) check_sysfs();
        if (want(sel, "mmio")) check_mmio();
        if (want(sel, "block")) check_block();
        if (want(sel, "net")) check_net();
        if (want(sel, "vsock")) check_vsock();
    }
    printf("ATTACHED_RESULT passed=%d failed=%d\n", g_passed, g_failed);
    fflush(stdout);
    return g_failed == 0 ? 0 : 1;
}
