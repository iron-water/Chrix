/* SPDX-License-Identifier: GPL-2.0-or-later
 * P4.1 Memory copy/fill (glibc memcpy/memset + explicit REP MOVSB/STOSB)
 * and 9P shared directory (--share-rw) sequential + small-file tree benchmark.
 * Compile with: gcc -O3 -march=x86-64-v3 pm_mem_io.c -o pm_mem_io
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static uint64_t fnv1a_bytes(const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/* Prevent GCC from optimizing away or turning explicit calls into builtins */
static void *(*volatile g_memcpy)(void *, const void *, size_t) = memcpy;
static void *(*volatile g_memset)(void *, int, size_t) = memset;

static int bench_memcpy(const char *name, size_t sz, int reps) {
    uint8_t *src = (uint8_t *)aligned_alloc(64, sz);
    uint8_t *dst = (uint8_t *)aligned_alloc(64, sz);
    for (size_t i = 0; i < sz; i++) src[i] = (uint8_t)((i * 131u + 7u) & 0xffu);
    memset(dst, 0, sz);

    double t0 = now_ms();
    for (int r = 0; r < reps; r++) {
        src[r & 63] = (uint8_t)r;
        g_memcpy(dst, src, sz);
        asm volatile("" : : "r"(dst) : "memory");
    }
    double dt = now_ms() - t0;

    uint64_t h1 = fnv1a_bytes(dst, sz < 65536u ? sz : 65536u);
    uint64_t dig = (sz > 4096u) ? (h1 ^ (fnv1a_bytes(dst + sz - 4096u, 4096u) * 0x9e3779b97f4a7c15ULL)) : h1;
    double mb = ((double)sz * (double)reps) / (1024.0 * 1024.0);
    printf("PM_RESULT bench=%s ms=%.3f rate=%.4f unit=MB/s digest=%016llx\n",
           name, dt, mb / (dt / 1e3), (unsigned long long)dig);
    fflush(stdout);
    free(src); free(dst);
    return 0;
}

static int bench_memset(const char *name, size_t sz, int reps) {
    uint8_t *dst = (uint8_t *)aligned_alloc(64, sz);
    memset(dst, 0, sz);

    double t0 = now_ms();
    for (int r = 0; r < reps; r++) {
        g_memset(dst, (r & 0x7f) + 1, sz);
        asm volatile("" : : "r"(dst) : "memory");
    }
    double dt = now_ms() - t0;

    uint64_t h1 = fnv1a_bytes(dst, sz < 65536u ? sz : 65536u);
    uint64_t dig = (sz > 4096u) ? (h1 ^ (fnv1a_bytes(dst + sz - 4096u, 4096u) * 0x9e3779b97f4a7c15ULL)) : h1;
    double mb = ((double)sz * (double)reps) / (1024.0 * 1024.0);
    printf("PM_RESULT bench=%s ms=%.3f rate=%.4f unit=MB/s digest=%016llx\n",
           name, dt, mb / (dt / 1e3), (unsigned long long)dig);
    fflush(stdout);
    free(dst);
    return 0;
}

static inline void do_rep_movsb(void *dst, const void *src, size_t n) {
    asm volatile("cld; rep movsb"
                 : "+D"(dst), "+S"(src), "+c"(n)
                 :
                 : "memory");
}

static inline void do_rep_stosb(void *dst, uint8_t val, size_t n) {
    asm volatile("cld; rep stosb"
                 : "+D"(dst), "+c"(n)
                 : "a"(val)
                 : "memory");
}

static int bench_rep_movsb(const char *name, size_t sz, int reps) {
    uint8_t *src = (uint8_t *)aligned_alloc(64, sz);
    uint8_t *dst = (uint8_t *)aligned_alloc(64, sz);
    for (size_t i = 0; i < sz; i++) src[i] = (uint8_t)((i * 73u + 19u) & 0xffu);
    memset(dst, 0, sz);

    double t0 = now_ms();
    for (int r = 0; r < reps; r++) {
        src[r & 63] = (uint8_t)r;
        do_rep_movsb(dst, src, sz);
    }
    double dt = now_ms() - t0;

    uint64_t h1 = fnv1a_bytes(dst, sz < 65536u ? sz : 65536u);
    uint64_t dig = (sz > 4096u) ? (h1 ^ (fnv1a_bytes(dst + sz - 4096u, 4096u) * 0x9e3779b97f4a7c15ULL)) : h1;
    double mb = ((double)sz * (double)reps) / (1024.0 * 1024.0);
    printf("PM_RESULT bench=%s ms=%.3f rate=%.4f unit=MB/s digest=%016llx\n",
           name, dt, mb / (dt / 1e3), (unsigned long long)dig);
    fflush(stdout);
    free(src); free(dst);
    return 0;
}

static int bench_rep_stosb(const char *name, size_t sz, int reps) {
    uint8_t *dst = (uint8_t *)aligned_alloc(64, sz);
    memset(dst, 0, sz);

    double t0 = now_ms();
    for (int r = 0; r < reps; r++) {
        do_rep_stosb(dst, (uint8_t)((r & 0x7f) + 1), sz);
    }
    double dt = now_ms() - t0;

    uint64_t h1 = fnv1a_bytes(dst, sz < 65536u ? sz : 65536u);
    uint64_t dig = (sz > 4096u) ? (h1 ^ (fnv1a_bytes(dst + sz - 4096u, 4096u) * 0x9e3779b97f4a7c15ULL)) : h1;
    double mb = ((double)sz * (double)reps) / (1024.0 * 1024.0);
    printf("PM_RESULT bench=%s ms=%.3f rate=%.4f unit=MB/s digest=%016llx\n",
           name, dt, mb / (dt / 1e3), (unsigned long long)dig);
    fflush(stdout);
    free(dst);
    return 0;
}

static void drop_caches_if_root(void) {
    sync();
    int fd = open("/proc/sys/vm/drop_caches", O_WRONLY);
    if (fd >= 0) {
        ssize_t wr = write(fd, "3\n", 2);
        (void)wr;
        close(fd);
    }
}

static int bench_ninep_seq(const char *dir) {
    const size_t TOTAL = 16u * 1024u * 1024u;
    const size_t CHUNK = 256u * 1024u;
    uint8_t *wbuf = malloc(CHUNK);
    uint8_t *rbuf = malloc(CHUNK);
    for (size_t i = 0; i < CHUNK; i++) wbuf[i] = (uint8_t)((i * 197u + 31u) & 0xffu);

    char path[512];
    snprintf(path, sizeof(path), "%s/pm_seq_16m.bin", dir);
    unlink(path);

    double t0 = now_ms();
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) { perror("open write"); return 4; }
    uint64_t exp_dig = 0xcbf29ce484222325ULL;
    for (size_t off = 0; off < TOTAL; off += CHUNK) {
        wbuf[0] = (uint8_t)(off >> 18);
        wbuf[CHUNK - 1] = (uint8_t)((off >> 18) ^ 0xa5u);
        size_t done = 0;
        while (done < CHUNK) {
            ssize_t n = write(fd, wbuf + done, CHUNK - done);
            if (n <= 0) { perror("write"); close(fd); return 5; }
            done += (size_t)n;
        }
        exp_dig = (exp_dig ^ fnv1a_bytes(wbuf, CHUNK)) * 0x100000001b3ULL;
    }
    fsync(fd);
    (void)posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
    close(fd);
    double t_w = now_ms() - t0;

    drop_caches_if_root();

    double t1 = now_ms();
    fd = open(path, O_RDONLY);
    if (fd < 0) { perror("open read"); return 6; }
    (void)posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
    uint64_t got_dig = 0xcbf29ce484222325ULL;
    size_t got_total = 0;
    for (;;) {
        size_t done = 0;
        while (done < CHUNK) {
            ssize_t n = read(fd, rbuf + done, CHUNK - done);
            if (n < 0) { perror("read"); close(fd); return 7; }
            if (n == 0) break;
            done += (size_t)n;
        }
        if (done == 0) break;
        got_dig = (got_dig ^ fnv1a_bytes(rbuf, done)) * 0x100000001b3ULL;
        got_total += done;
    }
    close(fd);
    double t_r = now_ms() - t1;
    unlink(path);

    if (got_total != TOTAL || got_dig != exp_dig) {
        fprintf(stderr, "9p seq verify failed: bytes=%zu exp=%016llx got=%016llx\n",
                got_total, (unsigned long long)exp_dig, (unsigned long long)got_dig);
        return 8;
    }
    double mb = (double)TOTAL / (1024.0 * 1024.0);
    double total_ms = t_w + t_r;
    printf("PM_RESULT bench=ninep_seq_16m ms=%.3f rate=%.4f unit=MB/s digest=%016llx write_mbs=%.2f read_mbs=%.2f write_ms=%.2f read_ms=%.2f\n",
           total_ms, (2.0 * mb) / (total_ms / 1e3), (unsigned long long)got_dig,
           mb / (t_w / 1e3), mb / (t_r / 1e3), t_w, t_r);
    fflush(stdout);
    free(wbuf); free(rbuf);
    return 0;
}

static int bench_ninep_tree(const char *dir) {
    const int NDIRS = 10, PER_DIR = 25; /* 250 small files */
    const int FSZ = 512;
    char root[512], sub[576], fpath[1024];
    snprintf(root, sizeof(root), "%s/pm_tree", dir);
    mkdir(root, 0755);

    uint8_t buf[512], rbuf[512];
    double t0 = now_ms();
    for (int d = 0; d < NDIRS; d++) {
        snprintf(sub, sizeof(sub), "%s/d%02d", root, d);
        if (mkdir(sub, 0755) != 0 && errno != EEXIST) { perror("mkdir"); return 4; }
        for (int f = 0; f < PER_DIR; f++) {
            snprintf(fpath, sizeof(fpath), "%s/f%03d.txt", sub, f);
            for (int k = 0; k < FSZ; k++) buf[k] = (uint8_t)(((d * 31 + f * 17 + k) & 63) + 48);
            int fd = open(fpath, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            if (fd < 0) { perror("create"); return 5; }
            if (write(fd, buf, FSZ) != FSZ) { perror("write small"); close(fd); return 5; }
            close(fd);
        }
    }
    double t_create = now_ms() - t0;

    drop_caches_if_root();

    double t1 = now_ms();
    int seen = 0;
    uint64_t dig = 0;
    for (int d = 0; d < NDIRS; d++) {
        snprintf(sub, sizeof(sub), "%s/d%02d", root, d);
        DIR *dp = opendir(sub);
        if (!dp) { perror("opendir"); return 6; }
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (de->d_name[0] == '.') continue;
            snprintf(fpath, sizeof(fpath), "%s/%s", sub, de->d_name);
            struct stat st;
            if (stat(fpath, &st) != 0 || st.st_size != FSZ) { fprintf(stderr, "stat mismatch %s\n", fpath); closedir(dp); return 7; }
            int fd = open(fpath, O_RDONLY);
            if (fd < 0) { perror("open small"); closedir(dp); return 7; }
            if (read(fd, rbuf, FSZ) != FSZ) { perror("read small"); close(fd); closedir(dp); return 7; }
            close(fd);
            /* Order-independent XOR/ADD accumulator so directory order differences never cause false mismatch */
            dig ^= fnv1a_bytes(rbuf, FSZ);
            seen++;
        }
        closedir(dp);
    }
    double t_walk = now_ms() - t1;

    double t2 = now_ms();
    for (int d = 0; d < NDIRS; d++) {
        snprintf(sub, sizeof(sub), "%s/d%02d", root, d);
        for (int f = 0; f < PER_DIR; f++) {
            snprintf(fpath, sizeof(fpath), "%s/f%03d.txt", sub, f);
            unlink(fpath);
        }
        rmdir(sub);
    }
    rmdir(root);
    double t_clean = now_ms() - t2;

    if (seen != NDIRS * PER_DIR) { fprintf(stderr, "tree seen=%d expected=%d\n", seen, NDIRS * PER_DIR); return 8; }
    double total_ms = t_create + t_walk + t_clean;
    printf("PM_RESULT bench=ninep_tree_250 ms=%.3f rate=%.4f unit=files/s digest=%016llx create_ms=%.2f walk_ms=%.2f clean_ms=%.2f\n",
           total_ms, ((double)seen) / (t_walk / 1e3), (unsigned long long)dig,
           t_create, t_walk, t_clean);
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: pm_mem_io <memcpy_64k|memcpy_4m|memset_64k|memset_4m|rep_movsb_4k|rep_movsb_64k|rep_stosb_4k|rep_stosb_64k|ninep_seq_16m|ninep_tree_250> [dir]\n");
        return 2;
    }
    const char *b = argv[1];
    if (!strcmp(b, "memcpy_64k"))    return bench_memcpy(b, 64u * 1024u, 4096);
    if (!strcmp(b, "memcpy_4m"))     return bench_memcpy(b, 4u * 1024u * 1024u, 64);
    if (!strcmp(b, "memset_64k"))    return bench_memset(b, 64u * 1024u, 4096);
    if (!strcmp(b, "memset_4m"))     return bench_memset(b, 4u * 1024u * 1024u, 64);
    if (!strcmp(b, "rep_movsb_4k"))  return bench_rep_movsb(b, 4u * 1024u, 8192);
    if (!strcmp(b, "rep_movsb_64k")) return bench_rep_movsb(b, 64u * 1024u, 1024);
    if (!strcmp(b, "rep_stosb_4k"))  return bench_rep_stosb(b, 4u * 1024u, 8192);
    if (!strcmp(b, "rep_stosb_64k")) return bench_rep_stosb(b, 64u * 1024u, 1024);
    if (!strcmp(b, "ninep_seq_16m")) return bench_ninep_seq((argc >= 3) ? argv[2] : "/mnt/host");
    if (!strcmp(b, "ninep_tree_250"))return bench_ninep_tree((argc >= 3) ? argv[2] : "/mnt/host");
    fprintf(stderr, "unknown bench: %s\n", b);
    return 2;
}
