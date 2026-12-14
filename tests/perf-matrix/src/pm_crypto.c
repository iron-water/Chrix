/* SPDX-License-Identifier: GPL-2.0-or-later
 * P4.1 Crypto, Hash, and Compression benchmark suite.
 * Uses dlopen on guest/host system shared libraries (libcrypto.so.3, libz.so.1, libzstd.so.1)
 * plus inline SSE4.2 hardware CRC32C so zero -dev headers are required at build time.
 * Compile with: gcc -O3 -march=x86-64-v3 -msse4.2 pm_crypto.c -o pm_crypto -ldl
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <nmmintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

static void fill_prng(uint8_t *buf, size_t n) {
    uint64_t s = 0x243f6a8885a308d3ULL;
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
        uint64_t v = s * 0x2545f4914f6cdd1dULL;
        memcpy(buf + i, &v, 8);
    }
    for (; i < n; i++) buf[i] = (uint8_t)(s >> ((i & 7) * 8));
}

/* Structured semi-compressible source/JSON-like corpus for zlib & zstd */
static void fill_corpus(uint8_t *buf, size_t n) {
    static const char *const phrases[] = {
        "static inline uint64_t chrix_step(uint64_t pc, uint64_t sp) { return (pc ^ sp) + 4096; }\n",
        "{\"event\":\"virtio-blk\",\"sector\":1048576,\"bytes\":65536,\"status\":\"ok\",\"latency_us\":48}\n",
        "for (size_t idx = 0; idx < count; idx++) { table[idx] = (table[idx] * 31u) ^ seed; }\n",
        "INFO [kernel] overlayfs lower=squashfs,ro upper=ext4,rw share=9p2000.L msize=65536\n",
        "typedef struct { uint64_t tag; uintptr_t delta; uint32_t frame; uint32_t gen; } Slot;\n",
        "const results = items.filter(x => x.valid && x.ratio < 2.0).map(x => x.digest);\n",
        "if ((va & 4095ULL) + width <= 4096ULL) { return fast_path(va, width); } else slow();\n",
        "0123456789abcdef FEDCBA9876543210 chrix-p41-benchmark-corpus-line-check-vector\n",
    };
    uint64_t s = 0x13198a2e03707344ULL;
    size_t pos = 0;
    while (pos < n) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        const char *p = phrases[(s >> 58) & 7u];
        size_t len = strlen(p);
        if (pos + len > n) len = n - pos;
        memcpy(buf + pos, p, len);
        /* Inject small deterministic mutations so compression isn't trivial RLE */
        if (len > 16) buf[pos + ((s >> 40) % (len - 4))] = (uint8_t)('a' + ((s >> 32) & 15u));
        pos += len;
    }
}

/* OpenSSL 3 EVP minimal ABI via dlopen */
typedef void EVP_CIPHER_CTX;
typedef void EVP_CIPHER;
typedef void EVP_MD_CTX;
typedef void EVP_MD;
#define EVP_CTRL_GCM_SET_IVLEN 0x9
#define EVP_CTRL_GCM_GET_TAG   0x10
#define EVP_CTRL_GCM_SET_TAG   0x11

static int bench_aes256_gcm(void) {
    void *h = dlopen("libcrypto.so.3", RTLD_LAZY);
    if (!h) { fprintf(stderr, "dlopen libcrypto.so.3 failed: %s\n", dlerror()); return 3; }
    EVP_CIPHER_CTX *(*ctx_new)(void) = dlsym(h, "EVP_CIPHER_CTX_new");
    void (*ctx_free)(EVP_CIPHER_CTX *) = dlsym(h, "EVP_CIPHER_CTX_free");
    const EVP_CIPHER *(*aes_gcm)(void) = dlsym(h, "EVP_aes_256_gcm");
    int (*enc_init)(EVP_CIPHER_CTX *, const EVP_CIPHER *, void *, const uint8_t *, const uint8_t *) = dlsym(h, "EVP_EncryptInit_ex");
    int (*enc_upd)(EVP_CIPHER_CTX *, uint8_t *, int *, const uint8_t *, int) = dlsym(h, "EVP_EncryptUpdate");
    int (*enc_fin)(EVP_CIPHER_CTX *, uint8_t *, int *) = dlsym(h, "EVP_EncryptFinal_ex");
    int (*dec_init)(EVP_CIPHER_CTX *, const EVP_CIPHER *, void *, const uint8_t *, const uint8_t *) = dlsym(h, "EVP_DecryptInit_ex");
    int (*dec_upd)(EVP_CIPHER_CTX *, uint8_t *, int *, const uint8_t *, int) = dlsym(h, "EVP_DecryptUpdate");
    int (*dec_fin)(EVP_CIPHER_CTX *, uint8_t *, int *) = dlsym(h, "EVP_DecryptFinal_ex");
    int (*ctx_ctrl)(EVP_CIPHER_CTX *, int, int, void *) = dlsym(h, "EVP_CIPHER_CTX_ctrl");
    if (!ctx_new || !aes_gcm || !enc_init || !enc_upd || !enc_fin || !dec_init || !dec_upd || !dec_fin || !ctx_ctrl) {
        fprintf(stderr, "missing EVP_aes_256_gcm symbols\n"); return 3;
    }

    const size_t SZ = 8u * 1024u * 1024u;
    uint8_t *pt = malloc(SZ), *ct = malloc(SZ), *rt = malloc(SZ);
    fill_prng(pt, SZ);
    const uint8_t key[32] = {
        0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
        0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4
    };
    const uint8_t iv[12] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b};
    const uint8_t aad[16] = "chrix-p41-aad00";
    uint8_t tag[16];
    int outl = 0, finl = 0;

    EVP_CIPHER_CTX *ec = ctx_new();
    double t0 = now_ms();
    if (enc_init(ec, aes_gcm(), NULL, NULL, NULL) != 1 ||
        ctx_ctrl(ec, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
        enc_init(ec, NULL, NULL, key, iv) != 1 ||
        enc_upd(ec, NULL, &outl, aad, 16) != 1 ||
        enc_upd(ec, ct, &outl, pt, (int)SZ) != 1 ||
        enc_fin(ec, ct + outl, &finl) != 1 ||
        ctx_ctrl(ec, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) {
        fprintf(stderr, "AES-256-GCM encrypt failed\n"); return 4;
    }
    double t_enc = now_ms() - t0;
    ctx_free(ec);

    EVP_CIPHER_CTX *dc = ctx_new();
    double t1 = now_ms();
    if (dec_init(dc, aes_gcm(), NULL, NULL, NULL) != 1 ||
        ctx_ctrl(dc, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
        dec_init(dc, NULL, NULL, key, iv) != 1 ||
        dec_upd(dc, NULL, &outl, aad, 16) != 1 ||
        dec_upd(dc, rt, &outl, ct, (int)SZ) != 1 ||
        ctx_ctrl(dc, EVP_CTRL_GCM_SET_TAG, 16, tag) != 1 ||
        dec_fin(dc, rt + outl, &finl) != 1) {
        fprintf(stderr, "AES-256-GCM decrypt/auth failed\n"); return 5;
    }
    double t_dec = now_ms() - t1;
    ctx_free(dc);

    if (memcmp(pt, rt, SZ) != 0) { fprintf(stderr, "AES-256-GCM roundtrip mismatch\n"); return 6; }
    uint64_t dig = fnv1a_bytes(tag, 16) ^ (fnv1a_bytes(ct, 65536) * 0x9e3779b97f4a7c15ULL) ^ fnv1a_bytes(ct + SZ - 65536, 65536);
    double total_ms = t_enc + t_dec;
    double mb = (double)SZ / (1024.0 * 1024.0);
    printf("PM_RESULT bench=aes256_gcm ms=%.3f rate=%.4f unit=MB/s digest=%016llx enc_mbs=%.2f dec_mbs=%.2f\n",
           total_ms, (2.0 * mb) / (total_ms / 1e3), (unsigned long long)dig,
           mb / (t_enc / 1e3), mb / (t_dec / 1e3));
    fflush(stdout);
    free(pt); free(ct); free(rt);
    dlclose(h);
    return 0;
}

static int bench_sha256(void) {
    void *h = dlopen("libcrypto.so.3", RTLD_LAZY);
    if (!h) { fprintf(stderr, "dlopen libcrypto.so.3 failed: %s\n", dlerror()); return 3; }
    EVP_MD_CTX *(*md_new)(void) = dlsym(h, "EVP_MD_CTX_new");
    void (*md_free)(EVP_MD_CTX *) = dlsym(h, "EVP_MD_CTX_free");
    const EVP_MD *(*evp_sha256)(void) = dlsym(h, "EVP_sha256");
    int (*md_init)(EVP_MD_CTX *, const EVP_MD *, void *) = dlsym(h, "EVP_DigestInit_ex");
    int (*md_upd)(EVP_MD_CTX *, const void *, size_t) = dlsym(h, "EVP_DigestUpdate");
    int (*md_fin)(EVP_MD_CTX *, uint8_t *, unsigned int *) = dlsym(h, "EVP_DigestFinal_ex");
    if (!md_new || !evp_sha256 || !md_init || !md_upd || !md_fin) { fprintf(stderr, "missing EVP_sha256 symbols\n"); return 3; }

    const size_t SZ = 32u * 1024u * 1024u;
    uint8_t *buf = malloc(SZ);
    fill_prng(buf, SZ);
    uint8_t out[32];
    unsigned int outl = 0;

    EVP_MD_CTX *mc = md_new();
    double t0 = now_ms();
    if (md_init(mc, evp_sha256(), NULL) != 1 || md_upd(mc, buf, SZ) != 1 || md_fin(mc, out, &outl) != 1 || outl != 32) {
        fprintf(stderr, "SHA-256 failed\n"); return 4;
    }
    double dt = now_ms() - t0;
    md_free(mc);

    uint64_t dig = 0;
    memcpy(&dig, out, 8);
    uint64_t dig2 = 0;
    memcpy(&dig2, out + 8, 8);
    dig ^= dig2 * 0xbf58476d1ce4e5b9ULL;
    double mb = (double)SZ / (1024.0 * 1024.0);
    printf("PM_RESULT bench=sha256 ms=%.3f rate=%.4f unit=MB/s digest=%016llx\n",
           dt, mb / (dt / 1e3), (unsigned long long)dig);
    fflush(stdout);
    free(buf);
    dlclose(h);
    return 0;
}

static int bench_crc32c(void) {
    const size_t SZ = 64u * 1024u * 1024u;
    uint8_t *buf = (uint8_t *)aligned_alloc(64, SZ);
    fill_prng(buf, SZ);

    double t0 = now_ms();
    uint64_t c0 = 0xffffffffULL, c1 = 0x12345678ULL, c2 = 0x9abcdef0ULL, c3 = 0x0fedcba9ULL;
    const uint64_t *p = (const uint64_t *)buf;
    size_t nq = SZ / 8u;
    for (size_t i = 0; i < nq; i += 4) {
        c0 = _mm_crc32_u64(c0, p[i + 0]);
        c1 = _mm_crc32_u64(c1, p[i + 1]);
        c2 = _mm_crc32_u64(c2, p[i + 2]);
        c3 = _mm_crc32_u64(c3, p[i + 3]);
    }
    double dt = now_ms() - t0;
    uint64_t dig = ((c0 ^ (c1 << 32)) ^ ((c2 << 16) ^ (c3 << 48)));
    double mb = (double)SZ / (1024.0 * 1024.0);
    printf("PM_RESULT bench=crc32c ms=%.3f rate=%.4f unit=MB/s digest=%016llx\n",
           dt, mb / (dt / 1e3), (unsigned long long)dig);
    fflush(stdout);
    free(buf);
    return 0;
}

static int bench_zlib(void) {
    void *h = dlopen("libz.so.1", RTLD_LAZY);
    if (!h) { fprintf(stderr, "dlopen libz.so.1 failed: %s\n", dlerror()); return 3; }
    unsigned long (*cbound)(unsigned long) = dlsym(h, "compressBound");
    int (*comp2)(uint8_t *, unsigned long *, const uint8_t *, unsigned long, int) = dlsym(h, "compress2");
    int (*uncomp)(uint8_t *, unsigned long *, const uint8_t *, unsigned long) = dlsym(h, "uncompress");
    if (!cbound || !comp2 || !uncomp) { fprintf(stderr, "missing libz symbols\n"); return 3; }

    const size_t SZ = 8u * 1024u * 1024u;
    uint8_t *src = malloc(SZ);
    fill_corpus(src, SZ);
    unsigned long cap = cbound((unsigned long)SZ);
    uint8_t *cmp = malloc(cap);
    uint8_t *dst = malloc(SZ);
    unsigned long clen = cap, dlen = (unsigned long)SZ;

    double t0 = now_ms();
    if (comp2(cmp, &clen, src, (unsigned long)SZ, 6) != 0) { fprintf(stderr, "zlib compress2 failed\n"); return 4; }
    double t_c = now_ms() - t0;

    double t1 = now_ms();
    if (uncomp(dst, &dlen, cmp, clen) != 0 || dlen != (unsigned long)SZ) { fprintf(stderr, "zlib uncompress failed\n"); return 5; }
    double t_d = now_ms() - t1;

    if (memcmp(src, dst, SZ) != 0) { fprintf(stderr, "zlib roundtrip mismatch\n"); return 6; }
    uint64_t dig = fnv1a_bytes(cmp, clen) ^ ((uint64_t)clen << 32) ^ fnv1a_bytes(dst, 65536);
    double total_ms = t_c + t_d;
    double mb = (double)SZ / (1024.0 * 1024.0);
    printf("PM_RESULT bench=zlib ms=%.3f rate=%.4f unit=MB/s digest=%016llx comp_mbs=%.2f decomp_mbs=%.2f ratio=%.3f\n",
           total_ms, (2.0 * mb) / (total_ms / 1e3), (unsigned long long)dig,
           mb / (t_c / 1e3), mb / (t_d / 1e3), (double)clen / (double)SZ);
    fflush(stdout);
    free(src); free(cmp); free(dst);
    dlclose(h);
    return 0;
}

static int bench_zstd(void) {
    void *h = dlopen("libzstd.so.1", RTLD_LAZY);
    if (!h) { fprintf(stderr, "dlopen libzstd.so.1 failed: %s\n", dlerror()); return 3; }
    size_t (*zbound)(size_t) = dlsym(h, "ZSTD_compressBound");
    size_t (*zcomp)(void *, size_t, const void *, size_t, int) = dlsym(h, "ZSTD_compress");
    size_t (*zdecomp)(void *, size_t, const void *, size_t) = dlsym(h, "ZSTD_decompress");
    unsigned (*ziserr)(size_t) = dlsym(h, "ZSTD_isError");
    if (!zbound || !zcomp || !zdecomp || !ziserr) { fprintf(stderr, "missing libzstd symbols\n"); return 3; }

    const size_t SZ = 8u * 1024u * 1024u;
    uint8_t *src = malloc(SZ);
    fill_corpus(src, SZ);
    size_t cap = zbound(SZ);
    uint8_t *cmp = malloc(cap);
    uint8_t *dst = malloc(SZ);

    double t0 = now_ms();
    size_t clen = zcomp(cmp, cap, src, SZ, 3);
    double t_c = now_ms() - t0;
    if (ziserr(clen)) { fprintf(stderr, "ZSTD_compress failed\n"); return 4; }

    double t1 = now_ms();
    size_t dlen = zdecomp(dst, SZ, cmp, clen);
    double t_d = now_ms() - t1;
    if (ziserr(dlen) || dlen != SZ) { fprintf(stderr, "ZSTD_decompress failed\n"); return 5; }

    if (memcmp(src, dst, SZ) != 0) { fprintf(stderr, "zstd roundtrip mismatch\n"); return 6; }
    uint64_t dig = fnv1a_bytes(cmp, clen) ^ ((uint64_t)clen << 32) ^ fnv1a_bytes(dst, 65536);
    double total_ms = t_c + t_d;
    double mb = (double)SZ / (1024.0 * 1024.0);
    printf("PM_RESULT bench=zstd ms=%.3f rate=%.4f unit=MB/s digest=%016llx comp_mbs=%.2f decomp_mbs=%.2f ratio=%.3f\n",
           total_ms, (2.0 * mb) / (total_ms / 1e3), (unsigned long long)dig,
           mb / (t_c / 1e3), mb / (t_d / 1e3), (double)clen / (double)SZ);
    fflush(stdout);
    free(src); free(cmp); free(dst);
    dlclose(h);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: pm_crypto <aes256_gcm|sha256|crc32c|zlib|zstd>\n");
        return 2;
    }
    if (!strcmp(argv[1], "aes256_gcm")) return bench_aes256_gcm();
    if (!strcmp(argv[1], "sha256"))     return bench_sha256();
    if (!strcmp(argv[1], "crc32c"))     return bench_crc32c();
    if (!strcmp(argv[1], "zlib"))       return bench_zlib();
    if (!strcmp(argv[1], "zstd"))       return bench_zstd();
    fprintf(stderr, "unknown bench: %s\n", argv[1]);
    return 2;
}
