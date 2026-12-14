/* SPDX-License-Identifier: GPL-2.0-or-later
 * P4.1 Integer/Branch/R8-R15-pressure + Real SQLite 3 (libsqlite3.so.0 via dlopen) benchmark.
 * Compile with: gcc -O2 -march=x86-64-v3 pm_cpu_db.c -o pm_cpu_db -ldl
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

/* 1. R8-R15 high register pressure + branchy bytecode VM + pointer-chasing BST */
typedef struct Node {
    uint32_t key;
    uint32_t val;
    struct Node *left, *right;
} Node;

__attribute__((noinline))
static uint64_t r8_r15_vm_kernel(const uint8_t *prog, size_t plen, uint64_t seed) {
    /* 12 simultaneous live 64-bit state variables force GCC to allocate R8-R15 heavily */
    uint64_t r0 = seed ^ 0x1111111111111111ULL, r1 = seed ^ 0x2222222222222222ULL;
    uint64_t r2 = seed ^ 0x3333333333333333ULL, r3 = seed ^ 0x4444444444444444ULL;
    uint64_t r4 = seed ^ 0x5555555555555555ULL, r5 = seed ^ 0x6666666666666666ULL;
    uint64_t r6 = seed ^ 0x7777777777777777ULL, r7 = seed ^ 0x8888888888888888ULL;
    uint64_t r8 = seed ^ 0x9999999999999999ULL, r9 = seed ^ 0xaaaaaaaaaaaaaaaaULL;
    uint64_t r10 = seed ^ 0xbbbbbbbbbbbbbbbbULL, r11 = seed ^ 0xccccccccccccccccULL;

    for (size_t i = 0; i < plen; i++) {
        uint8_t op = prog[i] ^ (uint8_t)(r0 & 15u);
        switch (op & 15u) {
            case 0:  r0  += r8  ^ (r1 >> 3);  r8  = (r8  << 5) | (r8  >> 59); break;
            case 1:  r1  ^= r9  + (r2 << 2);  r9  += r0 ^ r10;                break;
            case 2:  r2  += r10 ^ (r3 >> 7);  r10 ^= r1 + r11;                break;
            case 3:  r3  -= r11 ^ (r4 << 1);  r11 += r2 ^ r8;                 break;
            case 4:  r4  ^= (r0 + r8) * 3ULL; r8  -= r3;                      break;
            case 5:  r5  += (r1 ^ r9) * 5ULL; r9  ^= r4 >> 4;                 break;
            case 6:  r6  -= (r2 + r10);       r10 += r5 << 3;                 break;
            case 7:  r7  ^= (r3 + r11);       r11 ^= r6 >> 5;                 break;
            case 8:  if (r8  & 1u) r0 += r4;  else r0 ^= r5;  r8  += 0x9e3779b9ULL; break;
            case 9:  if (r9  & 2u) r1 ^= r5;  else r1 += r6;  r9  ^= r11 >> 11;     break;
            case 10: if (r10 & 4u) r2 += r6;  else r2 -= r7;  r10 += r8  >> 7;      break;
            case 11: if (r11 & 8u) r3 ^= r7;  else r3 += r4;  r11 ^= r9  << 9;      break;
            case 12: r4 += r9  ^ r10; r5 ^= r10 + r11; break;
            case 13: r6 += r11 ^ r8;  r7 ^= r8  + r9;  break;
            case 14: r8 += r0 ^ r6; r9 += r1 ^ r7; r10 ^= r2 + r4; r11 ^= r3 + r5; break;
            default: r0 ^= r11; r1 += r10; r2 ^= r9; r3 += r8; break;
        }
    }
    return r0 ^ r1 ^ r2 ^ r3 ^ r4 ^ r5 ^ r6 ^ r7 ^ r8 ^ r9 ^ r10 ^ r11;
}

static int bench_int_branch_r8_r15(void) {
    const size_t PLEN = 2u * 1024u * 1024u;
    uint8_t *prog = malloc(PLEN);
    uint64_t s = 0x517cc1b727220a95ULL;
    for (size_t i = 0; i < PLEN; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        prog[i] = (uint8_t)(s >> 56);
    }

    const int NNODES = 32768;
    Node *pool = calloc((size_t)NNODES, sizeof(Node));

    double t0 = now_ms();
    uint64_t vm_sum = 0;
    for (int rep = 0; rep < 4; rep++) {
        vm_sum ^= r8_r15_vm_kernel(prog, PLEN, 0x243f6a8885a308d3ULL + (uint64_t)rep * 0x9e3779b97f4a7c15ULL);
    }

    /* Pointer-chasing unbalanced/random-order BST insert + 131072 lookups */
    Node *root = NULL;
    uint64_t ks = 0x123456789abcdef0ULL;
    for (int i = 0; i < NNODES; i++) {
        ks = ks * 6364136223846793005ULL + 1ULL;
        uint32_t k = (uint32_t)(ks >> 32);
        Node *n = &pool[i];
        n->key = k; n->val = (uint32_t)i ^ k;
        Node **cur = &root;
        while (*cur) {
            if (k < (*cur)->key) cur = &(*cur)->left;
            else cur = &(*cur)->right;
        }
        *cur = n;
    }
    uint64_t bst_sum = 0;
    ks = 0x123456789abcdef0ULL;
    for (int q = 0; q < 131072; q++) {
        ks = ks * 6364136223846793005ULL + 1ULL;
        uint32_t k = (uint32_t)(ks >> 32);
        Node *cur = root;
        while (cur) {
            if (k == cur->key) { bst_sum += cur->val; break; }
            cur = (k < cur->key) ? cur->left : cur->right;
        }
    }
    double dt = now_ms() - t0;

    uint64_t dig = vm_sum ^ (bst_sum * 0xbf58476d1ce4e5b9ULL);
    double mops = ((double)PLEN * 4.0 + (double)NNODES + 131072.0) / 1e6;
    printf("PM_RESULT bench=int_branch_r8_r15 ms=%.3f rate=%.4f unit=MOps/s digest=%016llx\n",
           dt, mops / (dt / 1e3), (unsigned long long)dig);
    fflush(stdout);
    free(prog); free(pool);
    return 0;
}

/* 2. Real SQLite 3 (libsqlite3.so.0 via dlopen) */
typedef void sqlite3;
typedef void sqlite3_stmt;
#define SQLITE_OK  0
#define SQLITE_ROW 100
#define SQLITE_DONE 101

static int run_sqlite(const char *mode, const char *db_path) {
    void *h = dlopen("libsqlite3.so.0", RTLD_LAZY);
    if (!h) { fprintf(stderr, "dlopen libsqlite3.so.0 failed: %s\n", dlerror()); return 3; }
    int (*sq_open)(const char *, sqlite3 **) = dlsym(h, "sqlite3_open");
    int (*sq_close)(sqlite3 *) = dlsym(h, "sqlite3_close");
    int (*sq_exec)(sqlite3 *, const char *, void *, void *, char **) = dlsym(h, "sqlite3_exec");
    int (*sq_prep)(sqlite3 *, const char *, int, sqlite3_stmt **, const char **) = dlsym(h, "sqlite3_prepare_v2");
    int (*sq_bind_i64)(sqlite3_stmt *, int, int64_t) = dlsym(h, "sqlite3_bind_int64");
    int (*sq_bind_txt)(sqlite3_stmt *, int, const char *, int, void *) = dlsym(h, "sqlite3_bind_text");
    int (*sq_step)(sqlite3_stmt *) = dlsym(h, "sqlite3_step");
    int (*sq_reset)(sqlite3_stmt *) = dlsym(h, "sqlite3_reset");
    int64_t (*sq_col_i64)(sqlite3_stmt *, int) = dlsym(h, "sqlite3_column_int64");
    int (*sq_fin)(sqlite3_stmt *) = dlsym(h, "sqlite3_finalize");
    void (*sq_free)(void *) = dlsym(h, "sqlite3_free");
    if (!sq_open || !sq_exec || !sq_prep || !sq_bind_i64 || !sq_bind_txt || !sq_step || !sq_reset || !sq_col_i64 || !sq_fin || !sq_close) {
        fprintf(stderr, "missing libsqlite3 symbols\n"); return 3;
    }

    int is_disk = strcmp(db_path, ":memory:") != 0;
    if (is_disk) {
        unlink(db_path);
        char wal[256], shm[256];
        snprintf(wal, sizeof(wal), "%s-wal", db_path);
        snprintf(shm, sizeof(shm), "%s-shm", db_path);
        unlink(wal); unlink(shm);
    }

    sqlite3 *db = NULL;
    if (sq_open(db_path, &db) != SQLITE_OK) { fprintf(stderr, "sqlite3_open failed\n"); return 4; }
    char *err = NULL;
    const char *init_sql = is_disk
        ? "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; "
          "CREATE TABLE kv(id INTEGER PRIMARY KEY, grp INTEGER NOT NULL, val INTEGER NOT NULL, tag TEXT NOT NULL); "
          "CREATE INDEX idx_kv_grp ON kv(grp);"
        : "CREATE TABLE kv(id INTEGER PRIMARY KEY, grp INTEGER NOT NULL, val INTEGER NOT NULL, tag TEXT NOT NULL); "
          "CREATE INDEX idx_kv_grp ON kv(grp);";
    if (sq_exec(db, init_sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "sqlite init failed: %s\n", err ? err : "?");
        if (err && sq_free) sq_free(err);
        return 5;
    }

    sqlite3_stmt *st_ins = NULL, *st_sel = NULL, *st_upd = NULL, *st_agg = NULL;
    sq_prep(db, "INSERT INTO kv(id, grp, val, tag) VALUES(?, ?, ?, ?);", -1, &st_ins, NULL);
    sq_prep(db, "SELECT val FROM kv WHERE id = ?;", -1, &st_sel, NULL);
    sq_prep(db, "UPDATE kv SET val = val + ? WHERE id = ?;", -1, &st_upd, NULL);
    sq_prep(db, "SELECT grp, COUNT(*), SUM(val) FROM kv GROUP BY grp ORDER BY grp;", -1, &st_agg, NULL);

    const int BULK_ROWS = is_disk ? 4000 : 10000;
    const int AUTO_TX   = is_disk ? 120  : 0;
    const int N_SEL     = is_disk ? 4000 : 10000;
    const int N_UPD     = is_disk ? 1000 : 2500;
    char tagbuf[32];

    double t0 = now_ms();
    /* Batched bulk inserts (500 rows/tx) */
    for (int base = 0; base < BULK_ROWS; base += 500) {
        sq_exec(db, "BEGIN;", NULL, NULL, NULL);
        for (int i = base; i < base + 500 && i < BULK_ROWS; i++) {
            int64_t grp = (int64_t)((i * 37) & 63);
            int64_t val = (int64_t)((i * 2654435761ULL) & 0x7fffffffULL);
            snprintf(tagbuf, sizeof(tagbuf), "rec-%06d-%02lld", i, (long long)grp);
            sq_bind_i64(st_ins, 1, (int64_t)i);
            sq_bind_i64(st_ins, 2, grp);
            sq_bind_i64(st_ins, 3, val);
            sq_bind_txt(st_ins, 4, tagbuf, -1, NULL);
            if (sq_step(st_ins) != SQLITE_DONE) { fprintf(stderr, "insert step failed\n"); return 6; }
            sq_reset(st_ins);
        }
        sq_exec(db, "COMMIT;", NULL, NULL, NULL);
    }

    /* Autocommit disk transactions (WAL fsync path) */
    for (int i = 0; i < AUTO_TX; i++) {
        int id = BULK_ROWS + i;
        int64_t grp = (int64_t)((id * 19) & 63);
        int64_t val = (int64_t)(id * 131 + 7);
        snprintf(tagbuf, sizeof(tagbuf), "auto-%06d", id);
        sq_bind_i64(st_ins, 1, (int64_t)id);
        sq_bind_i64(st_ins, 2, grp);
        sq_bind_i64(st_ins, 3, val);
        sq_bind_txt(st_ins, 4, tagbuf, -1, NULL);
        if (sq_step(st_ins) != SQLITE_DONE) { fprintf(stderr, "autocommit step failed\n"); return 6; }
        sq_reset(st_ins);
    }

    /* Indexed updates in a transaction */
    sq_exec(db, "BEGIN;", NULL, NULL, NULL);
    for (int i = 0; i < N_UPD; i++) {
        int64_t id = (int64_t)((i * 997) % BULK_ROWS);
        sq_bind_i64(st_upd, 1, (int64_t)(i + 1));
        sq_bind_i64(st_upd, 2, id);
        if (sq_step(st_upd) != SQLITE_DONE) { fprintf(stderr, "update step failed\n"); return 7; }
        sq_reset(st_upd);
    }
    sq_exec(db, "COMMIT;", NULL, NULL, NULL);

    /* Indexed point selects */
    uint64_t digest = 0xcbf29ce484222325ULL;
    for (int i = 0; i < N_SEL; i++) {
        int64_t id = (int64_t)((i * 7919) % (BULK_ROWS + AUTO_TX));
        sq_bind_i64(st_sel, 1, id);
        if (sq_step(st_sel) != SQLITE_ROW) { fprintf(stderr, "select miss id=%lld\n", (long long)id); return 8; }
        digest = (digest ^ (uint64_t)sq_col_i64(st_sel, 0)) * 0x100000001b3ULL;
        sq_reset(st_sel);
    }

    /* GROUP BY index aggregation */
    while (sq_step(st_agg) == SQLITE_ROW) {
        uint64_t g = (uint64_t)sq_col_i64(st_agg, 0);
        uint64_t c = (uint64_t)sq_col_i64(st_agg, 1);
        uint64_t s = (uint64_t)sq_col_i64(st_agg, 2);
        digest = (digest ^ (g * 31ULL + c * 131ULL + s)) * 0x100000001b3ULL;
    }
    sq_reset(st_agg);
    double dt = now_ms() - t0;

    sq_fin(st_ins); sq_fin(st_sel); sq_fin(st_upd); sq_fin(st_agg);
    sq_close(db);
    if (is_disk) {
        unlink(db_path);
        char wal[256], shm[256];
        snprintf(wal, sizeof(wal), "%s-wal", db_path);
        snprintf(shm, sizeof(shm), "%s-shm", db_path);
        unlink(wal); unlink(shm);
    }
    dlclose(h);

    double total_ops = (double)(BULK_ROWS + AUTO_TX + N_UPD + N_SEL);
    printf("PM_RESULT bench=%s ms=%.3f rate=%.4f unit=kOps/s digest=%016llx\n",
           mode, dt, (total_ops / 1e3) / (dt / 1e3), (unsigned long long)digest);
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: pm_cpu_db <int_branch_r8_r15|sqlite_mem|sqlite_disk> [db_path]\n");
        return 2;
    }
    if (!strcmp(argv[1], "int_branch_r8_r15")) return bench_int_branch_r8_r15();
    if (!strcmp(argv[1], "sqlite_mem"))        return run_sqlite("sqlite_mem", ":memory:");
    if (!strcmp(argv[1], "sqlite_disk"))       return run_sqlite("sqlite_disk", (argc >= 3) ? argv[2] : "/tmp/pm_sq.db");
    fprintf(stderr, "unknown bench: %s\n", argv[1]);
    return 2;
}
