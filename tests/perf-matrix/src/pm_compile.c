/* SPDX-License-Identifier: GPL-2.0-or-later
 * P4.1 Real multi-core C compilation driver (runs GCC 15 cc1 -O2 -quiet across 1..8 workers).
 * Verifies every cc1 exit status == 0 and hashes all generated .s assembly outputs in
 * deterministic unit order so Chrix (1c/2c/4c/8c) and WSL2 outputs are verified byte-identical.
 * Compile with: gcc -O2 pm_compile.c -o pm_compile
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static uint64_t hash_file_fnv(const char *path, uint64_t *bytes_out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror(path); exit(11); }
    uint8_t buf[16384];
    uint64_t h = 0xcbf29ce484222325ULL;
    uint64_t total = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) { perror("read .s"); close(fd); exit(12); }
        if (n == 0) break;
        total += (uint64_t)n;
        for (ssize_t i = 0; i < n; i++) {
            h ^= (uint64_t)buf[i];
            h *= 0x100000001b3ULL;
        }
    }
    close(fd);
    *bytes_out += total;
    return h;
}

int main(int argc, char **argv) {
    if (argc < 7) {
        fprintf(stderr, "usage: pm_compile <cc1_path> <lib_dir> <src_dir> <out_dir> <jobs> <n_units> [opt_flag=-O0]\n");
        return 2;
    }
    const char *cc1 = argv[1];
    const char *lib_dir = argv[2];
    const char *src_dir = argv[3];
    const char *out_dir = argv[4];
    int jobs = atoi(argv[5]);
    int n_units = atoi(argv[6]);
    const char *opt_flag = (argc >= 8) ? argv[7] : "-O0";
    const char *opt_tag = (!strcmp(opt_flag, "-O2")) ? "o2" : (!strcmp(opt_flag, "-O1")) ? "o1" : "o0";
    if (jobs < 1) jobs = 1;
    if (jobs > 16) jobs = 16;
    if (n_units < 1 || n_units > 64) { fprintf(stderr, "invalid n_units\n"); return 2; }

    mkdir(out_dir, 0755);
    if (lib_dir[0] && strcmp(lib_dir, "-") != 0) {
        setenv("LD_LIBRARY_PATH", lib_dir, 1);
    }

    int next = 0, running = 0, failed = 0;
    double t0 = now_ms();
    while (next < n_units || running > 0) {
        while (next < n_units && running < jobs) {
            int idx = next++;
            pid_t pid = fork();
            if (pid < 0) { perror("fork"); return 3; }
            if (pid == 0) {
                char in_rel[64], out_p[512];
                snprintf(in_rel, sizeof(in_rel), "u%02d.c", idx);
                snprintf(out_p, sizeof(out_p), "%s/u%02d.s", out_dir, idx);
                if (chdir(src_dir) != 0) { perror("chdir src_dir"); _exit(126); }
                char *const av[] = {
                    (char *)cc1,
                    "-quiet",
                    (char *)opt_flag,
                    "-march=x86-64-v3",
                    "-fno-asynchronous-unwind-tables",
                    "-fno-ident",
                    "-fomit-frame-pointer",
                    "-o", out_p,
                    in_rel,
                    NULL
                };
                execv(cc1, av);
                perror("execv cc1");
                _exit(127);
            }
            running++;
        }
        int st = 0;
        pid_t done = waitpid(-1, &st, 0);
        if (done < 0) {
            if (errno == EINTR) continue;
            perror("waitpid");
            return 4;
        }
        running--;
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            fprintf(stderr, "cc1 child failed status=0x%x\n", st);
            failed++;
        }
    }
    double dt = now_ms() - t0;
    if (failed) return 5;

    uint64_t agg = 0xcbf29ce484222325ULL;
    uint64_t total_bytes = 0;
    for (int i = 0; i < n_units; i++) {
        char out_p[512];
        snprintf(out_p, sizeof(out_p), "%s/u%02d.s", out_dir, i);
        uint64_t fh = hash_file_fnv(out_p, &total_bytes);
        agg = (agg ^ fh) * 0x100000001b3ULL;
        unlink(out_p);
    }

    printf("PM_RESULT bench=cc1_%s_c%d ms=%.3f rate=%.4f unit=TU/s digest=%016llx units=%d asm_bytes=%llu\n",
           opt_tag, jobs, dt, ((double)n_units) / (dt / 1e3), (unsigned long long)agg,
           n_units, (unsigned long long)total_bytes);
    fflush(stdout);
    return 0;
}
