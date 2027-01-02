// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * rt-mount - mount a sized tmpfs for the Chrix WHP runtime payloads.
 *
 * The initramfs rootfs is a tmpfs limited to 50% of guest RAM (~124 MiB at
 * 384 MiB), which cannot hold an extracted .NET runtime or node.  The guest
 * has no mount utility, so the orchestrator calls this tiny static helper as
 * root and extracts the streamed payloads below the new mount instead.
 *
 * usage: rt-mount <target> <size> [mode]    e.g. rt-mount /rt/work 220m
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>

static void usage(FILE *stream)
{
    fprintf(stream, "rt-mount - mount a sized tmpfs for runtime payloads\n"
                    "usage: rt-mount <target> <size> [mode]   (e.g. rt-mount /rt/work 220m)\n");
}

int main(int argc, char **argv)
{
    if (argc >= 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
        usage(stdout);
        return 0;
    }
    if (argc < 3 || argc > 4) {
        usage(stderr);
        return 2;
    }
    const char *target = argv[1];
    const char *size = argv[2];
    const char *mode = argc > 3 ? argv[3] : "755";

    if (mkdir(target, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "rt-mount: mkdir %s: %s\n", target, strerror(errno));
        return 3;
    }
    char options[128];
    int n = snprintf(options, sizeof(options), "size=%s,mode=%s", size, mode);
    if (n <= 0 || (size_t)n >= sizeof(options)) {
        fprintf(stderr, "rt-mount: options too long\n");
        return 2;
    }
    if (mount("tmpfs", target, "tmpfs", 0, options) != 0) {
        fprintf(stderr, "rt-mount: mount tmpfs on %s (%s): %s\n", target, options, strerror(errno));
        return 4;
    }
    printf("RT_MOUNT=target=%s size=%s mode=%s\n", target, size, mode);
    return 0;
}
