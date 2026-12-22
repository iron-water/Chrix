/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The image has a single static ARM64 executable and requires no base image. */
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

#if !defined(__aarch64__)
#error ARM64 guest witness requires an AArch64 compiler target
#endif

int main(void)
{
    struct utsname kernel;
    if (getpid() != 1 || uname(&kernel) != 0 || strcmp(kernel.machine, "aarch64") != 0)
        return 80;
    if (puts("CHRX-P8 aarch64 pid=1") == EOF || fflush(stdout) == EOF)
        return 81;
    return 37;
}
