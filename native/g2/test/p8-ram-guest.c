/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Trusted ARM64 Linux /init fixture for tests/software/test_native_ram.py.
 * zig cc -target aarch64-linux-musl -static -O2 -pthread p8-ram-guest.c -o p8-ram-guest */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static uint64_t lse, exclusive;
static pthread_barrier_t start;

static void *run(void *id){
    cpu_set_t set;
    unsigned cpu=(unsigned)(uintptr_t)id;
    CPU_ZERO(&set);CPU_SET(cpu,&set);
    int pinned=sched_setaffinity(0,sizeof(set),&set)==0;
    (void)pthread_barrier_wait(&start);
    if(!pinned)return (void*)1;
    for(unsigned i=0;i<10000;i++){
        uint64_t value;
        unsigned status;
        __asm__ volatile(".arch_extension lse\n\tldaddal %x0,xzr,[%1]"::"r"(UINT64_C(1)),"r"(&lse):"memory");
        __asm__ volatile("1: ldaxr %0,[%2]\n\tadd %0,%0,#1\n\tstlxr %w1,%0,[%2]\n\tcbnz %w1,1b"
                         :"=&r"(value),"=&r"(status):"r"(&exclusive):"memory");
    }
    return NULL;
}

int main(void){
    // Early /init cannot assume devtmpfs was mounted by the kernel.
    (void)mknod("/dev/console",S_IFCHR|0600,makedev(5,1));
    int console=open("/dev/console",O_RDWR);
    if(console<0||dup2(console,STDOUT_FILENO)<0||dup2(console,STDERR_FILENO)<0)return 1;
    if(console>2)close(console);
    if(mount("proc","/proc","proc",0,NULL)!=0)return 2;
    FILE *mem=fopen("/proc/meminfo","r");
    unsigned long total=0;
    if(!mem||fscanf(mem,"MemTotal: %lu kB",&total)!=1)return 3;
    fclose(mem);
    long n=sysconf(_SC_NPROCESSORS_ONLN);
    if(n!=2||pthread_barrier_init(&start,NULL,2)!=0)return 4;
    pthread_t workers[2];
    if(pthread_create(&workers[0],NULL,run,(void*)0)!=0||pthread_create(&workers[1],NULL,run,(void*)1)!=0)return 5;
    for(unsigned i=0;i<2;i++){
        void *rc;
        if(pthread_join(workers[i],&rc)!=0||rc!=NULL)return 6;
    }
    if(lse!=20000||exclusive!=20000)return 7;
    printf("P8-ARM64-RAM-PASS memTotalKb=%lu online=%ld lse=%llu exclusive=%llu\n",total,n,
           (unsigned long long)lse,(unsigned long long)exclusive);
    fflush(stdout);
    reboot(RB_POWER_OFF);
    return 8;
}
