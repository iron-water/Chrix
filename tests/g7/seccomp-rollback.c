// SPDX-License-Identifier: GPL-2.0-or-later
// Verify Linux's x86-64 register contract for the normal SECCOMP_RET_TRAP action.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

static volatile sig_atomic_t observed, syscall_number, code, arch;
static volatile sig_atomic_t accumulator, first_argument;
static void on_system_call(int signo, siginfo_t *info, void *context)
{
    const ucontext_t *cpu=context;
    observed=signo;
    syscall_number=info->si_syscall;
    code=info->si_code;
    arch=(sig_atomic_t)info->si_arch;
    accumulator=(sig_atomic_t)cpu->uc_mcontext.gregs[REG_RAX];
    first_argument=(sig_atomic_t)cpu->uc_mcontext.gregs[REG_RDI];
}
int main(void)
{
    struct sigaction sa={.sa_sigaction=on_system_call,.sa_flags=SA_SIGINFO};
    sigemptyset(&sa.sa_mask);
    int pipes[2];
    if (pipe(pipes) || sigaction(SIGSYS,&sa,0) || prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)) {
        perror("seccomp probe setup");
        return 2;
    }
    struct sock_filter body[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getpriority,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_write,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)pipes[1],0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
    };
    struct sock_fprog policy={.len=(unsigned short)(sizeof body/sizeof body[0]),.filter=body};
    if (syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&policy)) {
        perror("seccomp filter");
        return 2;
    }
    long returned=syscall(SYS_getpriority,2,0);
    errno=0;
    int denied=(write(pipes[1],"x",1)==-1 && errno==EPERM);
    int mode=prctl(PR_GET_SECCOMP,0,0,0,0);
    printf("SIGSYS=%d code=%d arch=%x si_syscall=%d rax=%d rdi=%d result=%ld mode=%d errno_denied=%d\n",
           observed,code,(unsigned)arch,syscall_number,accumulator,first_argument,returned,mode,denied);
    return !(observed==SIGSYS && code==1 && (unsigned)arch==AUDIT_ARCH_X86_64 &&
             syscall_number==SYS_getpriority && accumulator==SYS_getpriority && first_argument==2 && mode==2 && denied);
}
